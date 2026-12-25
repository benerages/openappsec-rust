//! Which headers are examined, and how.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Leaf, Limits, Location};
use oas_engine::{
    Engine, HeaderValues, Inspection, Model, NoExceptions, NothingLearned, Report, RequestHead,
    Scan, ScanOf, Switches, Trace,
};

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

/// Each value with its location and name, and the texts that were scanned.
#[derive(Default)]
struct Seen(Vec<Value>);

#[derive(Clone, Debug, PartialEq)]
struct Value {
    location: Location,
    name: String,
    value: String,
    names: Vec<String>,
    values: Vec<String>,
}

fn text(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

impl Trace for Seen {
    fn value(&mut self, leaf: &Leaf<'_>, _rescan: bool) {
        self.0.push(Value {
            location: leaf.location,
            name: text(leaf.name),
            value: text(leaf.value),
            names: Vec::new(),
            values: Vec::new(),
        });
    }

    fn scan(&mut self, of: ScanOf, input: &[u8], _result: &Scan) {
        let value = self.0.last_mut().unwrap();
        match of {
            ScanOf::Name => value.names.push(text(input)),
            ScanOf::Value => value.values.push(text(input)),
        }
    }
}

type Header<'a> = (&'a [u8], &'a [u8]);

fn run(headers: &[Header<'_>], switches: Switches) -> (Vec<Value>, Report) {
    let engine = Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits: Limits::default(),
        switches,
        any_score: false,
    };
    let head = RequestHead {
        method: b"GET",
        uri: b"",
        headers,
    };
    let mut seen = Seen::default();
    let report = Inspection::head(&engine, &head, &mut seen).finish();
    assert!(report.is_complete());
    (seen.0, report)
}

/// Name and value of each value.
fn values(headers: &[Header<'_>]) -> Vec<(String, String)> {
    let (values, _) = run(headers, Switches::CPP);
    let values = values.into_iter();
    values.map(|value| (value.name, value.value)).collect()
}

fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    let pairs = pairs.iter();
    pairs.map(|(a, b)| ((*a).into(), (*b).into())).collect()
}

fn base64(text: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for three in text.chunks(3) {
        let bits = three
            .iter()
            .fold(0_u32, |bits, byte| bits << 8 | u32::from(*byte));
        let bits = bits << (8 * (3 - three.len()));
        for at in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * at)) as usize & 63];
            out.push(if at <= three.len() { digit } else { b'=' });
        }
    }
    out
}

#[test]
fn headers_are_examined_in_the_order_of_their_names() {
    let headers: [Header<'_>; 5] = [
        (b"X-Note", b"5"),
        (b"b", b"2"),
        (b"X-Api", b"4"),
        (b"A", b"1"),
        (b"C", b"3"),
    ];
    let expected = [
        ("a", "1"),
        ("b", "2"),
        ("c", "3"),
        ("x-api", "4"),
        ("x-note", "5"),
    ];
    assert_eq!(values(&headers), pairs(&expected));
}

#[test]
fn the_last_of_equal_headers_counts() {
    let headers: [Header<'_>; 4] = [(b"X-A", b"1"), (b"b", b"2"), (b"x-a", b"3"), (b"B", b"4")];
    assert_eq!(values(&headers), pairs(&[("b", "4"), ("x-a", "3")]));
    let every = Switches {
        header_values: HeaderValues::Every,
        ..Switches::CPP
    };
    let (values, _) = run(&headers, every);
    let values: Vec<_> = values.iter().map(|value| &*value.value).collect();
    assert_eq!(values, ["2", "4", "1", "3"]);
}

#[test]
fn ten_thousand_equal_headers_end() {
    let mut headers: Vec<Header<'_>> = vec![(b"x-a", b"<script>"); 10_000];
    headers.push((b"X-A", b"last"));
    assert_eq!(values(&headers), pairs(&[("x-a", "last")]));
}

#[test]
fn some_headers_are_not_examined() {
    assert_eq!(values(&[(b"HOST", b"<script>")]), []);
    assert_eq!(values(&[(b"User-Agent", b"Mozilla/5.0")]), []);
    assert_eq!(values(&[(b"Content-Type", b"text/plain")]), []);
    assert_eq!(values(&[(b"Accept", b"text/html, */*;q=0.8")]), []);
    assert_eq!(
        values(&[(b"x-note", b""), (b"cookie", b""), (b"referer", b"")]),
        []
    );
    let found = values(&[(b"Content-Type", b"text/plain'")]);
    assert_eq!(found, pairs(&[("content-type", "text/plain\\'")]));
}

#[test]
fn an_unusual_name_is_a_value_too() {
    let found = values(&[(b"X<b", b"1")]);
    assert_eq!(found, pairs(&[("x<b", "x<b"), ("x<b", "1")]));
    assert_eq!(values(&[(b"X<b", b"")]), pairs(&[("x<b", "x<b")]));
}

#[test]
fn quotes_around_a_cookie_are_removed() {
    for (value, scanned) in [
        (&b"\"dark\""[..], "dark"),
        (b"'dark'", "dark"),
        (b"\"dark", "\\\"dark"),
        (b"\"\"", ""),
        (b"\"", "\\\""),
        (b"\"a'", "\\\"a\\'"),
        (b"''a''", "\\'a\\'"),
    ] {
        let cookie = [b"theme=", value].concat();
        let (found, _) = run(&[(b"cookie", &cookie)], Switches::CPP);
        assert_eq!(found[0].value, text(value));
        assert_eq!(found[0].values, [scanned]);
    }
    // Only a cookie itself, and not something inside it or in another place.
    let (found, _) = run(&[(b"cookie", b"a=x=1&y='z'")], Switches::CPP);
    assert_eq!(found[1].values, ["\\'z\\'"]);
    let (found, _) = run(&[(b"x-a", b"'z'")], Switches::CPP);
    assert_eq!(found[0].values, ["\\'z\\'"]);
}

#[test]
fn white_space_before_a_cookie_does_not_belong_to_its_name() {
    let found = values(&[(b"cookie", b"a=1; b=2;\t \x0bc = 3; ")]);
    assert_eq!(found, pairs(&[("a", "1"), ("b", "2"), ("c ", " 3")]));
}

#[test]
fn some_cookies_are_not_scanned() {
    let found = run(
        &[(b"cookie", b"_ga=<b>; x_fn_nsess=<b>; a=<b>")],
        Switches::CPP,
    )
    .0;
    let scans: Vec<_> = found.iter().map(|value| value.values.len()).collect();
    assert_eq!(scans, [0, 0, 1]);
}

#[test]
fn newrelic_headers_are_clean_only_as_one_base64_chunk() {
    // The bytes are binary, so no text is left.
    let binary = base64(&[0x90, 0x91, 0x92, 0x93, 0x94].repeat(8));
    let with_prefix = [b"base64,", &*binary].concat();
    let two = [&*with_prefix, b" ", &with_prefix].concat();
    let text = base64(b"hello world");
    for name in [&b"X-NewRelic-ID"[..], b"x-newrelic-transaction"] {
        assert_eq!(values(&[(name, &binary)]), []);
        assert_eq!(values(&[(name, &with_prefix)]), []);
        for value in [&*two, &text, b"short", b"hello world <b>"] {
            let found = values(&[(name, value)]);
            assert_eq!(found.len(), 1, "{}", value.escape_ascii());
        }
    }
    // The rule is only for these two names.
    assert_eq!(values(&[(b"x-newrelic", &binary)]).len(), 1);
}

#[test]
fn the_prefix_of_a_known_agent_is_removed_before_the_scan() {
    let agent = b"pip/21.0.1 x";
    assert_eq!(MODEL.signatures.without_agent_prefix(agent), b"x");
    // By the pattern of the model this one is clean as a whole.
    assert_eq!(values(&[(b"User-Agent", agent)]), []);
    let (found, _) = run(&[(b"User-Agent", b"pip/21.0.1 x<")], Switches::CPP);
    assert_eq!(
        (&*found[0].value, &*found[0].values),
        ("x<", &["x<".to_owned()][..])
    );
    let found = values(&[(b"User-Agent", b"pip/21.0.1 {\"a\":\"bcd\",\"e\":1}")]);
    assert_eq!(
        found,
        pairs(&[("user-agent.a", "bcd"), ("user-agent.e", "1")])
    );
}

fn token(prefix: &[u8], head: &[u8]) -> Vec<u8> {
    let head = base64(head);
    let head = head.split(|byte| *byte == b'=').next().unwrap();
    [prefix, head, b".eyJhIjoxfQ."].concat()
}

#[test]
fn a_token_without_algorithm_scores_9_and_has_type_jwt() {
    for (prefix, head) in [
        (&b"Bearer "[..], &b"{\"alg\":\"none\"}"[..]),
        (b"BEARER ", b"{ \"ALG\" :\t\"None\", \"typ\":\"JWT\"}"),
    ] {
        let value = token(prefix, head);
        let (found, report) = run(&[(b"Authorization", &value)], Switches::CPP);
        assert_eq!(found, []);
        assert_eq!(report.events, []);
        let best = report.best_after_head.unwrap();
        assert_eq!(best.location, Location::Header);
        assert_eq!(best.name, b"authorization");
        let text = [b"authorization: ", &*head.to_ascii_lowercase()].concat();
        assert_eq!(best.text, text);
        assert_eq!(
            (best.score.score, best.score.keywords),
            (9.0, vec![b"alg:none".to_vec()])
        );
        assert_eq!(best.attack_types.into_iter().collect::<Vec<_>>(), ["JWT"]);
    }
}

#[test]
fn a_token_is_merged_into_an_earlier_finding() {
    let value = token(b"Bearer ", b"{\"alg\":\"none\"}");
    let headers: [Header<'_>; 2] = [(b"accept", b"<script>"), (b"authorization", &value)];
    let alone = run(&headers[..1], Switches::CPP).1.best.unwrap();
    let best = run(&headers, Switches::CPP).1.best.unwrap();
    assert_eq!(best.name, b"authorization");
    assert_eq!(best.text, b"authorization: {\"alg\":\"none\"}?<script>");
    assert_eq!(best.score.score, alone.score.score);
    assert_eq!(best.score.scored, alone.score.scored);
    let mut keywords = alone.score.keywords;
    keywords.push(b"alg:none".to_vec());
    assert_eq!(best.score.keywords, keywords);
    let types: Vec<_> = best.attack_types.into_iter().collect();
    assert_eq!(types, ["Cross Site Scripting", "JWT"]);
}

#[test]
fn other_tokens_are_not_examined() {
    for value in [
        &token(b"Bearer ", b"{\"alg\":\"HS256\"}")[..],
        &token(b"Bearer ", b"{\"alg\":\"none1\"}"),
        b"Bearer <script>",
        b"Basic <script>",
        b"bearer",
        b"<script>",
    ] {
        let (found, report) = run(&[(b"authorization", value)], Switches::CPP);
        assert_eq!((found, report.best), (Vec::new(), None));
    }
    // Nothing can be decoded.
    for value in [&b"Bearer .abc.d"[..], b"bearer abc.d"] {
        let found = values(&[(b"authorization", value)]);
        assert_eq!(found, pairs(&[("authorization", &text(value))]));
    }
}

#[test]
fn a_short_negotiate_value_ends() {
    // Less than 8 bytes are never decoded, so the value is examined as a whole.
    for value in [&b"Negotiate "[..], b"negotiate a", b"NEGOTIATE YWJj"] {
        let found = values(&[(b"authorization", value)]);
        assert_eq!(found, pairs(&[("authorization", &text(value))]));
    }
}

/// Entry `negotiate-prefix`.
#[test]
fn the_whole_prefix_of_negotiate_is_compared() {
    let binary: Vec<u8> = (128..200).collect();
    let code = base64(&[&[0x60, 0x82, 1, 2], &*binary].concat());
    let with = |prefix: &[u8]| [prefix, &code].concat();
    assert_eq!(values(&[(b"authorization", &with(b"Negotiate "))]), []);
    let not_decoded = with(b"Negotiate <");
    assert_eq!(values(&[(b"authorization", &not_decoded)]).len(), 1);
    // Another prefix is another kind of token, which is not examined.
    for prefix in [&b"negotiate"[..], b"negotiatX ", b"negotiat "] {
        let value = [prefix, b"<script>"].concat();
        assert_eq!(values(&[(b"authorization", &value)]), []);
    }
}

#[test]
fn the_referer_has_the_parts_of_a_uri() {
    let (found, _) = run(
        &[(b"Referer", b"https://a.example/b?c=1&d=2")],
        Switches::CPP,
    );
    let found = found.into_iter();
    let found: Vec<_> = found
        .map(|value| (value.location, value.name, value.value))
        .collect();
    let row = |location, name: &str, value: &str| (location, name.to_owned(), value.to_owned());
    let expected = [
        row(Location::Referer, "", "https://a.example/b"),
        row(Location::RefererParam, "c", "1"),
        row(Location::RefererParam, "d", "2"),
    ];
    assert_eq!(found, expected);
}
