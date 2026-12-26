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
    CleanHeaders, Engine, HeaderValues, Inspection, Model, NoExceptions, NothingLearned, Report,
    RequestHead, Scan, ScanOf, Switches, Trace,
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

const EVERY: Switches = Switches {
    header_values: HeaderValues::Every,
    ..Switches::CPP
};

fn run(headers: &[Header<'_>], switches: Switches) -> (Vec<Value>, Report) {
    let (values, report) = run_with(headers, switches, Limits::default());
    assert!(report.is_complete());
    (values, report)
}

fn engine(switches: Switches, limits: Limits) -> Engine<'static> {
    Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits,
        switches,
        any_score: false,
    }
}

fn run_with(headers: &[Header<'_>], switches: Switches, limits: Limits) -> (Vec<Value>, Report) {
    let engine = engine(switches, limits);
    let head = RequestHead {
        method: b"GET",
        uri: b"",
        headers,
    };
    let mut seen = Seen::default();
    let report = Inspection::head(&engine, &head, &mut seen).finish();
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
    let (values, _) = run(&headers, EVERY);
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

/// A header, a value with a finding and one without.
const REPEATED: [(&str, &str, &str); 6] = [
    ("X-Note", "<script>alert(1)</script>", "ok"),
    ("Cookie", "a=<script>alert(1)</script>", "a=1; b=2"),
    (
        "Referer",
        "https://a.example/b?c=<script>alert(1)</script>",
        "https://a.example/b?c=1",
    ),
    ("User-Agent", "<script>alert(1)</script>", "Mozilla/5.0"),
    ("Content-Type", "<script>alert(1)</script>", "text/plain"),
    ("If-Match", "<script>alert(1)</script>", "\"abc\""),
];

#[test]
fn a_finding_in_any_value_is_the_one_it_gives_alone() {
    for (name, found, usual) in REPEATED {
        let (name, found, usual) = (name.as_bytes(), found.as_bytes(), usual.as_bytes());
        let alone = run(&[(name, found)], EVERY).1.best;
        assert!(alone.is_some(), "{}", text(name));
        assert_eq!(run(&[(name, usual)], EVERY).1.best, None);
        for values in [[found, usual], [usual, found]] {
            let headers = values.map(|value| (name, value));
            let best = run(&headers, EVERY).1.best;
            assert_eq!(best, alone, "{}: {}", text(name), text(values[0]));
        }
        // Without the switch only the last one counts.
        let best = run(&[(name, found), (name, usual)], Switches::CPP).1.best;
        assert_eq!(best, None);
    }
}

/// Here the finding is in the base and not in a parameter.
#[test]
fn a_clean_referer_keeps_the_finding_in_the_base_of_an_earlier_one() {
    let found: Header<'_> = (b"referer", b"https://a.example/<script>alert(1)</script>");
    let alone = run(&[found], EVERY).1.best;
    assert!(alone.is_some());
    let clean: Header<'_> = (b"referer", b"https://a.example/b");
    assert_eq!(run(&[clean, found], EVERY).1.best, alone);
    assert_eq!(run(&[found, clean], EVERY).1.best, alone);
}

/// The best score of the referers with the switch, and of each one alone.
fn scores(cookie: &str, referers: &[&str]) -> (f64, Vec<f64>) {
    let score = |referers: &[&str]| {
        let mut headers: Vec<Header<'_>> = vec![(b"cookie", cookie.as_bytes())];
        let referers = referers.iter();
        headers.extend(referers.map(|value| (&b"referer"[..], value.as_bytes())));
        let best = run(&headers, EVERY).1.best;
        best.map_or(0.0, |best| best.score.score)
    };
    let alone = referers.iter().map(|referer| score(&[referer]));
    (score(referers), alone.collect())
}

#[test]
fn a_later_referer_keeps_the_finding_in_a_parameter_of_an_earlier_one() {
    let found = "https://a.example/?select%27";
    let base = "https://a.example/1(a=1alert(cat)--";
    let clean = "https://a.example/;or";
    let (every, alone) = scores("", &[found, base, clean]);
    assert!(alone[0] > 0.0);
    assert_eq!((every, &alone[1..]), (alone[0], &[0.0, 0.0][..]));
}

#[test]
fn a_later_referer_keeps_the_finding_of_a_cookie() {
    let (every, alone) = scores("a=cat", &["https://a.example/or(|/", "https://a.example/"]);
    assert!(alone[1] > 0.0);
    assert!(every >= alone[1], "{every} {alone:?}");
}

#[test]
fn the_best_of_many_referers_is_the_best_that_one_has_alone() {
    const PIECES: [&str; 14] = [
        "/",
        "union",
        "'",
        "1",
        "or",
        "(",
        "|",
        "?",
        "select%27",
        ";",
        "cat",
        "=",
        "a",
        "--",
    ];
    let mut random = Random(30);
    let mut lists_with_a_finding = 0;
    for _ in 0..3000 {
        let referers: Vec<String> = (0..2 + random.below(3))
            .map(|_| {
                let pieces = (0..random.below(6)).map(|_| PIECES[random.below(PIECES.len())]);
                format!("https://a.example/{}", pieces.collect::<String>())
            })
            .collect();
        let referers: Vec<&str> = referers.iter().map(String::as_str).collect();
        let (every, alone) = scores("", &referers);
        let highest = alone.into_iter().fold(0.0, f64::max);
        assert_eq!(every, highest, "{referers:?}");
        lists_with_a_finding += usize::from(highest > 0.0);
        // With a finding before them it is at least that.
        let (every, alone) = scores("a=cat", &referers);
        let highest = alone.into_iter().fold(0.0, f64::max);
        assert!(every >= highest, "{referers:?}");
    }
    assert!(lists_with_a_finding > 300, "{lists_with_a_finding}");
}

#[test]
fn the_best_of_two_authorization_values_counts_in_both_orders() {
    let token = token(b"Bearer ", b"{\"alg\":\"none\"}");
    let token: Header<'_> = (b"authorization", &token);
    let alone = run(&[token], EVERY).1.best;
    for low in ["Negotiate =.", "Negotiate cat", "Negotiate or(=="] {
        let low: Header<'_> = (b"Authorization", low.as_bytes());
        let best = run(&[low], EVERY).1.best.unwrap();
        assert!(best.score.score < 9.0);
        assert_eq!(run(&[low, token], EVERY).1.best, alone);
        assert_eq!(run(&[token, low], EVERY).1.best, alone);
    }
}

/// The finding of another header takes in the token, as it does without a repeated header.
#[test]
fn a_repeated_authorization_is_merged_into_another_finding() {
    let token = token(b"Bearer ", b"{\"alg\":\"none\"}");
    let other: Header<'_> = (b"accept", b"<script>");
    let token: Header<'_> = (b"authorization", &token);
    let usual: Header<'_> = (b"authorization", b"Basic YQ==");
    let expected = run(&[other, token], Switches::CPP).1.best;
    for headers in [[other, token, usual], [other, usual, token]] {
        assert_eq!(run(&headers, EVERY).1.best, expected);
    }
}

#[test]
fn the_search_for_equal_values_counts_as_work() {
    let limits = Limits {
        work_bytes: 1 << 16,
        ..Limits::default()
    };
    let run = |values: &[&str]| {
        let engine = engine(EVERY, limits);
        let headers: Vec<Header<'_>> = values
            .iter()
            .map(|value| (&b"x-note"[..], value.as_bytes()))
            .collect();
        let head = RequestHead {
            method: b"GET",
            uri: b"/<script>",
            headers: &headers,
        };
        let mut seen = Seen::default();
        let report = Inspection::head(&engine, &head, &mut seen).finish();
        // What comes before the headers is examined in any case.
        assert_eq!(seen.0[0].value, "/<script>");
        assert!(report.best.is_some());
        report
    };
    assert!(run(&["1", "2"].repeat(100)).is_complete());
    let report = run(&["1", "2"].repeat(5000));
    assert_eq!(report.gaps.len(), 1);
    let gap = &report.gaps[0];
    assert_eq!(
        (gap.location, &*gap.name),
        (Location::Header, &b"x-note"[..])
    );
    // Values that repeat the one before them need no search.
    assert!(run(&["1"; 5000]).is_complete());
    assert!(run(&[&[""; 5000][..], &["1", ""], &["1"; 5000]].concat()).is_complete());
}

#[test]
fn names_in_other_case_are_the_same_name() {
    let headers: [Header<'_>; 5] = [
        (b"X-Note", b"1"),
        (b"b", b"2"),
        (b"x-note", b"1"),
        (b"X-NOTE", b"3"),
        (b"x-nOTe", b"4"),
    ];
    let (values, _) = run(&headers, EVERY);
    let values: Vec<_> = values.iter().map(|v| (&*v.name, &*v.value)).collect();
    assert_eq!(
        values,
        [
            ("b", "2"),
            ("x-note", "1"),
            ("x-note", "3"),
            ("x-note", "4")
        ]
    );
}

#[test]
fn the_order_is_the_one_of_the_request() {
    let headers: [Header<'_>; 7] = [
        (b"x-b", b"9"),
        (b"x-a", b"5"),
        (b"X-B", b"1"),
        (b"X-A", b"7"),
        (b"x-b", b"9"),
        (b"x-a", b"3"),
        (b"x-b", b"4"),
    ];
    let (values, _) = run(&headers, EVERY);
    let values: Vec<_> = values.iter().map(|value| &*value.value).collect();
    assert_eq!(values, ["5", "7", "3", "9", "1", "4"]);
}

#[test]
fn the_body_uses_the_last_content_type() {
    let form: Header<'_> = (b"Content-Type", b"multipart/form-data; boundary=B");
    let plain: Header<'_> = (b"content-type", b"text/plain");
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--B--\r\n";
    let body_values = |headers: &[Header<'_>], switches| {
        let engine = engine(switches, Limits::default());
        let head = RequestHead {
            method: b"POST",
            uri: b"",
            headers,
        };
        let mut seen = Seen::default();
        let mut inspection = Inspection::head(&engine, &head, &mut seen);
        inspection.body(body);
        assert!(inspection.finish().is_complete());
        let values = seen.0.into_iter();
        let values = values.filter(|value| value.location == Location::Body);
        values.collect::<Vec<_>>()
    };
    let (as_form, as_plain) = (
        body_values(&[form], Switches::CPP),
        body_values(&[plain], Switches::CPP),
    );
    assert_ne!(as_form, as_plain);
    for (headers, expected) in [
        (&[plain, form][..], &as_form),
        (&[form, plain], &as_plain),
        // The last one repeats the first, and is examined only once.
        (&[form, plain, form], &as_form),
        (&[plain, form, plain], &as_plain),
    ] {
        assert_eq!(&body_values(headers, EVERY), expected);
    }
}

#[test]
fn two_equal_tokens_without_algorithm_give_one_text() {
    let value = token(b"Bearer ", b"{\"alg\":\"none\"}");
    let one: [Header<'_>; 1] = [(b"authorization", &value)];
    let two: [Header<'_>; 2] = [(b"authorization", &value), (b"Authorization", &value)];
    let (values, report) = run(&two, EVERY);
    assert_eq!((values, &report), (Vec::new(), &run(&one, EVERY).1));
    assert_eq!(
        report.best.unwrap().text,
        b"authorization: {\"alg\":\"none\"}"
    );
}

#[test]
fn four_thousand_values_stay_within_the_budget() {
    let limits = Limits::default();
    let start = "a".repeat(200);
    let different: Vec<_> = (0..4000).map(|at| format!("{start}{at}")).collect();
    let headers: Vec<Header<'_>> = different
        .iter()
        .map(|value| (&b"x-note"[..], value.as_bytes()))
        .collect();
    let (values, report) = run_with(&headers, EVERY, limits);
    assert!(report.is_complete(), "{:?}", report.gaps);
    assert_eq!(values.len(), 4000);
    // Equal values count as one.
    let limits = Limits {
        work_bytes: 8192,
        ..limits
    };
    let equal: Vec<Header<'_>> = vec![(b"x-note", start.as_bytes()); 4000];
    let (values, report) = run_with(&equal, EVERY, limits);
    assert!(report.is_complete(), "{:?}", report.gaps);
    assert_eq!(values.len(), 1);
    // More than the budget allows ends as incomplete.
    let (_, report) = run_with(&headers, EVERY, limits);
    assert!(!report.is_complete());
}

/// The same numbers in each run.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end as u64) as usize
    }
}

const NAMES: [&str; 10] = [
    "X-Note",
    "Cookie",
    "Referer",
    "User-Agent",
    "Content-Type",
    "If-Match",
    "Host",
    "Authorization",
    "X<b",
    "Accept",
];
const PARTS: [&str; 12] = [
    "<script>",
    "a=1",
    ";",
    " ",
    "\"",
    "text/plain",
    "https://a.example/",
    "?",
    "Bearer ",
    "'",
    ".",
    "union select",
];

fn random_value(random: &mut Random) -> String {
    (0..random.below(6))
        .map(|_| PARTS[random.below(PARTS.len())])
        .collect()
}

#[test]
fn every_equals_last_without_repeated_headers() {
    let mut random = Random(28);
    for _ in 0..2000 {
        let mut headers = Vec::new();
        for name in NAMES {
            if random.below(3) == 0 {
                headers.push((name, random_value(&mut random)));
            }
        }
        let shift = random.below(headers.len().max(1));
        headers.rotate_left(shift);
        let headers: Vec<Header<'_>> = headers
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect();
        // Some of them end at a limit.
        let limits = Limits {
            work_bytes: 1 << (10 + random.below(17)),
            ..Limits::default()
        };
        let last = run_with(&headers, Switches::CPP, limits);
        assert_eq!(run_with(&headers, EVERY, limits), last, "{headers:?}");
    }
}

/// A second, simple way to say which values are examined.
#[test]
fn every_different_value_is_examined_once() {
    let mut random = Random(29);
    for _ in 0..500 {
        let names = ["x-a", "X-A", "x-b"];
        // Some differ only after eight bytes or in their length.
        let values = ["", "1", "2", "12", "12345678", "123456781", "123456782"];
        let headers: Vec<_> = (0..random.below(20))
            .map(|_| (names[random.below(3)], values[random.below(values.len())]))
            .collect();
        let mut expected = Vec::new();
        for name in ["x-a", "x-b"] {
            for (other, value) in &headers {
                let row = (name.to_owned(), (*value).to_owned());
                // An empty value is not examined.
                let is_there = other.eq_ignore_ascii_case(name) && !value.is_empty();
                if is_there && !expected.contains(&row) {
                    expected.push(row);
                }
            }
        }
        let headers: Vec<Header<'_>> = headers
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect();
        let (values, _) = run(&headers, EVERY);
        let values = values.into_iter().map(|value| (value.name, value.value));
        assert_eq!(values.collect::<Vec<_>>(), expected);
    }
}

fn with_rules(clean_headers: CleanHeaders) -> Switches {
    Switches {
        clean_headers,
        ..Switches::CPP
    }
}

/// None of them is taken apart, so each one is one value.
const USUAL: [Header<'_>; 5] = [
    (b"accept", b"text/html, */*;q=0.8"),
    (b"content-type", b"text/plain"),
    (b"forwarded", b"for=192.0.2.1"),
    (b"if-match", b"\"abc\""),
    // The name of a known agent at its start is removed before the scan, so there must be more.
    (b"user-agent", b"Mozilla/5.0 (X11)"),
];

/// A clean value is not examined, so the trace does not see it. This is the same for the rules of
/// the model and the strict ones.
#[test]
fn a_clean_value_is_still_shown_to_the_trace_as_before() {
    let headers = [&USUAL[..], &[(b"x-note", b"1")]].concat();
    let before = run(&headers, Switches::CPP);
    assert_eq!(before.0.len(), 1);
    assert_eq!(run(&headers, with_rules(CleanHeaders::Strict)), before);
}

#[test]
fn every_usual_value_is_scanned_with_none() {
    let (found, _) = run(&USUAL, with_rules(CleanHeaders::None));
    let found: Vec<_> = found
        .iter()
        .map(|value| (value.name.as_bytes(), value.values.len()))
        .collect();
    let expected = USUAL.map(|(name, _)| (name, 1));
    assert_eq!(found, expected);
}

#[test]
fn newrelic_headers_are_scanned_with_none() {
    let binary = base64(&[0x90, 0x91, 0x92, 0x93, 0x94].repeat(8));
    for name in [&b"x-newrelic-id"[..], b"x-newrelic-transaction"] {
        let headers = [(name, &*binary)];
        assert_eq!(run(&headers, with_rules(CleanHeaders::Strict)).0, []);
        assert_eq!(run(&headers, with_rules(CleanHeaders::None)).0.len(), 1);
    }
}

#[test]
fn a_header_with_a_strict_pattern_is_scanned_if_it_does_not_match() {
    let headers: [Header<'_>; 1] = [(b"Forwarded", b"for=<script>alert(1)</script>")];
    let (found, report) = run(&headers, with_rules(CleanHeaders::Model));
    assert_eq!((found, report.best), (Vec::new(), None));
    let (found, report) = run(&headers, with_rules(CleanHeaders::Strict));
    assert_eq!(found.len(), 1);
    assert!(report.best.is_some());
}

#[test]
fn host_is_scanned_with_none() {
    let headers: [Header<'_>; 1] = [(b"Host", b"shop.example")];
    let (found, _) = run(&headers, with_rules(CleanHeaders::None));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].values, ["shop.example"]);
    for rules in [CleanHeaders::Model, CleanHeaders::Strict] {
        assert_eq!(run(&headers, with_rules(rules)).0, []);
    }
}
