//! The tables, the steps and the examples of `docs/behaviour/deep.md`.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use oas_decode::{
    Budget, ContentType, Context, Deep, FileType, Format, Leaf, LeafSink, LearnedTypes, LimitKind,
    Limits, Location, LongValues, Note, Outcome, PartHeaders, SampleType, Samples, Skipped, Split,
    TypeSet, Window,
};
use oas_decode::{Location::*, Outcome::*};

const PART: usize = 65_536;

/// A leaf or a note that owns its texts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Leaf(Found),
    XmlEntity(Vec<u8>),
    Wbxml,
    TypeSample(Vec<u8>, Vec<u8>),
    Skipped(Vec<u8>, Skipped, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Found {
    location: Location,
    name: Vec<u8>,
    key: Vec<u8>,
    value: Vec<u8>,
    depth: u8,
    key_depth: u16,
    split: Option<Split>,
    binary: bool,
    root: Option<Format>,
    window: Window,
}

#[derive(Default)]
struct Items(Vec<Item>);

impl LeafSink for Items {
    fn leaf(&mut self, leaf: &Leaf<'_>, _budget: &mut Budget) {
        self.0.push(Item::Leaf(Found {
            location: leaf.location,
            name: leaf.name.to_vec(),
            key: leaf.key.to_vec(),
            value: leaf.value.to_vec(),
            depth: leaf.depth,
            key_depth: leaf.key_depth,
            split: leaf.split,
            binary: leaf.binary,
            root: leaf.root,
            window: leaf.window,
        }));
    }

    fn note(&mut self, _location: Location, note: &Note<'_>) {
        self.0.push(match note {
            Note::XmlEntity { name } => Item::XmlEntity(name.to_vec()),
            Note::Wbxml => Item::Wbxml,
            Note::TypeSample { name, value } => Item::TypeSample(name.to_vec(), value.to_vec()),
            Note::Skipped { name, what, bytes } => Item::Skipped(name.to_vec(), *what, *bytes),
        });
    }
}

/// Two NUL bytes are binary data. A value has the types that were learned, HTML only with a `<`.
#[derive(Default)]
struct Types {
    learned: TypeSet,
    /// The only name with learned types. `None`: all names have them.
    only: Option<&'static str>,
    /// Bytes of all names that were looked up.
    names: Cell<usize>,
}

impl Samples for Types {
    fn types(&self, value: &[u8]) -> TypeSet {
        if self.learned.contains(SampleType::HtmlInput) && !value.contains(&b'<') {
            return TypeSet::default();
        }
        self.learned
    }

    fn is_binary(&self, value: &[u8]) -> bool {
        value.iter().filter(|byte| **byte == 0).count() >= 2
    }
}

impl LearnedTypes for Types {
    fn learned(&self, _location: Location, name: &[u8]) -> TypeSet {
        self.names.set(self.names.get() + name.len());
        if self.only.is_some_and(|only| only.as_bytes() != name) {
            return TypeSet::default();
        }
        self.learned
    }
}

/// A place in a request.
#[derive(Clone, Copy)]
struct At {
    location: Location,
    name: &'static str,
    content_type: ContentType,
    boundary: bool,
    learned: Option<SampleType>,
    long_values: LongValues,
}

fn at(location: Location, name: &'static str) -> At {
    At {
        location,
        name,
        content_type: ContentType::Unknown,
        boundary: false,
        learned: None,
        long_values: LongValues::Parts,
    }
}

const BODY: At = At {
    location: Body,
    name: "",
    content_type: ContentType::Unknown,
    boundary: false,
    learned: None,
    long_values: LongValues::Parts,
};

const FORM: At = At {
    boundary: true,
    ..BODY
};

fn param() -> At {
    at(UrlParam, "q")
}

impl At {
    fn types(&self) -> Types {
        let mut types = Types::default();
        self.learned
            .into_iter()
            .for_each(|kind| types.learned.insert(kind));
        types
    }

    fn pieces<'a>(
        &self,
        pieces: impl IntoIterator<Item = &'a [u8]>,
        budget: &mut Budget,
    ) -> (Vec<Item>, Outcome) {
        let types = self.types();
        self.run(&types, pieces, budget)
    }

    fn run<'a>(
        &self,
        types: &Types,
        pieces: impl IntoIterator<Item = &'a [u8]>,
        budget: &mut Budget,
    ) -> (Vec<Item>, Outcome) {
        let context = Context {
            location: self.location,
            content_type: self.content_type,
            boundary: self.boundary.then_some(b"B"),
            samples: types,
            learned: types,
            long_values: self.long_values,
            part_headers: PartHeaders::Ignored,
        };
        let mut items = Items::default();
        let mut deep = Deep::new(self.name.as_bytes());
        for piece in pieces {
            // The caller goes on after a limit.
            let _ = deep.push(&context, piece, budget, &mut items);
        }
        let outcome = deep.finish(&context, budget, &mut items);
        (items.0, outcome)
    }

    fn items(&self, value: impl AsRef<[u8]>) -> Vec<Item> {
        let (items, outcome) = self.pieces([value.as_ref()], &mut Budget::new(Limits::default()));
        assert_eq!(outcome, Complete);
        items
    }

    /// The leaves of a value that is examined completely.
    fn found(&self, value: impl AsRef<[u8]>) -> Vec<Found> {
        leaves(self.items(value))
    }

    /// Their names and values.
    fn texts(&self, value: impl AsRef<[u8]>) -> Vec<(String, String)> {
        texts(&self.found(value))
    }

    fn limited(&self, value: impl AsRef<[u8]>, limits: Limits) -> (Vec<(String, String)>, Outcome) {
        let (items, outcome) = self.pieces([value.as_ref()], &mut Budget::new(limits));
        (texts(&leaves(items)), outcome)
    }
}

fn leaves(items: Vec<Item>) -> Vec<Found> {
    let leaf = |item| match item {
        Item::Leaf(leaf) => Some(leaf),
        _ => None,
    };
    items.into_iter().filter_map(leaf).collect()
}

/// Without the notes `TypeSample`.
fn other_notes(items: Vec<Item>) -> Vec<Item> {
    let is_note = |item: &Item| !matches!(item, Item::Leaf(_) | Item::TypeSample(..));
    items.into_iter().filter(is_note).collect()
}

fn text(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

fn texts(found: &[Found]) -> Vec<(String, String)> {
    let found = found.iter();
    found
        .map(|leaf| (text(&leaf.name), text(&leaf.value)))
        .collect()
}

fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    let pairs = pairs.iter();
    pairs
        .map(|(name, value)| (text(name.as_bytes()), text(value.as_bytes())))
        .collect()
}

/// `value` as a JSON string.
fn json_text(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn base64(value: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in value.chunks(3) {
        let bits = (0..3).fold(0_usize, |bits, at| {
            bits << 8 | group.get(at).map_or(0, |byte| usize::from(*byte))
        });
        for at in 0..4 {
            let digit = char::from(alphabet[bits >> (18 - 6 * at) & 0x3F]);
            out.push(if at <= group.len() { digit } else { '=' });
        }
    }
    out
}

fn gzip(value: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(value).unwrap();
    encoder.finish().unwrap()
}

/// SplitMix64 with a fixed start.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next()).unwrap() % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

#[test]
fn the_examples() {
    assert_eq!(
        BODY.texts(r#"{"a":"x=1&y=2"}"#),
        pairs(&[("a.x", "1"), ("a.y", "2")])
    );
    // The first 16 bytes do not look like JSON.
    assert_eq!(BODY.texts(r#"{"a":1} x"#), pairs(&[("", r#"{"a":1} x"#)]));
    let two = r#"{"a":1,"bc":"de"} x"#;
    assert_eq!(
        BODY.texts(two),
        pairs(&[("a", "1"), ("bc", "de"), ("", two)])
    );
    // Several values, one on each line.
    let lines = "{\"a\":1,\"b\":\"x\"}\n{\"a\":2,\"b\":\"y\"}\n";
    assert_eq!(
        BODY.texts(lines),
        pairs(&[("a", "1"), ("b", "x"), ("a", "2"), ("b", "y")])
    );
    assert_eq!(
        param().texts("aGVsbG8gd29ybGQ="),
        pairs(&[("q.#base64", "hello world")])
    );
    assert_eq!(
        param().texts("k=aGVsbG8gd29ybGQ="),
        pairs(&[("q.k", "hello world")])
    );
    assert_eq!(
        param().texts("a;b;c"),
        pairs(&[("q.sem", "a"), ("q.sem", "b"), ("q.sem", "c")])
    );
    assert_eq!(
        param().texts("<abcd>x</abcd>"),
        pairs(&[("q", "<abcd>x</abcd>")])
    );
    assert_eq!(param().texts("100%"), pairs(&[("q", "100%")]));
}

#[test]
fn the_own_names_of_the_decoders() {
    let learned = |kind| At {
        learned: Some(kind),
        ..param()
    };
    assert_eq!(BODY.texts("a=1&b=2"), pairs(&[("a", "1"), ("b", "2")]));
    assert_eq!(
        param().texts(r#"a={"b":[1,2]}x"#),
        pairs(&[("q.a", r#"{"b":[1,2]}x"#)])
    );
    assert_eq!(param().texts("a%20b"), pairs(&[("q", "a b")]));
    for (kind, value, name) in [
        (SampleType::Pipes, "a|b", "q.pipe"),
        (SampleType::SemicolonDelimiter, "a;b", "q.sem"),
        (SampleType::AsteriskDelimiter, "a*b", "q.asterisk"),
        (SampleType::CommaDelimiter, "a,b", "q.comma"),
        (SampleType::AmpersandDelimiter, "a&b", "q.amp"),
    ] {
        let found = learned(kind).found(value);
        assert_eq!(texts(&found), pairs(&[(name, "a"), (name, "b")]));
        // The split comes from the decoder, not from a pattern.
        assert!(found.iter().all(|leaf| leaf.split.is_none()));
    }
    assert_eq!(
        param().texts("a;b"),
        pairs(&[("q.sem", "a"), ("q.sem", "b")])
    );
    assert_eq!(
        param().texts("a|b"),
        pairs(&[("q.pipe", "a"), ("q.pipe", "b")])
    );
    assert_eq!(
        BODY.texts(r#"{"a":{"b":1},"c":[2]}"#),
        pairs(&[("a.b", "1"), ("c", "2")])
    );
    assert_eq!(
        BODY.texts("<abcd><e>x</e></abcd>"),
        pairs(&[("abcd.e", "x")])
    );
    assert_eq!(
        learned(SampleType::HtmlInput).texts("<p>hello</p>"),
        pairs(&[("q.html", "hello")])
    );
    assert_eq!(
        BODY.texts(gzip(b"hello, you")),
        pairs(&[("gzip", "hello, you")])
    );
    assert_eq!(
        BODY.texts(b"\0\0hello, you there\0"),
        pairs(&[("text", "hello, you there")])
    );
    let form = "--B\r\nContent-Disposition: form-data; name=\"f.g\"\r\n\r\nx y\r\n--B--";
    assert_eq!(FORM.texts(form), pairs(&[("f.g", "x y")]));
    let query = At {
        content_type: ContentType::GraphQl,
        ..BODY
    };
    assert_eq!(
        query.texts(r#"{user(id: "x y")}"#),
        pairs(&[("user", ""), ("id", "x y")])
    );
    assert_eq!(
        param().texts(r#""{\"a\":\"b\"}""#),
        pairs(&[("q.json_unscreened.a", "b")])
    );
    assert_eq!(
        param().texts("VVVVVVVV"),
        pairs(&[("q.#base64", "UUUUUU"), ("q", "VVVVVVVV")])
    );
}

#[test]
fn the_results_of_the_base64_test() {
    // As it is.
    assert_eq!(param().texts("password"), pairs(&[("q", "password")]));
    // Alone, also if nothing is left of it. The own name stays.
    let found = param().found("aGVsbG8gd29ybGQ=");
    assert_eq!(texts(&found), pairs(&[("q.#base64", "hello world")]));
    assert_eq!((&*found[0].key, found[0].depth), (&b"q"[..], 0));
    assert_eq!(param().texts("abcdefgh"), pairs(&[("q.#base64", "")]));
    // With a key.
    let found = param().found("k=aGVsbG8gd29ybGQ=");
    assert_eq!(texts(&found), pairs(&[("q.k", "hello world")]));
    assert_eq!((&*found[0].key, found[0].depth), (&b"q.k"[..], 1));
    assert_eq!(param().texts("k=abcdefgh"), pairs(&[("q", "k=abcdefgh")]));
    // Both.
    let found = param().found("VVVVVVVV");
    assert_eq!(
        texts(&found),
        pairs(&[("q.#base64", "UUUUUU"), ("q", "VVVVVVVV")])
    );
    assert_eq!(found[0].depth, 1);
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ";
    assert_eq!(param().texts(png), pairs(&[("q", png)]));

    // From the second byte on, only for the value of a URL.
    let url = at(Url, "");
    assert_eq!(
        url.texts("/aGVsbG8gd29ybGQ="),
        pairs(&[("#base64", "/hello world")])
    );
    assert_eq!(
        url.texts("/k=aGVsbG8gd29ybGQ="),
        pairs(&[("/k", "hello world")])
    );
    assert_eq!(url.texts("/abcdefgh"), pairs(&[("#base64", "/")]));
    assert_eq!(url.texts("/password"), pairs(&[("", "/password")]));
    assert_eq!(
        url.texts("/VVVVVVVV"),
        pairs(&[("#base64", "UUUUUU"), ("", "/VVVVVVVV")])
    );
    let path = "/aGVsbG8gd29ybGQ=";
    assert_eq!(param().texts(path), pairs(&[("q", path)]));
}

#[test]
fn the_name_takes_the_place_of_an_empty_value() {
    for location in [UrlParam, RefererParam] {
        for value in ["", "="] {
            let name = at(location, "a%20b");
            assert_eq!(name.texts(value), pairs(&[("a%20b", "a b")]));
            let encoded = at(location, "aGVsbG8gd29ybGQ");
            assert_eq!(
                encoded.texts(value),
                pairs(&[("aGVsbG8gd29ybGQ.#base64", "hello world")])
            );
        }
        assert_eq!(at(location, "").texts("="), pairs(&[("", "=")]));
    }
    assert_eq!(at(Header, "a%20b").texts(""), pairs(&[("a%20b", "")]));
    // Only at depth 1.
    assert_eq!(
        param().texts("a%20b=&c="),
        pairs(&[("q.a b", ""), ("q.c", "")])
    );
}

#[test]
fn step_1_each_value_is_a_layer() {
    let limits = |layers| Limits {
        layers,
        ..Limits::default()
    };
    // Base64 with a key, a split and a decoder.
    for value in ["k=aGVsbG8gd29ybGQ=", "a;b", "a=1&b=2"] {
        assert_eq!(param().limited(value, limits(2)).1, Complete, "{value}");
        let (_, outcome) = param().limited(value, limits(1));
        assert_eq!(outcome, Incomplete(LimitKind::Layers), "{value}");
    }
    assert_eq!(
        param().limited("a=1", limits(0)),
        (pairs(&[("q", "a=1")]), Incomplete(LimitKind::Layers))
    );
}

#[test]
fn step_2_nothing_is_no_leaf() {
    assert_eq!(BODY.items(""), []);
    assert_eq!(at(UrlParam, "").items(""), []);
    let value = "a=1&&b=2&";
    assert_eq!(BODY.texts(value), pairs(&[("a", "1"), ("b", "2")]));
    // The full name does not matter.
    let names = At {
        learned: Some(SampleType::Pipes),
        ..param()
    };
    assert_eq!(
        names.texts("a=1|b=2|"),
        pairs(&[("q.a", "1"), ("q.b", "2")])
    );
    // One of them is enough for a leaf.
    assert_eq!(BODY.texts("a=&=2"), pairs(&[("a", ""), ("", "2")]));
}

#[test]
fn step_3_names_that_are_not_taken_apart() {
    let token = "x-chkp-csrf-token";
    let own = "__fn1522082288";
    for (location, name) in [(Cookie, token), (Header, token), (Cookie, own)] {
        let one = at(location, name);
        assert_eq!(one.texts("a=1&b=2"), pairs(&[(name, "a=1&b=2")]));
    }
    for (location, name) in [(UrlParam, token), (Header, own), (UrlParam, own)] {
        let one = at(location, name);
        let (a, b) = (format!("{name}.a"), format!("{name}.b"));
        assert_eq!(one.texts("a=1&b=2"), pairs(&[(&a, "1"), (&b, "2")]));
    }
    // In a body at any depth. The full name counts.
    assert_eq!(
        BODY.texts(format!("{token}=a%3d1%26b%3d2&c={token}")),
        pairs(&[(token, "a=1&b=2"), ("c", token)])
    );
    let inner = format!("a={token}%3dx;y%26d%3d1&c=1");
    let name = format!("a.{token}.sem");
    assert_eq!(
        BODY.texts(inner),
        pairs(&[(&name, "x"), (&name, "y"), ("a.d", "1"), ("c", "1")])
    );
}

#[test]
fn step_4_the_middle_of_a_body_is_not_tested() {
    let long = "abcdefgh".repeat(3 * PART / 8);
    let names = |found: Vec<Found>| {
        let found = found.into_iter();
        let name = |leaf: Found| (text(&leaf.name), leaf.window);
        found.map(name).collect::<Vec<_>>()
    };
    let is_tested = |name: &(String, Window)| name.0.ends_with("#base64");
    let of_body = names(BODY.found(&long));
    let middle = of_body.iter().find(|(_, window)| *window == Window::Middle);
    assert_eq!(middle, Some(&(String::new(), Window::Middle)));
    assert_eq!(of_body.iter().filter(|name| is_tested(name)).count(), 2);
    let of_param = names(param().found(&long));
    assert_eq!(of_param.iter().filter(|name| is_tested(name)).count(), 3);
}

#[test]
fn step_5_a_value_that_can_be_split_is_a_sample() {
    let sample = |name: &str, value: &str| Item::TypeSample(name.into(), value.into());
    let notes = |value: &str| {
        let is_note = |item: &Item| !matches!(item, Item::Leaf(_));
        let items = param().items(value).into_iter();
        items.filter(is_note).collect::<Vec<_>>()
    };
    assert_eq!(notes("a-b"), [sample("q", "a-b")]);
    assert_eq!(notes("a<b"), []);
    assert_eq!(
        notes("a;b"),
        [("q", "a;b"), ("q.sem", "a"), ("q.sem", "b")].map(|(n, v)| sample(n, v))
    );
    // The statistics are those of the text with decoded entities, the note has the value.
    assert_eq!(notes("&#97;"), [sample("q", "&#97;")]);
    assert_eq!(notes("abcdefgh"), []);
    assert_eq!(
        notes("aGVsbG8sd29ybGQ="),
        [sample("q.#base64", "hello,world")]
    );
}

#[test]
fn step_6_utf_16() {
    let wide = |value: &str| value.bytes().flat_map(|byte| [byte, 0]).collect::<Vec<_>>();
    // At depth 1 such a text is binary data.
    assert_eq!(
        param().texts("a=h%00e%00l%00l%00o%00&b=2"),
        pairs(&[("q.a", "hello"), ("q.b", "2")])
    );
    assert_eq!(param().texts(wide(r#"{"a":1}"#)), pairs(&[("q.a", "1")]));
}

#[test]
fn step_7_escapes_in_a_cookie() {
    let cookie = at(Cookie, "c");
    // `"` keeps the escapes from being found at first.
    assert_eq!(
        cookie.texts("%7b%22a%22:\"b+c\"}"),
        pairs(&[("c.a", "b c")])
    );
    assert_eq!(
        param().texts("%7b%22a%22:\"b+c\"}"),
        pairs(&[("q", "%7b%22a%22:\"b+c\"}")])
    );
    // Without a decoder the value stays as it is.
    assert_eq!(cookie.texts("%41\"b"), pairs(&[("c", "%41\"b")]));
    // The text is tested once more for UTF-16.
    let wide: String = r#"{"a":"b"}"#.bytes().map(|b| format!("{}%00", b as char)).collect();
    assert_eq!(cookie.texts(wide), pairs(&[("c.a", "b")]));
}

#[test]
fn a_name_with_an_operator() {
    let operator = at(UrlParam, "filter[$ne]");
    let found = operator.found("a=1&b=2");
    assert_eq!(
        texts(&found),
        pairs(&[
            ("filter[$ne]", "filter[$ne]=a=1&b=2"),
            ("filter[$ne].a", "1"),
            ("filter[$ne].b", "2"),
        ])
    );
    let depths: Vec<_> = found.iter().map(|leaf| leaf.depth).collect();
    assert_eq!(depths, [0, 1, 1]);
    // Without a decoder it takes the place of the value.
    assert_eq!(
        operator.texts("x<y"),
        pairs(&[("filter[$ne]", "filter[$ne]=x<y")])
    );
    // A split is one of the value.
    assert_eq!(
        operator.texts("a;b"),
        pairs(&[("filter[$ne].sem", "a"), ("filter[$ne].sem", "b")])
    );
    // The own name counts, not the full one.
    assert_eq!(
        operator.texts(r#"{"a":{"b":"x<y"}}"#)[1..],
        pairs(&[("filter[$ne].a.b", "x<y")])
    );
    // A long value is taken as it is.
    let long = "-".repeat(PART + 1);
    assert_eq!(operator.texts(&long)[1], ("filter[$ne]".into(), "-".into()));
}

#[test]
fn a_decoder_error_reports_the_source_too() {
    let value = r#"{"a":1,"bc":"x=y&z=1"} x"#;
    let found = BODY.found(value);
    assert_eq!(
        texts(&found),
        pairs(&[("a", "1"), ("bc.x", "y"), ("bc.z", "1"), ("", value)])
    );
    assert_eq!(found[3].depth, 0);
    assert_eq!(found[3].root, Some(Format::Json));
    // Inside another value.
    let inner = r#"{"a":1,"bc":"de"} x"#;
    assert_eq!(
        BODY.texts(format!(r#"{{"k":{},"l":"m n"}}"#, json_text(inner))),
        pairs(&[("k.a", "1"), ("k.bc", "de"), ("k", inner), ("l", "m n")])
    );
}

#[test]
fn step_10_a_body_that_is_no_form() {
    assert_eq!(FORM.texts("a=1&b=2"), pairs(&[("a", "1"), ("b", "2")]));
    // The second decoder ends with an error too.
    let raw = "a=1&b=2\x7f";
    assert_eq!(
        FORM.texts(raw),
        pairs(&[("a", "1"), ("b", "2\x7f"), ("", raw)])
    );
    // Each of the conditions.
    for value in ["a=1& b=2", "a=1&b=2%c0", "a=1&b", "a=1;b=2"] {
        let found = FORM.texts(value);
        assert!(found.iter().all(|(name, _)| name != "a"), "{value}");
    }
    let json = At {
        boundary: false,
        ..FORM
    };
    assert_eq!(json.texts("a=1&b=2"), pairs(&[("a", "1"), ("b", "2")]));

    // A value of two parts is examined itself in addition.
    let long = format!("a=1&b={}", "-".repeat(PART));
    let found = FORM.found(&long);
    let expected = [
        ("a", Window::Only, 1),
        ("b", Window::Only, PART),
        ("", Window::First, PART),
        ("", Window::Last, 6),
    ];
    let found: Vec<_> = found
        .iter()
        .map(|leaf| (text(&leaf.name), leaf.window, leaf.value.len()))
        .collect();
    assert_eq!(found, expected.map(|(n, w, len)| (n.to_owned(), w, len)));
}

#[test]
fn only_later_parts_of_a_split_carry_the_split() {
    let splits = |value: &str| {
        let found = param().found(value).into_iter();
        found
            .map(|leaf| (text(&leaf.value), leaf.split))
            .collect::<Vec<_>>()
    };
    let (sem, pipe) = (Some(Split::Semicolon), Some(Split::Pipe));
    let expected = |list: &[(&str, Option<Split>)]| -> Vec<_> {
        list.iter().map(|(v, s)| ((*v).to_owned(), *s)).collect()
    };
    assert_eq!(
        splits("a;b;c"),
        expected(&[("a", None), ("b", sem), ("c", sem)])
    );
    assert_eq!(splits("a|b"), expected(&[("a", None), ("b", pipe)]));
    // Empty pieces count for the index.
    assert_eq!(splits(";a;b"), expected(&[("a", sem), ("b", sem)]));
    assert_eq!(splits("|a||b|"), expected(&[("a", pipe), ("b", pipe)]));
    // Only empty pieces: they are no leaves, and the value is none either.
    assert_eq!(splits(";;"), []);
    // What is inside a piece does not carry it.
    let decoded = splits("a;k=aGVsbG8gd29ybGQ=");
    assert_eq!(decoded, expected(&[("a", None), ("hello world", None)]));
    // The piece itself does, also if it was decoded.
    let decoded = splits("a;aGVsbG8gd29ybGQ=");
    assert_eq!(decoded, expected(&[("a", None), ("hello world", sem)]));
    // The statistics see the entity, the split sees the value.
    assert_eq!(
        splits("a&#59;b"),
        expected(&[("a", None), ("59", sem), ("b", sem)])
    );
    // Not in a URL, and not with other bytes.
    assert_eq!(at(Url, "url").texts("a;b"), pairs(&[("url", "a;b")]));
    assert_eq!(param().texts("a;b<"), pairs(&[("q", "a;b<")]));
}

#[test]
fn step_12_a_name_before_json() {
    // The pairs are malformed because of the control character, then the text is examined.
    let value = "a={\"bcdefgh\":\"ij\x01\"}x";
    let found = param().found(value);
    let json = "{\"bcdefgh\":\"ij\x01\"}x";
    assert_eq!(
        texts(&found)[0],
        ("q.a.bcdefgh".to_owned(), "ij\\x01".to_owned())
    );
    let whole = found.iter().filter(|leaf| leaf.value == value.as_bytes());
    assert_eq!(whole.count(), 0);
    let itself = found.iter().filter(|leaf| leaf.value == json.as_bytes());
    assert_eq!(itself.count(), 2);
    // A match with an empty name and an empty value.
    let list = "a=[\"\x01\",2]xyz";
    let found = param().found(list);
    assert_eq!(found.last().unwrap().value, list.as_bytes());
}

#[test]
fn step_13_a_leaf_has_a_name_or_a_text() {
    assert_eq!(BODY.texts("x y"), pairs(&[("", "x y")]));
    let header = at(Header, "h");
    assert_eq!(header.texts(""), pairs(&[("h", "")]));
    let expected = Found {
        location: Header,
        name: b"h".to_vec(),
        key: b"h".to_vec(),
        value: b"x y".to_vec(),
        depth: 0,
        key_depth: 2,
        split: None,
        binary: false,
        root: None,
        window: Window::Only,
    };
    assert_eq!(header.found("x y"), [expected]);
}

#[test]
fn a_limit_inside_a_nested_value_reports_the_source_and_is_incomplete() {
    let limits = Limits {
        fields: 3,
        ..Limits::default()
    };
    // `k`, `x` and `y` are three fields.
    let value = r#"{"k":"x=1&y=2&z=3"}"#;
    assert_eq!(
        BODY.limited(value, limits),
        (
            pairs(&[("k.x", "1"), ("k.y", "2"), ("k", "x=1&y=2&z=3")]),
            Incomplete(LimitKind::Fields)
        )
    );
    // The value around it ends without an error, so it is no leaf. The next one is still there.
    let limits = Limits {
        depth: 2,
        ..Limits::default()
    };
    let value = r#"{"k":"[[[1]]]","l":"x=1&y=2"}"#;
    assert_eq!(
        BODY.limited(value, limits),
        (
            pairs(&[("k", "[[[1]]]"), ("l.x", "1"), ("l.y", "2")]),
            Incomplete(LimitKind::Depth)
        )
    );
}

#[test]
fn a_limit_in_the_choice_keeps_the_value() {
    let body = At {
        content_type: ContentType::Json,
        ..BODY
    };
    // The JSON decoder counts on its own here, up to 65,535 levels.
    let levels = "[".repeat(PART);
    let value = format!(r#"{{"query":"{levels}","b":"x=1&y=2"}}"#);
    assert_eq!(
        body.limited(value, Limits::default()),
        (
            pairs(&[("query", &levels), ("b.x", "1"), ("b.y", "2")]),
            Incomplete(LimitKind::Depth)
        )
    );
}

#[test]
fn names_and_locations_are_right_after_an_error_in_an_earlier_value() {
    let bad = r#"{"a":{"bcdef":"ghijkl",}"#;
    let value = format!(r#"{{"k":{},"l":"x=1&y=2"}}"#, json_text(bad));
    let found = BODY.found(value);
    let names: Vec<_> = found
        .iter()
        .map(|leaf| (text(&leaf.name), leaf.depth, leaf.key_depth, leaf.location))
        .collect();
    let expected = [
        ("k.a.bcdef", 2, 3),
        ("k", 1, 2),
        ("l.x", 2, 3),
        ("l.y", 2, 3),
    ];
    assert_eq!(
        names,
        expected.map(|(name, depth, keys)| (name.to_owned(), depth, keys, Body))
    );
}

/// `text` in so many layers of Base64, each with the key `k`.
fn layers(text: &str, count: usize) -> String {
    (0..count).fold(text.to_owned(), |value, _| {
        format!("k={}", base64(value.as_bytes()))
    })
}

#[test]
fn the_ninth_layer_is_a_leaf_and_incomplete() {
    let mut budget = Budget::new(Limits::default());
    let mut run = |value: &str| {
        let (items, outcome) = param().pieces([value.as_bytes()], &mut budget);
        let found = leaves(items);
        let depths: Vec<_> = found.iter().map(|leaf| leaf.depth).collect();
        (texts(&found), depths, outcome)
    };
    let pair = "a=x y&b=2";
    // The pair is in the seventh layer, its fields are in the eighth.
    let name = "q.k.k.k.k.k.k";
    let (a, b) = (format!("{name}.a"), format!("{name}.b"));
    assert_eq!(
        run(&layers("a=x%20y&b=2", 6)),
        (pairs(&[(&a, "x y"), (&b, "2")]), vec![7, 7], Complete)
    );
    let limit = Incomplete(LimitKind::Layers);
    let name = format!("{name}.k.k");
    assert_eq!(
        run(&layers(pair, 8)),
        (pairs(&[(&name, pair)]), vec![8], limit)
    );
    // The limit stays hit.
    assert_eq!(run("a=1&b=2"), (pairs(&[("q", "a=1&b=2")]), vec![0], limit));
    assert_eq!(run(""), (pairs(&[("q", "")]), vec![0], limit));
}

/// `text` with so many layers of percent encoding around it. Only the `%` are encoded.
fn percent_layers(text: &str, count: usize) -> String {
    (0..count).fold(text.to_owned(), |value, _| value.replace('%', "%25"))
}

#[test]
fn a_value_that_stays_the_same_is_complete() {
    // Its decoder gives the same text again in each layer. One more layer would change nothing.
    let last = |at: At, value: &str| {
        let found = at.found(value);
        assert_eq!(found.len(), 1, "{value}");
        assert_eq!(found[0].depth, 8, "{value}");
        texts(&found).remove(0)
    };
    let leaf = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    for value in ["%4", "100%", "a/b%%"] {
        assert_eq!(last(BODY, value), leaf("", value));
        assert_eq!(last(param(), value), leaf("q", value));
    }
    // The statistics see a `|` that the split does not find. Here the name gets longer.
    let name = format!("q{}", ".pipe".repeat(8));
    assert_eq!(last(param(), "a&#124;b"), leaf(&name, "a&#124;b"));
    // The values after it are taken apart as usual.
    let found = BODY.found(r#"{"k":"100%","l":"x=1&y=2"}"#);
    let expected = pairs(&[("k", "100%"), ("l.x", "1"), ("l.y", "2")]);
    assert_eq!(texts(&found), expected);
    // An own name with an operator that repeats.
    let found = at(UrlParam, "x[$ne]").found("{bcdef:12}");
    assert_eq!(found.last().unwrap().depth, 8);
}

#[test]
fn a_value_that_still_changes_in_the_ninth_layer_is_incomplete() {
    let limit = Incomplete(LimitKind::Layers);
    let run = |value: &str| param().limited(value, Limits::default());
    let expected = (pairs(&[("q", "aA")]), Complete);
    assert_eq!(run(&percent_layers("a%41", 6)), expected);
    let expected = (pairs(&[("q", "aA")]), limit);
    assert_eq!(run(&percent_layers("a%41", 7)), expected);
    let expected = (pairs(&[("q", "a%41")]), limit);
    assert_eq!(run(&percent_layers("a%41", 8)), expected);
    // The value around it was Base64. Its text did not go through the Base64 test itself.
    let text = base64(b"hello-world-100%");
    assert_eq!(run(&layers(&text, 6)).1, Complete);
    let (found, outcome) = run(&layers(&text, 7));
    assert_eq!((&*found[0].1, outcome), ("hello-world-100%", limit));
}

#[test]
fn only_the_same_value_in_the_same_place_is_a_repetition() {
    let limit = Incomplete(LimitKind::Layers);
    let run = |at: At, value: &str| at.limited(value, Limits::default()).1;
    // The own name changes from `k` to `pipe`.
    assert_eq!(run(param(), &layers("a&#124;b", 6)), Complete);
    assert_eq!(run(param(), &layers("a&#124;b", 7)), limit);
    // The value around it has more than one part.
    let long = format!("a&#124;b{}", "a".repeat(PART));
    let nested = (0..7).fold(long, |value, _| {
        format!(r#"{{"pipe":{}}}"#, json_text(&value))
    });
    assert_eq!(run(BODY, &nested), limit);
    // Another text of the same length, as long as its gzip data.
    let mut random = Random(27);
    let digits = loop {
        let count = 30 + random.below(40);
        let digits: Vec<u8> = (0..count).map(|_| random.pick(b"01234567")).collect();
        if gzip(&digits).len() == count {
            break digits;
        }
    };
    let nested = (0..8).fold(digits, |value, _| gzip(&value));
    assert_eq!(BODY.limited(nested, Limits::default()).1, limit);
    // At depth 2 a cookie can have a text before JSON, at depth 1 it can not.
    let limits = |layers| Limits {
        layers,
        ..Limits::default()
    };
    let cookie = At {
        learned: Some(SampleType::HtmlInput),
        ..at(Cookie, "html")
    };
    let value = r#"x-{"abc":"d e"}<"#;
    assert_eq!(cookie.limited(value, limits(1)).1, limit);
    let name = "html.html.abc";
    assert_eq!(cookie.found(value)[0].name, name.as_bytes());
}

#[test]
fn the_comparison_with_the_value_around_it_counts_as_work() {
    let mut budget = Budget::new(Limits::default());
    let value = [&b"100%"[..]];
    assert_eq!(param().pieces(value, &mut budget).1, Complete);
    let mut limits = Limits {
        work_bytes: counted("work", &budget) as u64,
        ..Limits::default()
    };
    assert_eq!(param().limited("100%", limits).1, Complete);
    // Without it nobody knows whether the value would change.
    limits.work_bytes -= 1;
    let outcome = param().limited("100%", limits).1;
    assert_eq!(outcome, Incomplete(LimitKind::Layers));
}

#[test]
fn a_name_with_other_learned_types_is_no_repetition() {
    let run = |count: usize| {
        let name = format!("q{}", ".pipe".repeat(count));
        let mut types = Types {
            only: Some(name.leak()),
            ..Types::default()
        };
        types.learned.insert(SampleType::AsteriskDelimiter);
        let mut budget = Budget::new(Limits::default());
        param().run(&types, [&b"a&#124;b"[..]], &mut budget).1
    };
    // In the ninth layer the name is the one that was learned.
    assert_eq!(run(8), Incomplete(LimitKind::Layers));
    assert_eq!(run(9), Complete);
}

#[test]
fn a_complete_value_has_the_same_leaves_with_more_layers() {
    let mut random = Random(26);
    let (mut complete, mut deeper) = (0, 0);
    for _ in 0..40_000 {
        let (at, value) = (random_place(&mut random), random_value(&mut random));
        let layers = 1 + random.below(7) as u8;
        let run = |layers| {
            let limits = Limits {
                layers,
                ..Limits::default()
            };
            let (items, outcome) = at.pieces([&*value], &mut Budget::new(limits));
            let found = leaves(items);
            let depth = found.iter().map(|leaf| leaf.depth).max();
            // A value whose decoder ends with an error each time is a leaf in each layer.
            let values: BTreeSet<_> = found.into_iter().map(|leaf| leaf.value).collect();
            (values, outcome, depth)
        };
        let (values, outcome, depth) = run(layers);
        if outcome != Complete {
            continue;
        }
        let more = run(layers + 5);
        assert_eq!(
            (more.0, more.1),
            (values, Complete),
            "{} {layers} {:?}",
            value.escape_ascii(),
            at.location
        );
        complete += 1;
        deeper += u32::from(more.2 != depth);
    }
    assert!(complete > 10_000 && deeper > 300, "{complete} {deeper}");
}

#[test]
fn a_long_value_is_cut_into_windows_of_65536_bytes() {
    use Window::{First, Last, Middle, Only};
    let cases: [(usize, &[(Window, usize)]); 6] = [
        (PART - 1, &[(Only, PART - 1)]),
        (PART, &[(Only, PART)]),
        (PART + 1, &[(First, PART), (Last, 1)]),
        (70_000, &[(First, PART), (Last, 4_464)]),
        (131_072, &[(First, PART), (Last, PART)]),
        (
            200_000,
            &[(First, PART), (Middle, PART), (Middle, PART), (Last, 3_392)],
        ),
    ];
    for (length, expected) in cases {
        let value = "-".repeat(length);
        // Of the request itself, and inside another value.
        let inner = format!(r#"{{"a":"{value}"}}"#);
        for (found, depth) in [(BODY.found(&value), 0), (BODY.found(&inner), 1)] {
            let windows: Vec<_> = found
                .iter()
                .map(|leaf| (leaf.window, leaf.value.len()))
                .collect();
            assert_eq!(windows, expected, "{length}");
            assert!(found.iter().all(|leaf| leaf.depth == depth));
        }
    }
    // One more byte decides, and nothing is reported before it.
    let types = Types::default();
    let context = Context {
        location: Body,
        content_type: ContentType::Unknown,
        boundary: None,
        samples: &types,
        learned: &types,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
    };
    let (mut budget, mut items) = (Budget::new(Limits::default()), Items::default());
    let mut deep = Deep::new(b"");
    deep.push(&context, &[b'-'; PART], &mut budget, &mut items)
        .unwrap();
    assert_eq!(items.0, []);
    deep.push(&context, b"-", &mut budget, &mut items).unwrap();
    assert_eq!(leaves(items.0)[0].window, First);
}

#[test]
fn the_decoder_is_chosen_from_the_first_65536_bytes() {
    let text_value = "-".repeat(100_000);
    let value = format!(r#"{{"a":"{text_value}","b":"x=1&y=2"}}"#);
    let whole = BODY.found(&value);
    let names: Vec<_> = whole.iter().map(|leaf| text(&leaf.name)).collect();
    assert_eq!(names, ["a", "a", "b.x", "b.y"]);
    let mut budget = Budget::new(Limits::default());
    let (items, outcome) = BODY.pieces(value.as_bytes().chunks(1000), &mut budget);
    assert_eq!((leaves(items), outcome), (whole, Complete));
    // What would choose another decoder comes too late.
    let late = format!("{}&a=1&b=2", "-".repeat(PART));
    let found = BODY.found(&late);
    assert_eq!(found.len(), 2);
    assert_eq!(found[1].value, b"&a=1&b=2");
}

#[test]
fn a_long_value_with_an_error_at_its_end() {
    let value = format!(r#"{{"a":"{}"]"#, "-".repeat(PART));
    let found = BODY.found(&value);
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].value.len(), PART);
    assert_eq!(
        (found[1].window, found[2].window),
        (Window::First, Window::Last)
    );
    let joined = [&*found[1].value, &*found[2].value].concat();
    assert_eq!(joined, value.as_bytes());
    // Each part is as it is, so the last one is not split.
    let value = format!(r#"{{"a":"{}"}};b;c"#, "-".repeat(PART - 8));
    let found = BODY.found(&value);
    let last = found.last().unwrap();
    assert_eq!((&*last.value, last.window), (&b";b;c"[..], Window::Last));
}

#[test]
fn each_part_of_a_long_value_has_its_own_name() {
    // Only the first part is Base64. The second one ends the text in the JSON, but not the object.
    for key in [
        "k",
        "keyname",
        "a name that is longer than the one of Base64",
    ] {
        let mut first = format!(r#"{{"{key}":"{}"#, "a b".repeat(PART / 4));
        first.truncate(PART / 4 * 3);
        let value = format!("{}\"<a b>\"", base64(first.as_bytes()));
        assert_eq!(value.len(), PART + 7);
        let found = param().found(&value);
        let names: Vec<_> = found
            .iter()
            .filter(|leaf| leaf.depth == 0)
            .map(|leaf| (text(&leaf.name), text(&leaf.key), leaf.window))
            .collect();
        let expected = [("q.#base64", "q", Window::First), ("q", "q", Window::Last)];
        let expected = expected.map(|(name, key, window)| (name.into(), key.into(), window));
        assert_eq!(names, expected, "{key}");
        // The second part gave the value inside, under its own name.
        assert_eq!(found.len(), 3);
        assert_eq!(
            (text(&found[0].name), found[0].depth),
            (format!("q.{key}"), 1)
        );
    }
}

#[test]
fn the_second_decoder_is_chosen_with_the_name_of_the_first_part() {
    // The first part is Base64 of pairs. The types were learned for its name. The second part has a
    // value with a name of its own, which is examined before the second decoder.
    let first = format!("a=1&b={}", "-".repeat(PART / 4 * 3 - 6));
    let first = base64(first.as_bytes());
    assert_eq!(first.len(), PART);
    for key in ["k", "a_name_that_is_longer_than_base64"] {
        let value = format!("{first}{key}=aGVsbG8gd29ybGQ=");
        let mut types = Types {
            only: Some("#base64"),
            ..Types::default()
        };
        types.learned.insert(SampleType::Pipes);
        let mut budget = Budget::new(Limits::default());
        let (items, _) = FORM.run(&types, [value.as_bytes()], &mut budget);
        let found = leaves(items);
        let root = Format::UrlEncoded {
            separator: b'|',
            percent: true,
            plus: true,
        };
        let last = found.last().unwrap();
        assert_eq!((last.root, last.depth), (Some(root), 0), "{key}");
        let names: Vec<_> = found
            .iter()
            .filter(|leaf| leaf.depth == 0)
            .map(|leaf| text(&leaf.name))
            .collect();
        assert_eq!(names, ["#base64", ""], "{key}");
    }
}

#[test]
fn the_fields_of_the_second_decoder_are_inside_the_last_part() {
    // Only the last part is Base64.
    let first = format!("a=1&b={}", "-".repeat(PART - 6));
    let found = FORM.found(format!("{first}aGVsbG8gd29ybGQ="));
    let names: Vec<_> = found
        .iter()
        .map(|leaf| (text(&leaf.name), leaf.depth, leaf.window))
        .collect();
    let expected = [
        ("#base64.a", 1, Window::Only),
        ("#base64.b", 1, Window::First),
        ("#base64.b", 1, Window::Last),
        ("", 0, Window::First),
        ("#base64", 0, Window::Last),
    ];
    let expected = expected.map(|(name, depth, window)| (name.to_owned(), depth, window));
    assert_eq!(names, expected);
}

#[test]
fn json_of_600_kib_inside_a_json_text_is_complete() {
    let long = "-".repeat(600 * 1024);
    let inner = format!(r#"{{"b":"{long}"}}"#);
    let value = format!(r#"{{"a":{}}}"#, json_text(&inner));
    let found = BODY.found(value);
    assert!(found.iter().all(|leaf| leaf.name == b"a.b"));
    assert_eq!(found.len(), long.len().div_ceil(PART));
    let joined: Vec<u8> = found.into_iter().flat_map(|leaf| leaf.value).collect();
    assert_eq!(joined, long.as_bytes());
}

#[test]
fn an_empty_part_is_not_the_end() {
    let mut budget = Budget::new(Limits::default());
    let pieces: [&[u8]; 6] = [b"", b"a=1", b"", b"2&b", b"", b"=3"];
    let (items, outcome) = BODY.pieces(pieces, &mut budget);
    assert_eq!(outcome, Complete);
    assert_eq!(texts(&leaves(items)), pairs(&[("a", "12"), ("b", "3")]));
}

#[test]
fn an_external_entity_is_a_note() {
    let xml = r#"<!DOCTYPE a [<!ENTITY x SYSTEM "file:///x">]><a>v w</a>"#;
    let items = BODY.items(xml);
    assert_eq!(texts(&leaves(items.clone())), pairs(&[("a", "v w")]));
    assert_eq!(other_notes(items), [Item::XmlEntity(Vec::new())]);
    let value = format!(r#"{{"k":{}}}"#, json_text(xml));
    let notes = other_notes(BODY.items(value));
    assert_eq!(notes, [Item::XmlEntity(b"k".to_vec())]);
}

#[test]
fn skipped_content_is_a_note() {
    let sensor = r#"{"sensor_data":"abc"}"#;
    let skipped = Item::Skipped(Vec::new(), Skipped::SensorData, 21);
    assert_eq!(BODY.items(sensor), [skipped]);
    // A file in a form.
    let pdf = "%PDF-1.4 \0\0 abc %%EOF";
    let form = format!("--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{pdf}\r\n--B--");
    let skipped = Item::Skipped(b"f".to_vec(), Skipped::Pdf, pdf.len() as u64);
    assert_eq!(FORM.items(form), [skipped]);
    // A file that Base64 gives.
    let png = [
        b"\x89PNG\r\n\x1a\n",
        &b"some text ".repeat(9)[..],
        b"IEND\xaeB`\x82",
    ]
    .concat();
    let value = format!("base64,{}", base64(&png));
    let what = Skipped::File(FileType::Png);
    let skipped = Item::Skipped(b"q.#base64".to_vec(), what, png.len() as u64);
    assert_eq!(param().items(value), [skipped]);
    // WBXML.
    let items = BODY.items(b"\x01\0\0\0");
    assert_eq!(items[0], Item::Wbxml);
    assert_eq!(texts(&leaves(items)), pairs(&[("text", "")]));
}

#[test]
fn a_binary_decoder_marks_all_leaves_inside_it() {
    let value = b"\0\0{\"abcdef\":\"x<y\",\"b\":2}\0";
    let found = BODY.found(value);
    assert_eq!(
        texts(&found),
        pairs(&[("text.abcdef", "x<y"), ("text.b", "2")])
    );
    assert!(found.iter().all(|leaf| leaf.binary));
    assert!(found.iter().all(|leaf| leaf.root == Some(Format::Binary)));
    // Not those around it or after it.
    let form = [
        &b"--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\0\0hello, you there\0"[..],
        b"\r\n--B\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nx y\r\n--B--",
    ];
    let found = FORM.found(form.concat());
    let binary: Vec<_> = found
        .iter()
        .map(|leaf| (text(&leaf.name), leaf.binary))
        .collect();
    assert_eq!(
        binary,
        [("f.text".to_owned(), true), ("g".to_owned(), false)]
    );
}

#[test]
fn the_key_depth_counts_the_names() {
    let depths = |at: At, value: &str| {
        let found = at.found(value).into_iter();
        found
            .map(|leaf| (text(&leaf.name), leaf.depth, leaf.key_depth))
            .collect::<Vec<_>>()
    };
    let one = |name: &str, depth, key_depth| vec![(name.to_owned(), depth, key_depth)];
    // The value of the request itself.
    assert_eq!(depths(at(Url, ""), "/a<b"), one("", 0, 1));
    assert_eq!(depths(at(Referer, ""), "/a<b"), one("", 0, 1));
    assert_eq!(depths(BODY, "a<b"), one("", 0, 1));
    assert_eq!(depths(at(Url, "url"), "a<b"), one("url", 0, 2));
    assert_eq!(depths(at(UrlParam, ""), "a<b"), one("", 0, 2));
    assert_eq!(depths(param(), "a<b"), one("q", 0, 2));
    // Names of a decoder, also empty ones.
    assert_eq!(depths(param(), r#"{"a":{"b":"x<y"}}"#), one("q.a.b", 1, 3));
    assert_eq!(depths(param(), "a%20b"), one("q", 1, 3));
    // `#base64` only as a name of its own.
    assert_eq!(depths(param(), "aGVsbG8gd29ybGQ="), one("q.#base64", 0, 2));
    let both = depths(param(), "VVVVVVVV");
    assert_eq!(both, [one("q.#base64", 1, 3), one("q", 0, 2)].concat());
    // An empty name before another one gives a dot.
    assert_eq!(depths(at(Url, ""), "/onload%3d"), one(".#base64", 1, 2));
    let pairs = depths(BODY, "%61=x%2by%26b=2");
    assert_eq!(pairs, [one(".a", 2, 3), one(".b", 2, 3)].concat());
    assert_eq!(
        depths(at(UrlParam, ""), "a=x<y&=2")[0],
        (".a".to_owned(), 1, 3)
    );
    assert_eq!(depths(BODY, "aGVsbG8gd29ybGQ="), one("#base64", 0, 1));
}

const FRAGMENTS: &[&[u8]] = &[
    b"a",
    b"=",
    b"&",
    b";",
    b"|",
    b"%",
    b"%20",
    b"%7b",
    b"{\"a\":",
    b"\"",
    b"}",
    b"[",
    b"]",
    b",",
    b"{\"a\":\"",
    b"\\\"",
    b"\\",
    b"1",
    b" ",
    b"+",
    b"\0",
    b"\0\0",
    b"<ab>",
    b"</ab>",
    b"<",
    b"\x01",
    b"aGVsbG8gd29ybGQ=",
    b"k=aGVsbG8gd29ybGQ=",
    b"VVVVVVVV",
    b"base64,",
    b"x[$ne]=",
    b"&#59;",
    b"--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n",
    b"\r\n--B--",
    b"a=1&b=2",
    b"/",
    b"{\"sensor_data\":\"",
    b"%c0",
    b"\xc3\xbc",
    b"-{",
    b"a={\"bcdef\":\"gh\"}",
    b"x-chkp-csrf-token=",
];

fn random_value(random: &mut Random) -> Vec<u8> {
    let count = random.below(14);
    let parts: Vec<&[u8]> = (0..count).map(|_| random.pick(FRAGMENTS)).collect();
    match random.below(12) {
        0 => gzip(&parts.concat()),
        1 => base64(&parts.concat()).into_bytes(),
        // Around the border of two parts.
        2 => [&b"-".repeat(PART - 20)[..], &parts.concat()].concat(),
        3 => [b"{\"a\":\"", &b"-".repeat(PART - 20)[..], &parts.concat()].concat(),
        // Some of them have more than seven layers.
        4 => (0..random.below(10)).fold(parts.concat(), |value, _| {
            format!("k={}", base64(&value)).into_bytes()
        }),
        _ => parts.concat(),
    }
}

fn random_place(random: &mut Random) -> At {
    let places = [
        BODY,
        FORM,
        param(),
        at(UrlParam, ""),
        at(UrlParam, "x[$ne]"),
        at(Url, ""),
        at(Cookie, "c"),
        at(Header, "h"),
    ];
    let learned = [
        None,
        None,
        Some(SampleType::Pipes),
        Some(SampleType::HtmlInput),
    ];
    At {
        learned: random.pick(&learned),
        ..random.pick(&places)
    }
}

/// Defaults with one or two small limits.
fn random_limits(random: &mut Random) -> Limits {
    let mut limits = Limits::default();
    for _ in 0..random.below(3) {
        let small = random.below(60);
        let bytes = random.pick(&[small, small * 40, small * 4000]) as u64;
        match random.below(7) {
            0 => limits.body_bytes = bytes,
            1 => limits.depth = small as u16 % 6,
            2 => limits.fields = small as u32 % 12,
            3 => limits.layers = small as u8 % 8,
            4 => limits.output_bytes = bytes,
            5 => limits.ratio = small as u32 % 3,
            _ => limits.work_bytes = bytes * 4,
        }
    }
    limits
}

#[test]
fn every_cut_gives_the_same_leaves() {
    let mut random = Random(22);
    let (mut complete, mut incomplete) = (0, 0);
    for _ in 0..20_000 {
        let (at, value) = (random_place(&mut random), random_value(&mut random));
        let limits = random_limits(&mut random);
        let mut budget = Budget::new(limits);
        let whole = at.pieces([&*value], &mut budget);
        let (mut pieces, mut rest) = (Vec::new(), &*value);
        // Small pieces near the start and the end, one long one between them.
        while !rest.is_empty() {
            let long = rest.len() > 200 && random.below(8) == 0;
            let most = if long { rest.len() - 100 } else { 7 };
            let (piece, after) = rest.split_at(random.below(most + 1).min(rest.len()));
            pieces.push(piece);
            rest = after;
        }
        let mut other = Budget::new(limits);
        let cut = at.pieces(pieces, &mut other);
        assert!(whole == cut, "{}: {limits:?}", value.escape_ascii());
        // All counters, the open levels and layers too.
        assert_eq!(format!("{budget:?}"), format!("{other:?}"));
        match whole.1 {
            Incomplete(_) => incomplete += 1,
            _ => complete += 1,
        }
    }
    assert!(
        complete > 3000 && incomplete > 3000,
        "{complete} {incomplete}"
    );
}

/// A text that `base64` makes `length` bytes long.
fn words(length: usize) -> Vec<u8> {
    let bytes = b"word ".iter().copied().cycle();
    bytes.take(length / 4 * 3).collect()
}

#[test]
fn a_value_that_gets_shorter_does_not_hit_the_ratio() {
    let header = at(Header, "x-a");
    for length in [66_668, 120_000, 800_000] {
        let decoded = words(length);
        let value = base64(&decoded);
        assert_eq!(value.len(), length);
        for at in [BODY, header] {
            // `found` expects that the value is complete.
            let found = at.found(&value);
            // The middle parts of a body are not decoded, see step 4.
            if length < 2 * PART || at.location == Header {
                let joined: Vec<u8> = found.into_iter().flat_map(|leaf| leaf.value).collect();
                assert!(joined == decoded, "{:?}, {length} bytes", at.location);
            }
        }
    }
}

#[test]
fn a_small_value_that_grows_in_layers_hits_the_ratio() {
    let of_length = |mib: usize| gzip(&vec![b'a'; mib * 1024 * 1024]);
    let twice = gzip(&of_length(8));
    assert!(twice.len() < 200, "{}", twice.len());
    for value in [of_length(1), of_length(8), twice] {
        let (_, outcome) = BODY.limited(&value, Limits::default());
        assert_eq!(outcome, Incomplete(LimitKind::Ratio), "{}", value.len());
    }
}

#[test]
fn the_ratio_does_not_depend_on_cuts_around_65536_bytes() {
    let mut random = Random(26);
    let (mut complete, mut hit) = (0, 0);
    for round in 0..400 {
        // One to three parts, and lengths at which a part is just full.
        let length = PART * (1 + round % 3) + random.pick(&[0, 4, 8, 20_000]);
        // Base64 gets shorter. Pairs inside pairs grow while they are read.
        let value = if random.below(2) == 0 {
            base64(&words(length)).into_bytes()
        } else {
            let pairs = format!("a=x%3D{}%26y%3D2&", "word".repeat(200)).into_bytes();
            pairs.into_iter().cycle().take(length).collect()
        };
        let limits = Limits {
            ratio: random.below(3) as u32,
            ..Limits::default()
        };
        let at = random.pick(&[BODY, param()]);
        let mut budget = Budget::new(limits);
        let whole = at.pieces([&*value], &mut budget);
        let near = |random: &mut Random| {
            let end = PART * (1 + random.below(3));
            (end + random.below(9) - 4).min(value.len())
        };
        let mut cuts = [0; 6].map(|_| near(&mut random));
        cuts.sort_unstable();
        let (mut pieces, mut from) = (Vec::new(), 0);
        for to in cuts.into_iter().chain([value.len()]) {
            pieces.push(&value[from..to]);
            from = to;
        }
        let mut other = Budget::new(limits);
        assert!(whole == at.pieces(pieces, &mut other), "{length}: {cuts:?}");
        assert_eq!(format!("{budget:?}"), format!("{other:?}"));
        match whole.1 {
            Incomplete(kind) => {
                assert_eq!(kind, LimitKind::Ratio);
                hit += 1;
            }
            _ => complete += 1,
        }
    }
    assert!(complete > 100 && hit > 50, "{complete} {hit}");
}

#[test]
fn each_open_layer_and_level_is_closed() {
    let mut random = Random(23);
    for _ in 0..20_000 {
        let (at, value) = (random_place(&mut random), random_value(&mut random));
        let mut budget = Budget::new(random_limits(&mut random));
        let _ = at.pieces([&*value], &mut budget);
        let budget = format!("{budget:?}");
        assert!(budget.contains(" depth: 0, depth_hit"), "{budget}");
        assert!(budget.contains(" layers: 0, layers_hit"), "{budget}");
    }
}

/// What a budget has counted, such as `fields`.
fn counted(what: &str, budget: &Budget) -> usize {
    let text = format!("{budget:?}");
    let count = text.rsplit(&format!(" {what}: ")).next().unwrap();
    count.split(',').next().unwrap().parse().unwrap()
}

#[test]
fn there_are_no_more_leaves_than_fields() {
    let mut random = Random(24);
    let mut most = 0;
    for _ in 0..20_000 {
        let (at, value) = (random_place(&mut random), random_value(&mut random));
        if value.len() > PART {
            continue;
        }
        let limits = random_limits(&mut random);
        let mut budget = Budget::new(limits);
        let (items, _) = at.pieces([&*value], &mut budget);
        let found = leaves(items);
        // A field inside can be decoded to more than one part.
        let parts = found
            .iter()
            .filter(|leaf| matches!(leaf.window, Window::Middle | Window::Last));
        let count = found.len() - parts.count();
        let fields = counted("fields", &budget).min(limits.fields as usize);
        assert!(count <= fields + 1, "{}: {count}", value.escape_ascii());
        most = most.max(count);
    }
    assert!(most > 10, "{most}");
}

#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let mut random = Random(25);
    let digits: Vec<u8> = (0..100_000).map(|_| random.pick(b"01234567")).collect();
    let long = gzip(&digits);
    let cases: [(&[u8], Limits, LimitKind); 10] = [
        (
            b"a=1&b=2",
            Limits {
                body_bytes: 3,
                ..all
            },
            LimitKind::Body,
        ),
        (b"[[1]]", Limits { depth: 1, ..all }, LimitKind::Depth),
        (b"a=1&b=2", Limits { fields: 1, ..all }, LimitKind::Fields),
        // Pieces, a Base64 text and a value after a name count too.
        (b"a;b", Limits { fields: 1, ..all }, LimitKind::Fields),
        (
            b"aGVsbG8gd29ybGQ=",
            Limits { fields: 0, ..all },
            LimitKind::Fields,
        ),
        (
            b"k=aGVsbG8gd29ybGQ=",
            Limits { fields: 0, ..all },
            LimitKind::Fields,
        ),
        (b"a=1&b=2", Limits { layers: 1, ..all }, LimitKind::Layers),
        (
            b"a=1&b=2",
            Limits {
                output_bytes: 3,
                ..all
            },
            LimitKind::Output,
        ),
        (&long, Limits { ratio: 1, ..all }, LimitKind::Ratio),
        (
            b"a=1&b=2",
            Limits {
                work_bytes: 30,
                ..all
            },
            LimitKind::Work,
        ),
    ];
    for (value, limits, kind) in cases {
        let (found, outcome) = BODY.limited(value, limits);
        assert_eq!(outcome, Incomplete(kind), "{limits:?}");
        // The value itself, or its text, was examined too.
        assert!(!found.is_empty(), "{limits:?}");
        let source = text(value);
        let has_source = found.iter().any(|(_, value)| *value == source);
        assert!(
            has_source || kind == LimitKind::Layers,
            "{limits:?} {found:?}"
        );
        assert_eq!(BODY.limited(value, all).1, Complete);
    }
}

#[test]
fn long_names_count_as_work_for_each_value() {
    let name = "n".repeat(40_000);
    let values = "&b=2".repeat(2_000);
    let value = format!(
        "{name}=x%3d1%26y%3d1{}&c=1",
        values.replace('&', "%26").replace('=', "%3d")
    );
    let types = Types::default();
    let mut budget = Budget::new(Limits::default());
    let (items, outcome) = BODY.run(&types, [value.as_bytes()], &mut budget);
    assert_eq!(outcome, Incomplete(LimitKind::Work));
    // Every value is still there.
    assert_eq!(leaves(items).len(), 2_003);
    let most = usize::try_from(Limits::default().work_bytes).unwrap();
    assert!(types.names.get() <= most + name.len());
}

#[test]
fn references_count_as_work() {
    let run = |unit: &str| {
        let value = unit.repeat((1024 * 1024) / unit.len());
        BODY.limited(value, Limits::default()).1
    };
    // Each `&` needs a search in the table of names.
    assert_eq!(run("&l;"), Incomplete(LimitKind::Work));
    // Without `;` and `#` there is no search.
    assert_eq!(run("&l "), Complete);
    assert_eq!(run("<l; "), Complete);
}

#[test]
fn a_limit_anywhere_in_a_long_value_loses_nothing() {
    let inner = "x-".repeat(PART);
    let json = format!(r#"{{"a":"{inner}"}}"#);
    // The pairs would end without an error if the last part was missing.
    let pairs = format!("a=&b={inner}");
    // The first decoder needs a boundary, the second one finds the pairs.
    let form = format!("a=1&b={inner}");
    let both = format!("1{inner}");
    let cases = [
        (BODY, &json, &inner, ""),
        (BODY, &pairs, &inner, ""),
        (FORM, &form, &both, &form),
    ];
    for (at, value, fields, body) in cases {
        let (mut complete, mut of_body) = (0, 0);
        for work_bytes in (0..1_600_000).step_by(9_973) {
            let limits = Limits {
                work_bytes,
                ..Limits::default()
            };
            let (items, outcome) = at.pieces([value.as_bytes()], &mut Budget::new(limits));
            let found = leaves(items);
            let joined = |depth: u8| {
                let found = found.iter().filter(|leaf| leaf.depth == depth);
                let values: Vec<_> = found.map(|leaf| &*leaf.value).collect();
                values.concat()
            };
            if outcome == Complete {
                complete += 1;
                assert_eq!(joined(1), fields.as_bytes());
                assert_eq!(joined(0), body.as_bytes());
            } else {
                assert_eq!(outcome, Incomplete(LimitKind::Work));
                // Either the field is whole, or the body is there.
                let is_body = joined(0) == value.as_bytes();
                assert!(is_body || joined(1) == fields.as_bytes(), "{work_bytes}");
                of_body += u32::from(is_body);
            }
        }
        assert!(complete > 10 && of_body > 10, "{complete} {of_body}");
    }
    // The second decoder does not get a layer.
    let limits = Limits {
        layers: 1,
        ..Limits::default()
    };
    let (found, outcome) = FORM.limited(&form, limits);
    assert_eq!(outcome, Incomplete(LimitKind::Layers));
    let (first, last) = form.split_at(PART);
    let (last, end) = last.split_at(PART);
    assert_eq!(found, self::pairs(&[("", first), ("", last), ("", end)]));
}

/// `at` with parts that overlap.
fn overlapping(at: At, bytes: usize) -> At {
    At {
        long_values: LongValues::Overlapping { bytes },
        ..at
    }
}

/// A text without a repetition, which no decoder takes.
fn numbers(length: usize) -> String {
    let mut text: String = (0..=length / 8).map(|at| format!("{at:07} ")).collect();
    text.truncate(length);
    text
}

/// The leaves without the bytes that they have from the part before.
fn without_overlap(mut found: Vec<Found>, bytes: usize) -> Vec<Found> {
    for leaf in &mut found {
        if matches!(leaf.window, Window::Middle | Window::Last) {
            leaf.value.drain(..bytes);
        }
    }
    found
}

/// The leaves without an overlap of 1,024 bytes, and without the ones that are there only for a
/// border. Also gives the number of these.
fn without_borders(found: Vec<Found>, parts: &[Found]) -> (Vec<Found>, usize) {
    let all = found.len();
    let mut rest = Vec::new();
    for (leaf, plain) in found.iter().zip(without_overlap(found.clone(), 1024)) {
        let is_part = parts.get(rest.len()) == Some(&plain);
        let is_border = leaf.window != Window::Only && leaf.value.len() <= 2 * 1024;
        if is_part || !is_border {
            rest.push(plain);
        }
    }
    let borders = all - rest.len();
    (rest, borders)
}

#[test]
fn windows_overlap_by_1024_bytes() {
    use Window::{First, Last, Middle, Only};
    type Place = (Window, usize, usize);
    let cases: [(usize, &[Place]); 5] = [
        (PART, &[(Only, 0, PART)]),
        (PART + 1, &[(First, 0, PART), (Last, 64_512, PART + 1)]),
        (70_000, &[(First, 0, PART), (Last, 64_512, 70_000)]),
        (2 * PART, &[(First, 0, PART), (Last, 64_512, 2 * PART)]),
        (
            200_000,
            &[
                (First, 0, PART),
                (Middle, 64_512, 2 * PART),
                (Middle, 130_048, 3 * PART),
                (Last, 195_584, 200_000),
            ],
        ),
    ];
    let body = overlapping(BODY, 1024);
    for (length, windows) in cases {
        let value = numbers(length);
        let expected: Vec<_> = windows
            .iter()
            .map(|(window, start, end)| (*window, value[*start..*end].to_owned()))
            .collect();
        let windows = |found: Vec<Found>| -> Vec<_> {
            let found = found.into_iter();
            found
                .map(|leaf| (leaf.window, String::from_utf8(leaf.value).unwrap()))
                .collect()
        };
        assert!(windows(body.found(&value)) == expected, "{length}");
        let inner = format!(r#"{{"a":"{value}"}}"#);
        assert!(windows(body.found(&inner)) == expected, "{length}");
    }
    // A decoder had the parts before they were leaves.
    let value = format!(r#"{{"a":"{}"]"#, numbers(PART));
    let found = body.found(&value);
    let last = found.last().unwrap();
    assert_eq!((last.depth, last.window), (0, Last));
    assert_eq!(last.value, value.as_bytes()[PART - 1024..]);
}

#[test]
fn an_overlap_is_shorter_than_a_part() {
    let value = numbers(150_000);
    assert!(overlapping(BODY, 0).items(&value) == BODY.items(&value));
    let half = overlapping(BODY, PART / 2).items(&value);
    for bytes in [PART, PART + 1, usize::MAX] {
        assert!(overlapping(BODY, bytes).items(&value) == half, "{bytes}");
    }
    let most = overlapping(BODY, PART - 1).found(&value);
    assert_eq!(most[1].value, value.as_bytes()[1..2 * PART]);
}

#[test]
fn the_overlap_of_a_decoded_part_is_the_raw_text() {
    let encoded = base64(numbers(PART / 4 * 3).as_bytes());
    assert_eq!(encoded.len(), PART);
    let decoded = numbers(PART / 4 * 3);
    let raw = &encoded[PART - 1024..];
    let url = overlapping(param(), 1024);
    // After a decoded part.
    let found = url.found(format!("{encoded}<a b>"));
    let expected = pairs(&[("q.#base64", &decoded), ("q", &format!("{raw}<a b>"))]);
    assert!(texts(&found) == expected);
    // Before a decoded part. The raw text on the border is a leaf too.
    let plain = numbers(PART);
    let found = url.found(format!("{plain}aGVsbG8gd29ybGQ="));
    let end = &plain[PART - 1024..];
    let border = format!("{end}aGVsbG8gd29ybGQ=");
    let joined = format!("{end}hello world");
    assert!(texts(&found) == pairs(&[("q", &plain), ("q", &border), ("q.#base64", &joined)]));
    assert_eq!(found[1].window, Window::Last);
}

#[test]
fn a_border_before_a_part_that_is_taken_apart_is_a_leaf() {
    let plain = numbers(PART);
    let long = "x".repeat(2_000);
    for end in [
        "a;b;c",
        "k=aGVsbG8gd29ybGQ=",
        r#"a={"bcdef":"gh"}"#,
        &format!("{long};b"),
        &format!("{long}|b"),
    ] {
        let value = format!("{plain}{end}");
        let mut found = overlapping(param(), 1024).items(&value);
        let is_border =
            |item: &Item| matches!(item, Item::Leaf(leaf) if leaf.window == Window::Last);
        let at = found.iter().position(is_border).unwrap();
        // It has at most 1,024 bytes of each part.
        let border = &value[PART - 1024..value.len().min(PART + 1024)];
        let expected = Found {
            location: UrlParam,
            name: b"q".to_vec(),
            key: b"q".to_vec(),
            value: border.into(),
            depth: 0,
            key_depth: 2,
            split: None,
            binary: false,
            root: None,
            window: Window::Last,
        };
        assert_eq!(found.remove(at), Item::Leaf(expected), "{end}");
        // All else is as with `Parts`.
        assert!(found == param().items(&value), "{end}");
        assert!(leaves(found).len() > 1, "{end}");
    }
}

#[test]
fn a_border_has_a_leaf_also_beside_a_decoder() {
    // The decoder does not get the second part, which is a name and a decoded value.
    let first = format!(r#"{{"a":"{}"#, numbers(PART - 6));
    let value = format!("{first}k=aGVsbG8gd29ybGQ=");
    let border = format!("{}k=aGVsbG8gd29ybGQ=", &first[PART - 1024..]);
    let found = overlapping(BODY, 1024).texts(&value);
    assert!(found.contains(&(String::new(), text(border.as_bytes()))));
    // After an error the parts are leaves, also the raw start of a decoded one.
    let value = format!(r#"{first}{}"#, "aGVsbG8gd29ybGQ=");
    let border = format!("{}aGVsbG8gd29ybGQ=", &first[PART - 1024..]);
    let found = overlapping(BODY, 1024).texts(&value);
    assert!(found.contains(&(String::new(), text(border.as_bytes()))));
}

#[test]
fn a_border_leaf_counts_as_work_and_output() {
    let value = format!("{}{};b", numbers(PART), "x".repeat(2_000));
    let counts = |at: At, limits| {
        let mut budget = Budget::new(limits);
        let (items, outcome) = at.pieces([value.as_bytes()], &mut budget);
        let output = counted("output", &budget) + counted("repeated", &budget);
        (items, outcome, counted("work", &budget), output)
    };
    let all = Limits::default();
    let (_, _, work, output) = counts(param(), all);
    let (_, outcome, more_work, more_output) = counts(overlapping(param(), 1024), all);
    assert_eq!(outcome, Complete);
    assert_eq!(more_work, work + 2 * 1024);
    assert_eq!(more_output, output + 2 * 1024);
    let limits = Limits {
        work_bytes: more_work as u64 - 1,
        ..all
    };
    let (_, outcome, ..) = counts(overlapping(param(), 1024), limits);
    assert_eq!(outcome, Incomplete(LimitKind::Work));
}

#[test]
fn the_parts_without_their_overlap_are_the_value() {
    let mut random = Random(30);
    let lengths = [PART, PART + 1, 2 * PART, 2 * PART + 1];
    let more: Vec<_> = (0..40).map(|_| random.below(5 * PART)).collect();
    for length in lengths.into_iter().chain(more) {
        let any = random.below(PART);
        let bytes = random.pick(&[1, 64, 1024, any]);
        let value = numbers(length);
        let found = without_overlap(overlapping(BODY, bytes).found(&value), bytes);
        let joined: Vec<u8> = found.into_iter().flat_map(|leaf| leaf.value).collect();
        assert!(joined == value.as_bytes(), "{length} {bytes}");
    }
    // Also inside other values and after an error: all else is as with `Parts`.
    let (mut long, mut borders) = (0, 0);
    for _ in 0..5_000 {
        let (at, value) = (random_place(&mut random), random_value(&mut random));
        let budget = || Budget::new(Limits::default());
        let (parts, outcome) = at.pieces([&*value], &mut budget());
        let (items, other) = overlapping(at, 1024).pieces([&*value], &mut budget());
        assert_eq!(outcome, other);
        assert_eq!(other_notes(items.clone()), other_notes(parts.clone()));
        let (found, parts) = (leaves(items), leaves(parts));
        long += usize::from(found != parts);
        let (found, extra) = without_borders(found, &parts);
        borders += extra;
        assert!(found == parts, "{}", value.escape_ascii());
    }
    assert!(long > 300, "{long}");
    assert!(borders > 10, "{borders}");
}

#[test]
fn the_windows_do_not_depend_on_the_pieces() {
    let mut random = Random(31);
    let (mut complete, mut incomplete) = (0, 0);
    for _ in 0..4_000 {
        let bytes = random.pick(&[0, 1, 64, 1024, PART / 2, PART]);
        let at = overlapping(random_place(&mut random), bytes);
        let mut value = random_value(&mut random);
        if value.len() < PART {
            // Up to four parts.
            let start = numbers(random.below(3 * PART));
            value = [start.as_bytes(), &value].concat();
        }
        let limits = random_limits(&mut random);
        let mut budget = Budget::new(limits);
        let whole = at.pieces([&*value], &mut budget);
        let (mut pieces, mut rest) = (Vec::new(), &*value);
        while !rest.is_empty() {
            let most = random.pick(&[0, 7, 1024, PART + 1, 2 * PART]);
            let (piece, after) = rest.split_at(random.below(most + 1).min(rest.len()));
            pieces.push(piece);
            rest = after;
        }
        let mut other = Budget::new(limits);
        let cut = at.pieces(pieces, &mut other);
        assert!(whole == cut, "{bytes} {limits:?}");
        assert_eq!(format!("{budget:?}"), format!("{other:?}"));
        match whole.1 {
            Incomplete(_) => incomplete += 1,
            _ => complete += 1,
        }
    }
    assert!(
        complete > 500 && incomplete > 500,
        "{complete} {incomplete}"
    );
}

#[test]
fn the_overlap_counts_as_work_and_output() {
    let value = numbers(4 * PART);
    let counts = |at: At, limits| {
        let mut budget = Budget::new(limits);
        let (items, outcome) = at.pieces([value.as_bytes()], &mut budget);
        let output = counted("output", &budget) + counted("repeated", &budget);
        (items, outcome, counted("work", &budget), output)
    };
    let all = Limits::default();
    let (_, _, work, output) = counts(BODY, all);
    let (whole, outcome, more_work, more_output) = counts(overlapping(BODY, 1024), all);
    assert_eq!(outcome, Complete);
    assert_eq!(more_work, work + 3 * 1024);
    assert_eq!(more_output, output + 3 * 1024);
    // One byte less is a limit. No leaf is missing or shorter then.
    let less = |n: usize| n as u64 - 1;
    let of_work = Limits {
        work_bytes: less(more_work),
        ..all
    };
    let of_output = Limits {
        output_bytes: less(more_output),
        ..all
    };
    for (limits, kind) in [(of_work, LimitKind::Work), (of_output, LimitKind::Output)] {
        let (items, outcome, ..) = counts(overlapping(BODY, 1024), limits);
        assert_eq!(outcome, Incomplete(kind));
        assert!(items == whole, "{kind:?}");
    }
}
