//! The bodies of whole requests, taken apart down to their leaves. The answers are from the C++
//! agent.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_decode::{
    Budget, ContentType, ContentTypeHeader, Context, Deep, Leaf, LeafSink, LearnedTypes, LimitKind,
    Limits, Location, LongValues, Note, Outcome, PartHeaders, Skipped, Split, TypeSet,
};
use oas_engine::{Learned, Signatures, filter_key};
use oas_eval::golden::read_lines;
use oas_eval::learned::TestLearned;
use oas_eval::oracle::{OracleRequest, Place, Record};
use oas_eval::requests::RequestCase;
use serde_json::Value;

const PART: usize = 65_536;
/// What C++ reports for an entity with a system id.
const ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";
const CSRF_TOKEN: &[u8] = b"x-chkp-csrf-token";

fn file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| {
    let model = File::open(file("../../testdata/waap.data.gz")).unwrap();
    let model = serde_json::from_reader(GzDecoder::new(model)).unwrap();
    Signatures::from_json(&model).unwrap()
});

/// A leaf, a note that stands for a record, or a record of C++.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Found {
    /// C++ can report other texts than the names of `Location`.
    location: String,
    name: Vec<u8>,
    value: Vec<u8>,
    binary: bool,
    split: Option<Split>,
    /// A note has none.
    depth: Option<u32>,
}

impl Found {
    fn is_same(&self, other: &Self, with_depth: bool) -> bool {
        let depths = self.depth.zip(other.depth);
        (&self.location, &self.name, &self.value) == (&other.location, &other.name, &other.value)
            && (self.binary, self.split) == (other.binary, other.split)
            && depths.is_none_or(|(one, other)| !with_depth || one == other)
    }
}

fn are_same(one: &[Found], other: &[Found], with_depth: bool) -> bool {
    let mut both = one.iter().zip(other);
    one.len() == other.len() && both.all(|(one, other)| one.is_same(other, with_depth))
}

impl From<&Record> for Found {
    fn from(record: &Record) -> Self {
        Self {
            location: record.location.clone(),
            name: record.name.clone(),
            value: record.value.clone(),
            binary: record.binary,
            split: record.split.map(Split::from),
            depth: Some(record.depth),
        }
    }
}

#[derive(Default)]
struct Leaves(Vec<Found>);

impl LeafSink for Leaves {
    fn leaf(&mut self, leaf: &Leaf<'_>, _budget: &mut Budget) {
        self.0.push(Found {
            location: leaf.location.name().to_owned(),
            name: leaf.name.to_vec(),
            value: leaf.value.to_vec(),
            binary: leaf.binary,
            split: leaf.split,
            depth: Some(leaf.depth.into()),
        });
    }

    fn note(&mut self, location: Location, note: &Note<'_>) {
        let (name, value) = match note {
            Note::XmlEntity { name } => (name.to_vec(), ENTITY),
            Note::Skipped { name, what, .. } => {
                let last: &[u8] = match what {
                    Skipped::Pdf => b"PDF",
                    Skipped::File(_) => b"BinaryFileSkip",
                    Skipped::SensorData => b"SENSOR_DATA",
                };
                let dot: &[u8] = if name.is_empty() { b"" } else { b"." };
                ([name, dot, last].concat(), &b""[..])
            }
            Note::Wbxml | Note::TypeSample { .. } => return,
        };
        self.0.push(Found {
            location: location.name().to_owned(),
            name,
            value: value.to_vec(),
            binary: false,
            split: None,
            depth: None,
        });
    }
}

struct Types<'a> {
    learned: &'a TestLearned,
    uri: &'a [u8],
}

impl LearnedTypes for Types<'_> {
    fn learned(&self, location: Location, name: &[u8]) -> TypeSet {
        let key = filter_key(location, name, self.uri, b"");
        self.learned.types(&key)
    }
}

/// A body and what both sides found in it.
struct Compared {
    id: u64,
    body: Vec<u8>,
    outcome: Outcome,
    ours: Vec<Found>,
    cpp: Vec<Found>,
}

fn decode(case: &RequestCase, learned: &TestLearned) -> (Vec<Found>, Outcome) {
    let headers = case.headers.iter().rev();
    let mut headers = headers.filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"));
    let mut budget = Budget::new(Limits::default());
    let header = headers.next().map(|(_, value)| value);
    let header = header.map(|value| ContentTypeHeader::parse(value, &mut budget).unwrap());
    let (content_type, boundary) = header.map_or_else(Default::default, |header| {
        let is_multipart = header.kind == ContentType::Multipart;
        (header.kind, header.boundary.filter(|_| is_multipart))
    });
    let types = Types {
        learned,
        uri: &case.uri,
    };
    let context = Context {
        location: Location::Body,
        content_type,
        boundary: boundary.as_deref(),
        samples: &*SIGNATURES,
        learned: &types,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
    };
    let mut leaves = Leaves::default();
    let mut deep = Deep::new(b"");
    // The outcome names the limit too.
    let _ = deep.push(&context, &case.body(), &mut budget, &mut leaves);
    let outcome = deep.finish(&context, &mut budget, &mut leaves);
    (leaves.0, outcome)
}

/// The bodies of a file that C++ examined to the end.
fn compare(name: &str, learned: &TestLearned) -> Vec<Compared> {
    let cases: Vec<RequestCase> = read_lines(&format!("{name}.cases"));
    let answers: Vec<OracleRequest> = read_lines(&format!("{name}.oracle"));
    assert_eq!(cases.len(), answers.len());
    let mut compared = Vec::new();
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!(case.id, answer.id);
        assert!(!answer.is_unusable());
        let body = case.body();
        if body.is_empty() || answer.stage2.end.is_none() {
            continue;
        }
        let (ours, outcome) = decode(case, learned);
        let records = answer.values.iter();
        let records = records.filter(|record| record.stage == Place::Body);
        compared.push(Compared {
            id: case.id,
            body,
            outcome,
            ours,
            cpp: records.map(Found::from).collect(),
        });
    }
    compared
}

/// The bodies that are not equal, in groups.
#[derive(Default)]
struct Groups {
    bodies: usize,
    equal: usize,
    /// Only the depth differs.
    depth: Vec<Compared>,
    incomplete: Vec<Compared>,
    other: BTreeMap<u64, Compared>,
}

fn group(compared: Vec<Compared>) -> Groups {
    let mut groups = Groups {
        bodies: compared.len(),
        ..Groups::default()
    };
    for one in compared {
        if one.outcome != Outcome::Complete {
            groups.incomplete.push(one);
        } else if are_same(&one.ours, &one.cpp, true) {
            groups.equal += 1;
        } else if are_same(&one.ours, &one.cpp, false) {
            groups.depth.push(one);
        } else {
            groups.other.insert(one.id, one);
        }
    }
    groups
}

/// Checks the bodies over a limit and returns the ids for each one.
///
/// At too many levels, only the body itself is there. At too many layers, all our leaves are
/// compared with what `nested` expects for eight layers, and all records of C++ with
/// `nested_of_cpp`.
fn over_a_limit(incomplete: &[Compared]) -> (Vec<u64>, Vec<u64>) {
    let (mut depth, mut layers) = (Vec::new(), Vec::new());
    for one in incomplete {
        if one.outcome == Outcome::Incomplete(LimitKind::Depth) {
            depth.push(one.id);
            assert_eq!(one.ours, [leaf("", &one.body, 0)], "{}", one.id);
            continue;
        }
        assert_eq!(one.outcome, Outcome::Incomplete(LimitKind::Layers));
        layers.push(one.id);
        assert_eq!(one.ours, nested(&one.body, 8), "{}", one.id);
        assert_eq!(one.cpp, nested_of_cpp(&one.body), "{}", one.id);
    }
    (depth, layers)
}

/// What C++ has for a value that is at least seven times inside another one.
fn nested_of_cpp(body: &[u8]) -> Vec<Found> {
    assert!(["name-restored", "depth-lost", "eighth-layer"].map(is_listed) == [true; 3]);
    // `eighth-layer`: the value in the eighth layer is a leaf.
    let leaves = nested(body, 7).into_iter().map(|mut leaf| {
        let depth = leaf.depth.unwrap();
        if leaf.name.ends_with(b"b") {
            // `name-restored`: C++ keeps names of values that are closed already.
            let more: &[u8] = if depth == 7 { b"a." } else { b"a.a." };
            leaf.name = [more, &leaf.name].concat();
        }
        // `depth-lost`: C++ counts one more in the eighth layer.
        leaf.depth = Some(if depth == 7 { 8 } else { depth });
        leaf
    });
    leaves.collect()
}

/// The leaves of a value that is `count` times inside another one. Each time it is the only field
/// `a` of an object, or the field `a` of a query that ends with `&b=2`. The last one is a leaf as
/// it is.
fn nested(body: &[u8], count: usize) -> Vec<Found> {
    let mut text = String::from_utf8(body.to_vec()).unwrap();
    // From the inside to the outside: the fields `b` come after everything in the field `a`.
    let mut leaves = Vec::new();
    for depth in 1..=count {
        if text.starts_with('{') {
            let object: BTreeMap<String, String> = serde_json::from_str(&text).unwrap();
            assert_eq!(object.len(), 1);
            text = object["a"].clone();
        } else {
            let fields = query(text.as_bytes());
            let [(a, value), (b, two)] = &*fields else {
                unreachable!("{} fields", fields.len());
            };
            assert_eq!((&**a, &**b, &**two), ("a", "b", "2"));
            let name = format!("{}b", "a.".repeat(depth - 1));
            leaves.insert(0, leaf(&name, "2", u32::try_from(depth).unwrap()));
            text = unescape(value);
        }
    }
    let name = vec!["a"; count].join(".");
    leaves.insert(0, leaf(&name, text, u32::try_from(count).unwrap()));
    leaves
}

/// Decodes each `%XX` once.
fn unescape(text: &str) -> String {
    let mut pieces = text.split('%');
    let mut out = pieces.next().unwrap().to_owned();
    for piece in pieces {
        let (code, rest) = piece.split_at(2);
        out.push(char::from(u8::from_str_radix(code, 16).unwrap()));
        out.push_str(rest);
    }
    out
}

/// A leaf of ours, and at which depth C++ has it.
type Row<'a> = (&'a str, &'a [u8], u32, Option<u32>);

/// Bodies with a value that ends with a cut escape, and all their leaves.
///
/// The escape stays, so the value is decoded in each layer until the last one, and nothing more is
/// left to decode. C++ leaves the escape out after one layer. It has no field if only a digit is
/// left of the value.
fn cut_escapes(other: &mut BTreeMap<u64, Compared>, rows: &[(u64, &[Row<'_>])]) {
    for (id, rows) in rows {
        let one = take(other, "percent-cut-escape", &[*id]).remove(0);
        let ours: Vec<_> = rows
            .iter()
            .map(|(name, value, depth, _)| leaf(name, value, *depth))
            .collect();
        assert_eq!(one.ours, ours, "{id}");
        let cpp = rows.iter().filter_map(|(name, value, _, depth)| {
            let value = if *value == b"100%" { b"100" } else { *value };
            depth.map(|depth| leaf(name, value, depth))
        });
        assert_eq!(one.cpp, cpp.collect::<Vec<_>>(), "{id}");
    }
}

/// A leaf without a split that is not from binary data.
fn leaf(name: &str, value: impl AsRef<[u8]>, depth: u32) -> Found {
    Found {
        location: "body".to_owned(),
        name: name.into(),
        value: value.as_ref().to_vec(),
        binary: false,
        split: None,
        depth: Some(depth),
    }
}

/// The parts of a value.
fn parts(name: &str, value: impl AsRef<[u8]>, depth: u32) -> Vec<Found> {
    let parts = value.as_ref().chunks(PART);
    parts.map(|part| leaf(name, part, depth)).collect()
}

fn is_listed(id: &str) -> bool {
    let files = std::fs::read_dir(file("../../docs/differences")).unwrap();
    let mut texts = files.map(|file| std::fs::read_to_string(file.unwrap().path()).unwrap());
    texts.any(|text| {
        text.lines()
            .any(|line| line.strip_prefix("## ") == Some(id))
    })
}

/// Joins records that follow one another with the same name and depth.
fn joined(records: &[Found]) -> Vec<Found> {
    let mut joined = Vec::<Found>::new();
    for record in records {
        match joined.last_mut() {
            Some(last)
                if (&last.location, &last.name, last.depth)
                    == (&record.location, &record.name, record.depth) =>
            {
                last.value.extend(&record.value);
            }
            _ => joined.push(record.clone()),
        }
    }
    joined
}

/// Names and values of a simple query.
fn query(text: &[u8]) -> Vec<(String, String)> {
    let text = std::str::from_utf8(text).unwrap().replace('+', " ");
    let pairs = text.split('&').map(|pair| pair.split_once('=').unwrap());
    pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

/// The data of each part of a simple form.
fn form(text: &[u8]) -> Vec<(String, String)> {
    let text = std::str::from_utf8(text).unwrap();
    let parts = text
        .split("--B")
        .skip(1)
        .filter(|part| *part != "--" && *part != "--\r\n");
    let parts = parts.map(|part| {
        let (head, data) = part.split_once("\r\n\r\n").unwrap();
        let name = head.split('"').nth(1).unwrap();
        (
            name.to_owned(),
            data.strip_suffix("\r\n").unwrap().to_owned(),
        )
    });
    parts.collect()
}

/// What a body holds, read in a simple way.
fn fields(body: &[u8]) -> Vec<Found> {
    let fields: Vec<(String, String)> = if body.starts_with(b"{") {
        let object: Value = serde_json::from_slice(body).unwrap();
        let mut fields = Vec::new();
        for (name, value) in object.as_object().unwrap() {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            fields.push((name.clone(), text));
        }
        fields
    } else if body.starts_with(b"--B") {
        form(body)
    } else if body.contains(&b'=') {
        query(body)
    } else {
        return parts("", body, 0);
    };
    let fields = fields.iter();
    fields
        .flat_map(|(name, value)| parts(name, value, 1))
        .collect()
}

#[test]
fn request() {
    let mut groups = group(compare("request", &TestLearned::default()));
    assert_eq!(groups.bodies, 1879);
    assert_eq!(groups.equal, 1817);

    // Only the depth: C++ counts one more for this name in a body, and in the eighth layer.
    let ids: Vec<_> = groups.depth.iter().map(|one| one.id).collect();
    assert_eq!(ids, [1852, 1883, 1884, 3090, 3095]);
    for one in &groups.depth {
        // Two values with exactly eight layers.
        if [1852, 3090].contains(&one.id) {
            assert_eq!(one.ours, nested(&one.body, 7), "{}", one.id);
            assert_eq!(one.cpp, nested_of_cpp(&one.body), "{}", one.id);
            continue;
        }
        let mut records = one.cpp.clone();
        for record in &mut records {
            if record.name == CSRF_TOKEN {
                record.depth = record.depth.map(|depth| depth - 1);
            }
        }
        assert_ne!(records, one.cpp);
        assert_eq!(records, one.ours, "{}", one.id);
    }

    let (depth, layers) = over_a_limit(&groups.incomplete);
    assert_eq!(depth, [213, 1875, 1876, 1877]);
    assert_eq!(
        layers,
        [1855, 1857, 1858, 1860, 1861, 1863, 1864, 1866, 3091]
    );

    let other = &mut groups.other;
    assert_eq!(other.len(), 44);
    // A query with exactly eight layers.
    let one = take(other, "name-restored", &[1854]).remove(0);
    assert_eq!(one.ours, nested(&one.body, 7));
    assert_eq!(one.cpp, nested_of_cpp(&one.body));
    xml_entries(other);
    names(other);
    borders(other);
    value_not_lost(other);
    url_raw_byte(other);
    percent_cut_escape(other);
    let left: Vec<_> = other.keys().collect();
    assert!(left.is_empty(), "{left:?}");
}

/// Takes the bodies with these ids. `entry` must be listed.
fn take(other: &mut BTreeMap<u64, Compared>, entry: &str, ids: &[u64]) -> Vec<Compared> {
    assert!(is_listed(entry), "{entry}");
    ids.iter().map(|id| other.remove(id).unwrap()).collect()
}

fn xml_entries(other: &mut BTreeMap<u64, Compared>) {
    // A reference to an unknown entity stays. C++ leaves it out.
    for one in take(other, "xml-reference-kept", &[1575, 1711, 1712, 1713, 1714]) {
        assert!(one.body.ends_with(b"<a>&b;</a>"));
        let mut entity = leaf("", ENTITY, 1);
        let cpp = [entity.clone(), leaf("a", "", 1)];
        assert_eq!(one.cpp, cpp, "{}", one.id);
        entity.depth = None;
        assert_eq!(one.ours, [entity, leaf("a", "&b;", 1)], "{}", one.id);
    }
    // A start tag that cannot be read ends at its next `>`. C++ goes on in the middle of the tag.
    for one in take(other, "xml-after-error", &[4327]) {
        let body: Value = serde_json::from_slice(&one.body).unwrap();
        let source = body["b"].as_str().unwrap();
        let (tag, text) = ("<img src=x onerror=alert(1)>", "\";");
        assert!(source.contains(&format!("{tag}{text}</b>")));
        let leaves = |img: &str| {
            [
                leaf("b.item.b.c", "1", 2),
                leaf("b.item.b.img", img, 2),
                leaf("b.item.b", "s:28:\"", 2),
                leaf("b", source, 1),
                leaf("z.y", "1", 1),
                leaf("z.y", "x", 1),
            ]
        };
        assert_eq!(one.ours, leaves(text));
        assert_eq!(one.cpp, leaves(&format!("x onerror=alert(1)>{text}")));
    }
}

fn names(other: &mut BTreeMap<u64, Compared>) {
    let ids = [1741, 2533, 2537];
    let restored = take(other, "name-restored", &ids);
    // A PDF that is a text, so it is not left out.
    let pdf = STANDARD.decode(&restored[0].body).unwrap();
    assert_eq!(restored[0].ours, [leaf("#base64", &pdf, 0)]);
    let cpp = Found {
        location: "#base64".to_owned(),
        ..leaf("", &pdf, 0)
    };
    assert_eq!(restored[0].cpp, [cpp]);
    // Binary data in a field. Its text is empty.
    for one in &restored[1..] {
        assert_eq!(one.ours, [leaf("q.#base64", "", 1)], "{}", one.id);
        assert_eq!(one.cpp, [leaf("#base64", "", 1)], "{}", one.id);
    }

    for one in take(other, "long-name", &[3077, 3078, 3079]) {
        let expected = query(&one.body);
        let long = &expected[2].0;
        assert!(long.len() >= PART);
        let leaves = expected.iter().map(|(name, value)| leaf(name, value, 1));
        let mut leaves: Vec<_> = leaves.collect();
        assert_eq!(one.ours, leaves, "{}", one.id);
        // C++ has only a part of the long name.
        let name = one.cpp[2].name.clone();
        assert!(name.len() < long.len() && long.as_bytes().ends_with(&name));
        leaves[2].name = name;
        assert_eq!(one.cpp, leaves, "{}", one.id);
    }

    for one in take(other, "json-empty-name", &[3084]) {
        assert_eq!(one.body, br#"{"":{"a":1},"b":{"":2}}"#);
        assert_eq!(one.ours, [leaf("a", "1", 1), leaf("b", "2", 1)]);
        assert_eq!(one.cpp, [leaf(".a", "1", 1), leaf("b", "2", 1)]);
    }
}

/// Only the borders of the parts differ, the joined bytes are equal.
fn borders(other: &mut BTreeMap<u64, Compared>) {
    let ids = [
        3082, 3083, 3645, 3650, 3655, 3663, 3666, 3668, 3671, 3673, 3674,
    ];
    for one in take(other, "long-value-parts", &ids) {
        let expected = fields(&one.body);
        assert_eq!(one.ours, expected, "{}", one.id);
        assert_eq!(joined(&one.cpp), joined(&expected), "{}", one.id);
    }
}

fn value_not_lost(other: &mut BTreeMap<u64, Compared>) {
    let [pairs, form]: [Compared; 2] = take(other, "value-not-lost", &[3115, 3116])
        .try_into()
        .ok()
        .unwrap();
    // The body is no form but has pairs. They are leaves, and so is the body. C++ has only the body.
    let whole = parts("", &pairs.body, 0);
    assert_eq!(pairs.ours, [fields(&pairs.body), whole.clone()].concat());
    assert_eq!(joined(&pairs.cpp), joined(&whole));

    // The form does not end, so the body is a leaf. C++ has the first part of the data as a field
    // and then only the rest of the body.
    assert_eq!(form.ours, parts("", &form.body, 0));
    let [field, rest] = &*form.cpp else {
        unreachable!("{} records", form.cpp.len());
    };
    assert_eq!((&*field.name, field.depth), (&b"a"[..], Some(1)));
    assert_eq!((&*rest.name, rest.depth), (&b""[..], Some(0)));
    let head = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    let expected = [&head[..], &field.value, &rest.value].concat();
    assert_eq!(form.body, expected);
}

/// A byte that has to be escaped does not end the pairs. C++ has only the name of the first one.
fn url_raw_byte(other: &mut BTreeMap<u64, Compared>) {
    for (id, name) in [(4446, "q.String"), (4909, "item.12.price")] {
        let one = take(other, "url-raw-byte", &[id]).remove(0);
        // Both sides have the source.
        let is_source = |leaf: &&Found| leaf.name == name.as_bytes();
        let source = one.ours.iter().find(is_source).unwrap().clone();
        assert!(!source.value.is_ascii());
        let query = source.value.rsplit(|byte| *byte == b'?').next().unwrap();
        let depth = source.depth.unwrap() + 1;
        let pairs = query.split(|byte| *byte == b'&').map(|pair| {
            let at = pair.iter().position(|byte| *byte == b'=').unwrap();
            let own = std::str::from_utf8(&pair[..at]).unwrap();
            leaf(&format!("{name}.{own}"), &pair[at + 1..], depth)
        });
        let pairs: Vec<_> = pairs.collect();
        assert_eq!(pairs.len(), 2);
        let rest: &[Found] = if id == 4446 {
            &[
                leaf("user.name.#base64.a.b", "c", 4),
                leaf("user.name.#base64.a.d", "e", 4),
                leaf("user.name.#base64.n", "1", 3),
            ]
        } else {
            &[
                leaf("jql", "<img src=x onerror=alert(1)>", 1),
                leaf("a", "<script>", 3),
            ]
        };
        let ours = [&pairs, std::slice::from_ref(&source), rest].concat();
        assert_eq!(one.ours, ours, "{id}");
        let first = Found {
            value: Vec::new(),
            ..pairs[0].clone()
        };
        assert_eq!(one.cpp, [&[first, source], rest].concat(), "{id}");
    }
}

fn percent_cut_escape(other: &mut BTreeMap<u64, Compared>) {
    let file =
        b"a a=%7b%22D%22%3a%20%22%3c%3fphp%20echo%201%3b%20%3f%3e%22%2c%20%22n%22%3a%2089%7d&d=1 b";
    let rows: &[(u64, &[Row<'_>])] = &[
        (786, &[("q", b"100%", 8, Some(2)), ("z", b"1", 1, Some(1))]),
        (
            787,
            &[("q", b"100%", 8, Some(2)), ("z", b"100%", 8, Some(2))],
        ),
        (788, &[("q", b"100%", 8, Some(2)), ("z", b"1", 1, Some(1))]),
        (789, &[("", b"100%", 8, Some(1))]),
        (802, &[("q", b"%4", 8, None), ("z", b"1", 1, Some(1))]),
        (803, &[("q", b"%4", 8, None), ("z", b"%4", 8, None)]),
        (804, &[("q", b"%4", 8, None), ("z", b"1", 1, Some(1))]),
        (805, &[("", b"%4", 8, None)]),
        (
            3920,
            &[
                ("c.a.item.b.c", b"1", 3, Some(3)),
                ("c.a.item.b", b"100%", 8, Some(5)),
                ("c.a.item.b.n", b"69", 4, Some(4)),
                ("c.c", b"1", 2, Some(2)),
                ("file.String", b"~/notes", 2, Some(2)),
            ],
        ),
        (3943, &[("", b"%4", 8, None)]),
        (
            4321,
            &[("b", b"100%", 8, Some(2)), ("file", file, 1, Some(1))],
        ),
        (
            4724,
            &[
                ("a.item.b.c", b"1", 2, Some(2)),
                ("a.item.b", b"2024-05-01T12:00:00Z", 3, Some(3)),
                ("file.String", b"%4", 8, None),
            ],
        ),
        (
            4957,
            &[
                ("description.a", b"2001:db8::1", 2, Some(2)),
                ("description.n", b"25", 2, Some(2)),
                ("\u{e4}.a", b"drop me a line", 2, Some(2)),
                ("\u{e4}.d", b"1", 2, Some(2)),
                ("item.12.price.String", b"%4", 8, None),
            ],
        ),
        (
            5164,
            &[
                ("x1", b"<script>alert(1)</script>", 1, Some(1)),
                ("csrf-token.a.#base64.a", b"%4", 8, None),
                ("csrf-token.a.#base64.b", b"1", 3, Some(3)),
                ("csrf-token.b", b"1", 2, Some(2)),
            ],
        ),
    ];
    cut_escapes(other, rows);

    // The entry `url-raw-byte` too: C++ has only the name of the pair with the byte.
    assert!(is_listed("url-raw-byte"));
    let one = take(other, "percent-cut-escape", &[4119]).remove(0);
    let source = leaf("c", b"x=1&y=\xd8&z", 1);
    let (x, n) = (leaf("c.x", "1", 2), leaf("file.n", "41", 2));
    let ours = [
        x.clone(),
        leaf("c.y", b"\xd8", 2),
        leaf("c.z", "", 2),
        source.clone(),
        leaf("file.a", "%4", 8),
        n.clone(),
    ];
    assert_eq!(one.ours, ours);
    assert_eq!(one.cpp, [x, leaf("c.y", "", 2), source, n]);
}

#[test]
fn request_policy() {
    let mut groups = group(compare("request_policy", &TestLearned::default()));
    assert_eq!((groups.bodies, groups.equal), (129, 126));
    let rows: &[(u64, &[Row<'_>])] = &[
        (
            302,
            &[
                ("a", b"<svg/onload=alert(1)>", 1, Some(1)),
                ("q", b"100%", 8, Some(2)),
                ("words", b"a+b", 1, Some(1)),
                ("z", b"1", 1, Some(1)),
            ],
        ),
        (
            435,
            &[
                ("harmless.c", b"1", 2, Some(2)),
                ("words", b"%4", 8, None),
                ("or", b"AAAA", 1, Some(1)),
                ("z", b"1", 1, Some(1)),
            ],
        ),
        (469, &[("a", b"100%", 8, Some(2)), ("z", b"1", 1, Some(1))]),
    ];
    assert_eq!(groups.other.len(), 3);
    cut_escapes(&mut groups.other, rows);
    let left = [groups.depth.len(), groups.incomplete.len()];
    assert_eq!((left, groups.other.len()), ([0, 0], 0));
}

#[test]
fn request_learned() {
    let learned = std::fs::read(file("tests/golden/learned.json")).unwrap();
    let learned = TestLearned::from_json(&learned).unwrap();
    let groups = group(compare("request_learned", &learned));
    assert_eq!((groups.bodies, groups.equal), (393, 393));
}
