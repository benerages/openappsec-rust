//! Requests with long values, and with errors that only the decoders of Rust report. The answers
//! are from the C++ agent. The requests are described in `tools/golden/pieces.py`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_decode::{Leaf, Limits};
use oas_engine::{Engine, Inspection, Model, NoExceptions, NothingLearned, RequestHead};
use oas_engine::{Switches, Trace};
use oas_eval::compare::Allowed;
use oas_eval::compare_requests::{Level, RequestResult, Setup, compare_request_with};
use oas_eval::golden::read_lines;
use oas_eval::oracle::OracleRequest;
use oas_eval::requests::RequestCase;

const PART: usize = 65_536;

fn file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Name and value.
type Row = (String, Vec<u8>);

/// The values besides the URL. Each part of a long one stands alone.
#[derive(Default)]
struct Values(Vec<Row>);

impl Trace for Values {
    fn value(&mut self, leaf: &Leaf<'_>, _rescan: bool) {
        if leaf.location.name() != "url" {
            let name = String::from_utf8(leaf.name.to_vec()).unwrap();
            self.0.push((name, leaf.value.to_vec()));
        }
    }
}

fn row(name: &str, value: impl AsRef<[u8]>) -> Row {
    (name.to_owned(), value.as_ref().to_vec())
}

/// What stands between two texts.
fn between<'a>(all: &'a [u8], start: &str, end: &str) -> &'a [u8] {
    let find = |all: &[u8], part: &str| {
        let mut places = all.windows(part.len());
        places.position(|bytes| bytes == part.as_bytes()).unwrap()
    };
    let (_, rest) = all.split_at(find(all, start).strict_add(start.len()));
    &rest[..find(rest, end)]
}

/// The pairs of a form with a long `b` and with the bytes of an `ä` in `c`, then the whole body.
fn of_form(body: &[u8], order: [&str; 4]) -> Vec<Row> {
    let text = [body, b"&"].concat();
    let pairs = order.map(|name| row(name, between(&text, &format!("{name}="), "&")));
    let whole = body.chunks(PART).map(|part| row("", part));
    let pairs = pairs.into_iter().flat_map(|(name, value)| {
        let parts: Vec<_> = value.chunks(PART).map(|part| row(&name, part)).collect();
        parts
    });
    pairs.chain(whole).collect()
}

/// What Rust must find in each request, read in a simple way, and the entries that it shows. None:
/// both sides have the same values.
fn expected(id: u64, body: &[u8]) -> (Vec<Row>, &'static [&'static str]) {
    let whole = || String::from_utf8(body.to_vec()).unwrap();
    let code = || {
        STANDARD
            .decode(between(body, "\r\n\r\n", "\r\n--"))
            .unwrap()
    };
    let of_json = || between(body, "\"a\":\"", "\"");
    match id {
        1 => (
            vec![
                row("v.c.one", ""),
                row("v.c.two,d:{e:3", ""),
                row("v", "{c:one|two,d:{e:3}}"),
            ],
            &["confluence-trailing-byte"],
        ),
        2 | 3 => (
            vec![row("a", "one"), row("b", "2"), row("", whole())],
            &["json-cut-end"],
        ),
        4 => (vec![row("a", "one"), row("b", "two")], &[]),
        5 => (
            of_form(body, ["a", "b", "c", "d"]),
            &["empty-part", "url-raw-byte"],
        ),
        6 => {
            let pairs = [row("a", "1"), row("c", b"one\xc3\xa4"), row("d", "2")];
            let whole = row("", body);
            (
                pairs.into_iter().chain([whole]).collect(),
                &["url-raw-byte"],
            )
        }
        7 => (
            of_form(body, ["a", "b", "c", "d"]),
            &["long-value-parts", "url-raw-byte", "value-not-lost"],
        ),
        8 => (of_form(body, ["a", "c", "d", "b"]), &["url-raw-byte"]),
        9 => (vec![row("f.#base64", code())], &["empty-part"]),
        10 => (vec![row("f.#base64", "")], &["empty-part"]),
        11 => (vec![row("f.#base64", code())], &[]),
        12 => (vec![row("f.#base64", "")], &[]),
        13 => (
            vec![
                row("a", &of_json()[..PART]),
                row("a.#base64", ""),
                row("b", "end"),
            ],
            &["long-value-parts"],
        ),
        14 => (
            vec![
                row("a", &of_json()[..PART]),
                row("a.#base64", "This text is the end."),
                row("b", "end"),
            ],
            &["long-value-parts"],
        ),
        15 => {
            let code = String::from_utf8(body[5..].to_vec()).unwrap();
            let code = code.replace("%2F", "/").replace("%3D", "=");
            let document = STANDARD.decode(code).unwrap();
            let fields = vec![
                row(".data.a", "first"),
                row(".data.b.c", between(&document, "\"c\":\"", "\"")),
                row(".data.b.d", "2"),
                row(".data.e", "end"),
            ];
            (fields, &["long-value-parts"])
        }
        16 => (
            vec![
                row("a", "one"),
                row("b", "two\x01"),
                row("c", "three"),
                row("", whole()),
            ],
            &["json-control-byte"],
        ),
        _ => unreachable!("request {id}"),
    }
}

#[test]
fn long_values_and_errors_have_only_listed_differences() {
    let mut data = Vec::new();
    let model = File::open(file("../../testdata/waap.data.gz")).unwrap();
    GzDecoder::new(model).read_to_end(&mut data).unwrap();
    let model = Model::load(&data).unwrap();
    let allowed = Allowed::read(&file("../../docs/differences")).unwrap();
    let cases: Vec<RequestCase> = read_lines("request_pieces.cases");
    let answers: Vec<OracleRequest> = read_lines("request_pieces.oracle");
    assert_eq!((cases.len(), answers.len()), (16, 16));
    let mut wrong = Vec::new();
    for (case, cpp) in cases.iter().zip(&answers) {
        let (values, entries) = expected(case.id, &case.body());
        let engine = Engine {
            model: &model,
            learned: &NothingLearned,
            exceptions: &NoExceptions,
            limits: Limits::default(),
            switches: Switches::CPP,
            any_score: false,
        };
        let headers = case.headers.iter();
        let headers: Vec<_> = headers.map(|(name, value)| (&**name, &**value)).collect();
        let head = RequestHead {
            method: &case.method,
            uri: &case.uri,
            headers: &headers,
        };
        let mut found = Values::default();
        let mut inspection = Inspection::head(&engine, &head, &mut found);
        inspection.body(&case.body());
        assert!(inspection.finish().is_complete());
        assert!(found.0 == values, "request {}", case.id);

        let setup = Setup::new(&model);
        let result = compare_request_with(case, cpp, &allowed, &setup, Level::Verdict).result;
        let expected = if entries.is_empty() {
            RequestResult::Equal
        } else {
            RequestResult::Explained(entries.iter().copied().collect::<BTreeSet<_>>())
        };
        if result != expected {
            wrong.push(format!("{}: {result:?}, not {expected:?}", case.id));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
