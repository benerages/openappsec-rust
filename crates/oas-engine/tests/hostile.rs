//! Requests of 1 MiB with the shapes that make the most work. Each of them ends, and what was not
//! examined is named.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use oas_decode::LimitKind::{Body, Depth, Fields, Layers, Output, Ratio, Work};
use oas_decode::{Leaf, LimitKind, Limits};
use oas_engine::{
    Engine, Inspection, Model, NoExceptions, NothingLearned, Reason, Report, RequestHead, Scan,
    ScanOf, Switches, Trace,
};

const MIB: usize = 1024 * 1024;
/// At the end of a text it shows whether the end was examined.
const MARKER: &[u8] = b"<script>";
/// Far above every measured time, so that a slow machine passes too.
const MOST_TIME: Duration = Duration::from_secs(10);

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

/// Counts what was scanned, apart from the counter of the engine.
#[derive(Default)]
struct Counted {
    leaves: usize,
    name: usize,
    /// The bytes of each value that was scanned, and of its full name.
    scanned: usize,
}

impl Trace for Counted {
    fn value(&mut self, leaf: &Leaf<'_>, _rescan: bool) {
        self.leaves += 1;
        self.name = leaf.name.len();
    }

    fn scan(&mut self, of: ScanOf, input: &[u8], _result: &Scan) {
        // A name that stands before many values is scanned once and told for each of them.
        if of == ScanOf::Value {
            self.scanned += self.name + input.len();
        }
    }
}

/// The part of the request that has the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Body,
    Query,
    Cookie,
    Header,
}

type Header<'a> = (&'a [u8], &'a [u8]);

/// Examines a request. Gives the limits that it hit, each once and in their order.
fn check(name: &str, uri: &[u8], headers: &[Header<'_>], body: &[u8]) -> Vec<LimitKind> {
    let limits = Limits::default();
    let engine = Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits,
        switches: Switches::CPP,
        any_score: false,
    };
    let head = RequestHead {
        method: b"POST",
        uri,
        headers,
    };
    let values = headers.iter().map(|(_, value)| *value);
    let has_marker = values.chain([uri, body]).any(|text| text.ends_with(MARKER));
    let mut counted = Counted::default();
    let start = Instant::now();
    let mut inspection = Inspection::head(&engine, &head, &mut counted);
    inspection.body(body);
    let report = inspection.finish();
    let time = start.elapsed();

    let hit = limits_of(&report);
    println!(
        "{name}: {time:?}, {} values, {} bytes scanned, {hit:?}",
        counted.leaves, counted.scanned
    );
    assert!(time < MOST_TIME, "{name}: {time:?}");
    assert_eq!(report.is_complete(), hit.is_empty(), "{name}");
    // Complete means that everything was examined, also what comes last.
    if report.is_complete() && has_marker {
        assert!(report.best.is_some(), "{name}: the end was not examined");
    }
    // Nothing is scanned that was not counted before. So there is no last step on top.
    let most = usize::try_from(limits.work_bytes).unwrap();
    assert!(counted.scanned <= most, "{name}: {}", counted.scanned);
    hit
}

fn limits_of(report: &Report) -> Vec<LimitKind> {
    let mut hit = Vec::new();
    for gap in &report.gaps {
        if let Reason::Limit(kind) = gap.reason
            && !hit.contains(&kind)
        {
            hit.push(kind);
        }
    }
    hit
}

fn check_in(name: &str, place: Place, text: &[u8]) -> Vec<LimitKind> {
    let name = format!("{name} in {place:?}");
    let pair = [b"a=", text].concat();
    match place {
        Place::Body => check(&name, b"/", &[], text),
        Place::Query => check(&name, &[b"/?", &*pair].concat(), &[], b""),
        Place::Cookie => check(&name, b"/", &[(b"Cookie", &pair)], b""),
        Place::Header => check(&name, b"/", &[(b"X-A", text)], b""),
    }
}

/// Checks a text in the four places, with the limits that each has to name.
fn check_all(name: &str, text: &[u8], expected: [&[LimitKind]; 4]) {
    let places = [Place::Body, Place::Query, Place::Cookie, Place::Header];
    let found = places.map(|place| check_in(name, place, text));
    assert_eq!(found, expected.map(<[LimitKind]>::to_vec), "{name}");
}

/// Repeats a unit up to 1 MiB, less the two bytes of `a=`. The marker comes last.
fn repeated(unit: &[u8]) -> Vec<u8> {
    let mut text = unit.repeat(MIB / unit.len() + 1);
    text.truncate(MIB - 2 - MARKER.len());
    text.extend_from_slice(MARKER);
    text
}

fn base64(data: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Vec::new();
    for bytes in data.chunks(3) {
        let at = |index| u32::from(bytes.get(index).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for digit in 0..4 {
            let index = usize::try_from(bits >> (18 - 6 * digit) & 63).unwrap();
            text.push(if digit as usize <= bytes.len() {
                DIGITS[index]
            } else {
                b'='
            });
        }
    }
    text
}

#[test]
fn many_small_units() {
    check_all("[", &repeated(b"["), [&[Depth], &[Body], &[Body], &[Depth]]);
    check_all("<a>", &repeated(b"<a>"), [&[]; 4]);
    check_all(
        "%25",
        &repeated(b"%25"),
        [&[Layers], &[Body], &[Body], &[Layers]],
    );
    check_all("&", &repeated(b"&"), [&[], &[Fields], &[], &[]]);
    check_all(";", &repeated(b";"), [&[], &[], &[Fields], &[]]);
    check_all("|", &repeated(b"|"), [&[]; 4]);
    check_all("a:1:{", &repeated(b"a:1:{"), [&[], &[Body], &[Body], &[]]);
    check_all(
        "&amp;",
        &repeated(b"&amp;"),
        [&[], &[Fields], &[Fields], &[]],
    );
}

#[test]
fn texts_in_themselves() {
    // Each layer makes the text longer by a third. The Base64 test does not accept the innermost
    // texts, so ten layers are needed to go over the limit of eight.
    let mut text = b"word ".repeat(MIB / 5 * 3 / 54);
    for _ in 0..10 {
        text = base64(&text);
    }
    assert!((MIB / 2..MIB).contains(&text.len()), "{}", text.len());
    check_all("Base64 in Base64", &text, [&[Layers]; 4]);

    // Each layer doubles the backslashes.
    let mut text = b"word ".repeat(MIB / 5 - 3000);
    for _ in 0..9 {
        let escaped = text.iter().flat_map(|byte| match byte {
            b'"' | b'\\' => vec![b'\\', *byte],
            _ => vec![*byte],
        });
        text = [&b"{\"a\":\""[..], &escaped.collect::<Vec<_>>(), b"\"}"].concat();
    }
    assert!((MIB / 2..MIB).contains(&text.len()), "{}", text.len());
    check_all(
        "JSON in JSON",
        &text,
        [&[Layers], &[Body], &[Body], &[Layers]],
    );
}

/// The output is shorter than the text, so the ratio is never near its limit.
#[test]
fn one_long_base64_text() {
    for length in [120_000, 800_000] {
        let decoded: Vec<u8> = b"word "
            .iter()
            .copied()
            .cycle()
            .take(length / 4 * 3)
            .collect();
        let text = base64(&decoded);
        assert_eq!(text.len(), length);
        check_all(&format!("{length} bytes of Base64"), &text, [&[]; 4]);
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn gzip_of_zeros() {
    // One member after the other, with nearly 1 GiB of zeros in all.
    let member = gzip(&vec![0; MIB]);
    let text = member.repeat(MIB / member.len());
    assert_eq!(check_in("gzip of zeros", Place::Body, &text), [Ratio]);
}

/// The slowest shapes: many hits in a long output, and in many fields.
#[test]
fn a_text_with_many_hits() {
    let unit = b"/**/a--";
    // Random bytes stay long in gzip. They allow so much output after them without hitting `Ratio`.
    let mut state = 25_u32;
    let mut data: Vec<u8> = (0..1_000_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b'!' + u8::try_from((state >> 16) % 94).unwrap()
        })
        .collect();
    data.extend(unit.iter().cycle().take(6 * MIB));
    let text = gzip(&data);
    assert!((MIB / 2..MIB).contains(&text.len()), "{}", text.len());
    assert_eq!(check_in("gzip of many hits", Place::Body, &text), [Work]);

    let field = [&b"b="[..], &unit.repeat(15), b"&"].concat();
    let text = [b"a=1&", &*field.repeat(9_000), b"c=1"].concat();
    assert_eq!(check_in("fields of many hits", Place::Body, &text), []);
}

#[test]
fn as_many_fields_as_allowed() {
    // The longest that fits into 1 MiB so many times.
    let most = usize::try_from(Limits::default().fields).unwrap();
    let value = b"1".repeat(MIB / (most + 1) - 4);
    let field = [&b"b="[..], &value, b"&"].concat();
    for (count, expected) in [(most, &[][..]), (most + 1, &[Fields][..])] {
        let text = field.repeat(count);
        let text = text.strip_suffix(b"&").unwrap();
        let cookie = [&b"b="[..], &value, b";"].concat().repeat(count);
        let cookie = cookie.strip_suffix(b";").unwrap();
        let name = |place| format!("{count} fields in {place}");
        assert_eq!(check(&name("Body"), b"/", &[], text), expected);
        let uri = [b"/?", text].concat();
        assert_eq!(check(&name("Query"), &uri, &[], b""), expected);
        let headers: [Header<'_>; 1] = [(b"cookie", cookie)];
        assert_eq!(check(&name("Cookie"), b"/", &headers, b""), expected);
    }
}

#[test]
fn twenty_thousand_headers() {
    let names: Vec<Vec<u8>> = (0..20_000)
        .map(|number| format!("x-{number}").into_bytes())
        .collect();
    let value = b"1".repeat(45);
    let headers: Vec<Header<'_>> = names.iter().map(|name| (&**name, &*value)).collect();
    assert_eq!(check("20000 headers", b"/", &headers, b""), [Work]);
    let fewer = &headers[..10_000];
    assert_eq!(check("10000 headers", b"/", fewer, b""), []);
}

#[test]
fn a_long_name_before_many_values() {
    let name = [&b"A"[..], &b"/**/".repeat(16_000)].concat();
    let value = b"1".repeat(15 * 65_536);
    let pair = [&*name, b"=", &value, b"1"].concat();
    let uri = [b"/?", &*pair].concat();
    assert_eq!(check("16 parts in Query", &uri, &[], b""), []);
    let headers: [Header<'_>; 1] = [(b"cookie", &pair)];
    assert_eq!(check("16 parts in Cookie", b"/", &headers, b""), []);
    let body = [&*pair, b"&b=1"].concat();
    assert_eq!(check("16 parts in Body", b"/", &[], &body), []);

    // An object in the path. Each field has the long name of the outer object.
    let half = b"A".repeat(MIB / 2);
    let fields = repeated(b"\"b\":1,");
    let fields = &fields[..MIB / 2 / 6 * 6 - 12];
    let object = [b"{\"", &*half, b"\":{", fields, b"\"b\":1}}"].concat();
    assert_eq!(
        check("object in the path", &object, &[], b""),
        [Output, Work]
    );
    assert_eq!(check("object in the body", b"/", &[], &object), [Output]);
}
