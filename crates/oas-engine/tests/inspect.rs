//! Whole requests: order, the best finding, exceptions, events and limits.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{
    Budget, FileType, Leaf, LimitKind, Limits, Location, LongValues, Outcome, PartHeaders,
    SampleType, Skipped, TypeSet,
};
use oas_engine::{
    Engine, FieldExceptions, FieldRule, FieldScore, Finding, Findings, Inspection, Learned, Model,
    NoExceptions, NoTrace, NothingLearned, Pool, Reason, Report, RequestHead, Sample, Scan,
    ScanEvent, ScanOf, Scratch, SkipReason, Stage, Switches, Trace, ValueWork, inspect, scan,
};

const ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR0123456789012345678901234567890123456789\
                     0123456789012345678901234567890123456789IEND\xaeB`\x82";

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

fn engine<'a>() -> Engine<'a> {
    Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits: Limits::default(),
        switches: Switches::CPP,
        any_score: false,
    }
}

/// Everything that a trace is told.
#[derive(Clone, Debug, Default, PartialEq)]
struct Seen(Vec<Value>);

#[derive(Clone, Debug, PartialEq)]
struct Value {
    location: Location,
    name: Vec<u8>,
    value: Vec<u8>,
    rescan: bool,
    skipped: Option<SkipReason>,
    content: Option<Skipped>,
    scans: Vec<(ScanOf, Vec<u8>, bool)>,
    scored: Vec<(FieldScore, Option<bool>)>,
}

impl Trace for Seen {
    fn value(&mut self, leaf: &Leaf<'_>, rescan: bool) {
        self.0.push(Value {
            location: leaf.location,
            name: leaf.name.to_vec(),
            value: leaf.value.to_vec(),
            rescan,
            skipped: None,
            content: None,
            scans: Vec::new(),
            scored: Vec::new(),
        });
    }

    fn content(&mut self, location: Location, name: &[u8], what: Skipped, rescan: bool) {
        self.0.push(Value {
            location,
            name: name.to_vec(),
            value: Vec::new(),
            rescan,
            skipped: None,
            content: Some(what),
            scans: Vec::new(),
            scored: Vec::new(),
        });
    }

    fn skipped(&mut self, why: SkipReason) {
        self.0.last_mut().unwrap().skipped = Some(why);
    }

    fn scan(&mut self, of: ScanOf, input: &[u8], result: &Scan) {
        let scan = (of, input.to_vec(), result.findings.is_some());
        self.0.last_mut().unwrap().scans.push(scan);
    }

    fn scored(&mut self, score: &FieldScore, accepted: Option<bool>) {
        let scored = (score.clone(), accepted);
        self.0.last_mut().unwrap().scored.push(scored);
    }
}

type Header<'a> = (&'a [u8], &'a [u8]);

fn head<'a>(uri: &'a [u8], headers: &'a [Header<'a>]) -> RequestHead<'a> {
    RequestHead {
        method: b"POST",
        uri,
        headers,
    }
}

fn trace(engine: &Engine<'_>, head: &RequestHead<'_>, parts: &[&[u8]]) -> (Vec<Value>, Report) {
    let mut seen = Seen::default();
    let mut inspection = Inspection::head(engine, head, &mut seen);
    for part in parts {
        inspection.body(part);
    }
    let report = inspection.finish();
    (seen.0, report)
}

/// Without headers and with nothing learned.
fn run(uri: &[u8], body: &[u8]) -> (Vec<Value>, Report) {
    trace(&engine(), &head(uri, &[]), &[body])
}

fn best(uri: &[u8], body: &[u8]) -> Finding {
    run(uri, body).1.best.unwrap()
}

/// Location, name and value of each value.
fn rows(values: &[Value]) -> Vec<(&str, String, String)> {
    let text = |bytes: &[u8]| bytes.escape_ascii().to_string();
    let values = values.iter();
    values
        .map(|value| (value.location.name(), text(&value.name), text(&value.value)))
        .collect()
}

fn row<'a>(location: &'a str, name: &str, value: &str) -> (&'a str, String, String) {
    (location, name.to_owned(), value.to_owned())
}

fn words(words: &[&str]) -> Vec<Vec<u8>> {
    words.iter().map(|word| word.as_bytes().to_vec()).collect()
}

fn types(finding: &Finding) -> Vec<&str> {
    finding.attack_types.iter().map(String::as_str).collect()
}

// Order and pieces.

#[test]
fn values_come_in_the_order_of_the_text() {
    let headers: [Header<'_>; 4] = [
        (b"X-B", b"8"),
        (b"Referer", b"http://a.example/r?s=7"),
        (b"X<a", b"9"),
        (b"Cookie", b"k=5; l=6"),
    ];
    let (values, report) = trace(
        &engine(),
        &head(b"/a?p=1&q=u%3D2%26v%3D3&f[$ne]=4", &headers),
        &[b"{\"x\":10,\"y\":\"m=11&n=12\"}"],
    );
    let expected = [
        row("url", "", "/a"),
        row("url_param", "p", "1"),
        row("url_param", "q.u", "2"),
        row("url_param", "q.v", "3"),
        row("url_param", "f[$ne]", "f[$ne]=4"),
        row("cookie", "k", "5"),
        row("cookie", "l", "6"),
        row("referer", "", "http://a.example/r"),
        row("referer_param", "s", "7"),
        row("header", "x-b", "8"),
        row("header", "x<a", "x<a"),
        row("header", "x<a", "9"),
        row("body", "x", "10"),
        row("body", "y.m", "11"),
        row("body", "y.n", "12"),
    ];
    assert_eq!(rows(&values), expected);
    // The name is scanned before the value.
    let kinds: Vec<_> = values[4].scans.iter().map(|(of, ..)| *of).collect();
    assert_eq!(kinds, [ScanOf::Name, ScanOf::Value]);
    // The events have the same order.
    let keys = report.events.iter().filter_map(|event| match event {
        ScanEvent::ParamHit { key } => Some(key.escape_ascii().to_string()),
        _ => None,
    });
    let expected = [
        "url#/a",
        "url_param#p",
        "url_param#q.u",
        "url_param#q.v",
        "url_param#f[$ne]",
        "cookie#k",
        "cookie#l",
        "url#a.example/r",
        "url_param#s",
        "header#x-b",
        "header#x<a",
        "header#x<a",
        "body#x",
        "body#y.m",
        "body#y.n",
    ];
    assert_eq!(keys.collect::<Vec<_>>(), expected);
}

/// Numbers with a fixed start.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
}

#[test]
fn every_cut_of_the_body_gives_the_same_report() {
    let bodies: [&[u8]; 9] = [
        b"{\"a\":\"<script>\",\"b\":[1,\"x=1&y=select\"],\"c\":{\"d\":\"a;b;c\"}}",
        b"a=1&b=%3Cscript%3E&c=aGVsbG8gd29ybGQ%3D",
        b"<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///c\">]><a k='1'>&b;</a>",
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n<script>\r\n--B--\r\n",
        b"a=1&b=2&c=1 union select",
        PNG,
        b"\x03\x01j\0<script> ; ls a",
        b"x-chkp-csrf-token=a%3Bb&c=1",
        b"",
    ];
    let content = b"multipart/form-data; boundary=B";
    let uri = b"/a?b=<b";
    let headers: [Header<'_>; 1] = [(b"content-type", content)];
    let head = head(uri, &headers);
    let mut random = Random(23);
    let mut incomplete = 0;
    for round in 0..900 {
        let body = bodies[round % bodies.len()];
        let mut engine = engine();
        engine.any_score = round % 2 == 0;
        if round % 3 > 0 {
            engine.limits = Limits {
                body_bytes: random.below(200) as u64,
                depth: random.below(4) as u16,
                fields: random.below(12) as u32,
                layers: random.below(5) as u8,
                output_bytes: random.below(300) as u64,
                ratio: 1 + random.below(3) as u32,
                work_bytes: random.below(9000) as u64,
            };
        }
        let whole = trace(&engine, &head, &[body]);
        incomplete += usize::from(!whole.1.is_complete());
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let (part, after) = rest.split_at(random.below(rest.len().min(20) + 1));
            parts.push(part);
            rest = after;
        }
        parts.push(b"");
        assert_eq!(trace(&engine, &head, &parts), whole, "{round} {parts:?}");
    }
    assert!((200..600).contains(&incomplete), "{incomplete}");
}

#[test]
fn a_trace_does_not_change_the_report() {
    let headers: [Header<'_>; 2] = [(b"cookie", b"_ga=1; b=<b"), (b"x-a", b"1")];
    let head = head(b"/<script>/b?a=select", &headers);
    let body = b"{\"a\":\"<script>\"}";
    let (values, report) = trace(&engine(), &head, &[body]);
    assert!(!values.is_empty());
    assert_eq!(inspect(&engine(), &head, body), report);
    let mut none = NoTrace;
    let engine = engine();
    let mut inspection = Inspection::head(&engine, &head, &mut none);
    assert_eq!(inspection.best(), report.best_after_head.as_ref());
    assert_eq!(inspection.gaps(), []);
    inspection.body(body);
    assert_eq!(inspection.finish(), report);
}

#[test]
fn an_empty_request_is_complete_and_clean() {
    let empty = Report {
        best_after_head: None,
        best: None,
        events: Vec::new(),
        gaps: Vec::new(),
    };
    assert_eq!(run(b"", b""), (Vec::new(), empty));
    // Also if there is no body at all.
    let (values, report) = trace(&engine(), &head(b"/", &[]), &[]);
    assert_eq!(rows(&values), [row("url", "", "/")]);
    assert!(report.is_complete() && report.best.is_none());
}

#[test]
fn a_name_with_nul_or_only_dots_is_kept_whole() {
    let (values, _) = run(
        b"/?a%00b=1&...=2&.=3",
        b"{\"a\\u0000b\":1,\"..\":{\".\":2}}",
    );
    let expected = [
        row("url", "", "/"),
        row("url_param", "a\\x00b", "1"),
        row("url_param", "...", "2"),
        row("url_param", ".", "3"),
        row("body", "a\\x00b", "1"),
        row("body", "....", "2"),
    ];
    assert_eq!(rows(&values), expected);
}

/// Entry `query-nul`.
#[test]
fn a_rest_that_begins_with_a_nul_byte_is_examined() {
    let (values, _) = run(b"/a?\0b=<script>", b"");
    let expected = [row("url", "", "/a"), row("url_param", "\\x00b", "<script>")];
    assert_eq!(rows(&values), expected);
}

#[test]
fn plus_stays_in_the_uri_and_escapes_are_decoded() {
    let (values, _) = run(b"/a?b=a+b&c=%41", b"");
    assert_eq!(
        rows(&values)[1..],
        [row("url_param", "b", "a+b"), row("url_param", "c", "A")]
    );
    // With a wrong escape nothing is decoded here, but later in the value alone.
    let (values, _) = run(b"/a?b=%zz&c=%41", b"");
    assert_eq!(
        rows(&values)[1..],
        [row("url_param", "b", "%zz"), row("url_param", "c", "A")]
    );
}

#[test]
fn a_name_is_scanned_under_three_conditions() {
    let scanned = |uri: &[u8], at: usize| {
        let (values, _) = run(uri, b"");
        let scans = values[at].scans.iter();
        let names = scans.filter(|(of, ..)| *of == ScanOf::Name);
        let names = names.map(|(_, input, _)| input.escape_ascii().to_string());
        names.collect::<Vec<_>>()
    };
    let none: [&str; 0] = [];
    assert_eq!(scanned(b"/?a=1", 1), none);
    assert_eq!(scanned(b"/?Page=1", 1), ["Page"]);
    assert_eq!(scanned(b"/?a%20b=1", 1), ["a b"]);
    // The key of the leaf, not its full name.
    assert_eq!(scanned(b"/?q=aGVsbG8gd29ybGQ%3d", 1), none);
    assert_eq!(scanned(b"/?Q=aGVsbG8gd29ybGQ%3d", 1), ["Q"]);
    // Deeper values.
    assert_eq!(scanned(b"/?A={%22b%22:%22cde%22}", 1), none);
}

// The best finding.

#[test]
fn of_two_equal_scores_the_first_is_best() {
    let (values, report) = run(b"/?a=<script>&b=<script>", b"c=<script>&d=%3Cscript%3E");
    assert_eq!(report.best_after_head.unwrap().name, b"a");
    assert_eq!(report.best.unwrap().name, b"a");
    let accepted = values.iter().flat_map(|value| &value.scored);
    let accepted: Vec<_> = accepted.map(|(_, accepted)| *accepted).collect();
    assert_eq!(
        accepted,
        [Some(true), Some(false), Some(false), Some(false)]
    );
}

#[test]
fn a_higher_score_takes_the_place_of_the_best() {
    let (_, report) = run(b"/?a=<b", b"c=1&d=%3Cscript%3Ealert(1)%3C/script%3E");
    let (first, last) = (report.best_after_head.unwrap(), report.best.unwrap());
    assert_eq!((&*first.name, &*last.name), (&b"a"[..], &b"d"[..]));
    assert!(first.score.score < last.score.score);
}

/// Only the keyword `repetition`, with the score 1.29.
fn low_score() -> Vec<u8> {
    let words = b"word ".repeat(30);
    let repeated = b"a".repeat(150);
    [words, repeated].concat()
}

#[test]
fn a_score_below_1_4_is_no_finding() {
    let body = low_score();
    let (values, report) = run(b"/", &body);
    let (score, accepted) = &values[1].scored[0];
    assert_eq!((score.keywords.len(), *accepted), (1, Some(false)));
    assert!(score.score > 1.0 && score.score < 1.4, "{}", score.score);
    assert_eq!(report.best, None);
    // It is still an event.
    let is_detection = |event: &ScanEvent| matches!(event, ScanEvent::Detection { .. });
    assert!(report.events.iter().any(is_detection));

    let any = Engine {
        any_score: true,
        ..engine()
    };
    let (_, report) = trace(&any, &head(b"/", &[]), &[&body]);
    assert_eq!(report.best.unwrap().score.score, score.score);
}

#[test]
fn an_external_entity_scores_10() {
    let body = b"<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///c\">]><a>x</a>";
    let (values, report) = run(b"/", body);
    let entity = std::str::from_utf8(ENTITY).unwrap();
    assert_eq!(
        rows(&values)[1..],
        [row("body", "", entity), row("body", "a", "x")]
    );
    assert_eq!(values[1].skipped, Some(SkipReason::FixedFinding));
    assert!(values[1].scans.is_empty());
    let found = report.best.unwrap();
    assert_eq!((found.score.score, &*found.text), (10.0, &b"<!ENTITY"[..]));
    assert_eq!(found.score.keywords, words(&["xml_entity"]));
    assert_eq!(types(&found), ["XML External Entity"]);

    // The text itself has the same meaning.
    let found = best(&[b"/?q=", ENTITY].concat(), b"");
    assert_eq!((found.score.score, &*found.name), (10.0, &b"q"[..]));
    assert_eq!(found.text, b"<!ENTITY");
}

/// One type for one key.
struct OneType(&'static [u8], SampleType);

impl Learned for OneType {
    fn types(&self, key: &[u8]) -> TypeSet {
        let mut types = TypeSet::default();
        if key == self.0 {
            types.insert(self.1);
        }
        types
    }

    fn is_confident(&self, _key: &[u8], _keyword: &[u8]) -> bool {
        false
    }
}

#[test]
fn a_url_in_a_learned_file_path_scores_10() {
    let learned = OneType(b"url_param#file", SampleType::LocalFilePath);
    let engine = Engine {
        learned: &learned,
        ..engine()
    };
    let with = |uri: &[u8]| trace(&engine, &head(uri, &[]), &[]);
    for text in ["http://a.example/b", "https://a.example/b"] {
        let (values, report) = with(format!("/?file={text}").as_bytes());
        assert_eq!(values[1].skipped, Some(SkipReason::FixedFinding));
        let found = report.best.unwrap();
        assert_eq!((found.score.score, &*found.text), (10.0, text.as_bytes()));
        assert_eq!(found.score.keywords, words(&["url_instead_of_file"]));
        assert_eq!(types(&found), ["URL instead of file"]);
    }
    for uri in [
        &b"/?file=HTTP://a.example/b"[..],
        b"/?other=http://a.example/b",
    ] {
        let (values, _) = with(uri);
        assert_eq!((values[1].skipped, values[1].scans.len()), (None, 1));
    }
}

#[test]
fn learned_types_choose_the_decoder() {
    let learned = OneType(b"url_param#list", SampleType::CommaDelimiter);
    let engine = Engine {
        learned: &learned,
        ..engine()
    };
    let (values, _) = trace(&engine, &head(b"/?list=a,b,c&rest=a,b,c", &[]), &[]);
    let names: Vec<_> = rows(&values).into_iter().map(|row| row.1).collect();
    assert_eq!(
        names,
        ["", "list.comma", "list.comma", "list.comma", "rest"]
    );
}

#[test]
fn a_find_in_name_and_value_is_merged_only_for_url_parameters() {
    let found = best(b"/?%3Cscript%3E=1%20union%20select", b"");
    assert_eq!(found.text, b"<script>?1 union select");
    for word in ["<script", "union"] {
        assert!(found.score.keywords.contains(&word.into()), "{word}");
    }
    let alone = best(b"/?a=1%20union%20select", b"");
    assert_ne!(found.score.score, alone.score.score);

    // In a cookie each is a finding of its own.
    let headers: [Header<'_>; 1] = [(b"cookie", b"<script>=1 union select")];
    let (values, report) = trace(&engine(), &head(b"", &headers), &[]);
    assert_eq!(values[0].scored.len(), 2);
    let found = report.best.unwrap();
    assert!(!found.text.contains(&b'?'), "{}", found.text.escape_ascii());
    // Without keywords in both there is nothing to merge.
    assert_eq!(best(b"/?%3Cscript%3E=1", b"").text, b"<script>");
}

#[test]
fn the_segments_of_the_url_can_confirm_or_drop_a_finding() {
    let rescanned = |values: &[Value]| {
        let values = values.iter().filter(|value| value.rescan);
        let values = values.map(|value| value.value.escape_ascii().to_string());
        values.collect::<Vec<_>>()
    };
    for (path, segments, kept) in [
        (&b"/a/<script>/b"[..], &["a", "<script>", "b"][..], true),
        (b"/a%2f%3Cscript%3E/b", &["a", "<script>", "b"], true),
        (b"//<script>", &["", "<script>"], true),
        // The finding needs two segments.
        (b"/YT0xJmI9Mg==", &["1", "2"], false),
        // There is none, or it is not divided.
        (b"<script>", &[], true),
        (b"/a/../../b", &[], true),
    ] {
        let (values, report) = run(path, b"");
        let context = path.escape_ascii();
        assert_eq!(rescanned(&values), segments, "{context}");
        assert_eq!(report.best_after_head.is_some(), kept, "{context}");
        // It is always the one of the whole path.
        let found = report.best_after_head;
        assert!(found.is_none_or(|found| found.name.is_empty()), "{context}");
    }

    let of_referer = |uri: &[u8], referer: &[u8]| {
        let headers = [(&b"referer"[..], referer)];
        trace(&engine(), &head(uri, &headers), &[])
    };
    let (values, report) = of_referer(b"/", b"https://a.example/<script>/b");
    let expected = ["https:", "", "a.example", "<script>", "b"];
    assert_eq!(rescanned(&values), expected);
    assert!(
        values
            .iter()
            .all(|value| !value.rescan || value.name == b"referer")
    );
    assert_eq!(report.best.unwrap().location, Location::Referer);
    let (values, report) = of_referer(b"/", b"https://a.example/@/&");
    assert_eq!(rescanned(&values), ["https:", "", "a.example", "@", "&"]);
    assert_eq!(report.best, None);
    // The best finding has another location.
    let (values, _) = of_referer(b"/?q=<script>", b"https://a.example/<b/c");
    assert_eq!(rescanned(&values), Vec::<String>::new());
}

#[test]
fn a_limit_in_the_segments_does_not_drop_a_finding() {
    // Without a limit there is no finding.
    let head = head(b"/YT0xJmI9Mg==", &[]);
    assert_eq!(trace(&engine(), &head, &[]).1.best, None);
    let mut dropped = 0;
    for work in 1..20_000 {
        let mut engine = engine();
        engine.limits.work_bytes = work;
        let (values, report) = trace(&engine, &head, &[]);
        if values.iter().any(|value| value.rescan) {
            assert_eq!(report.best.is_some(), !report.is_complete(), "{work}");
            dropped += 1;
        }
        if report.is_complete() {
            break;
        }
    }
    assert!(dropped > 1);
}

#[test]
fn a_csp_report_below_8_is_no_finding() {
    let report = |policy: &str| {
        format!(
            "{{\"csp-report\":{{\"blocked-uri\":\"https://a.example/<script>\",\
             \"script-sample\":\"alert(1)\",\"original-policy\":\"{policy}\"}}}}"
        )
    };
    let body = report("default-src 'self'; report-uri /a");
    let (values, found) = run(b"/", body.as_bytes());
    let scored: Vec<_> = values.iter().flat_map(|value| &value.scored).collect();
    assert_eq!(scored.len(), 3);
    for (score, accepted) in scored {
        assert!(score.score > 1.4 && accepted.is_none());
    }
    assert_eq!(found.best, None);

    // Another policy, a higher score, another format.
    let (_, found) = run(b"/", report("<script>").as_bytes());
    assert_eq!(found.best.unwrap().name, b"csp-report.original-policy");
    let high = body.replace("alert(1)", "1 union select name from users");
    let found = best(b"/", high.as_bytes());
    assert!(found.score.score >= 8.0);
    assert_eq!(found.name, b"csp-report.script-sample");
    let found = best(b"/", b"csp-report.blocked-uri=%3Cscript&a=1");
    assert_eq!(found.name, b"csp-report.blocked-uri");
}

#[test]
fn general_is_dropped_if_there_is_another_attack_type() {
    // `=` is only `General`.
    assert_eq!(types(&best(b"/?q=%22", b"")), ["General"]);
    let found = best(b"/?q=%22%3Cscript%3E", b"");
    let general = found.patterns.keys();
    let mut general = general.map(|name| MODEL.signatures.attack_types(name));
    assert!(general.any(|types| types == ["General"]));
    assert!(!types(&found).contains(&"General") && !types(&found).is_empty());
}

// Exceptions.

/// Ignores the field `ignored`, some words in all fields, and skips nothing by itself.
struct Rules {
    /// `rule` ignores this field.
    ignored: &'static [u8],
    /// `skips` is true for this one.
    skipped: &'static [u8],
    words: &'static [&'static str],
}

const NOTHING: Rules = Rules {
    ignored: b"-",
    skipped: b"-",
    words: &[],
};

impl FieldExceptions for Rules {
    fn skips(&self, _location: Location, name: &[u8], _value: &[u8]) -> bool {
        name == self.skipped
    }

    fn rule(&self, _location: Location, name: &[u8], _findings: &Findings) -> FieldRule {
        FieldRule {
            ignore: (name == self.ignored).then(|| "one".to_owned()),
            ignored_indicators: self
                .words
                .iter()
                .map(|word| word.as_bytes().into())
                .collect(),
        }
    }
}

fn with_rules(rules: &Rules, uri: &[u8]) -> (Vec<Value>, Report) {
    let engine = Engine {
        exceptions: rules,
        ..engine()
    };
    trace(&engine, &head(uri, &[]), &[])
}

#[test]
fn an_exception_with_ignore_gives_no_finding_and_is_reported_as_used() {
    let rules = Rules {
        ignored: b"a",
        ..NOTHING
    };
    let (values, report) = with_rules(&rules, b"/?a=<script>&b=<b");
    assert_eq!(report.best.unwrap().name, b"b");
    let (score, accepted) = &values[1].scored[0];
    assert!(score.score > 6.0 && accepted.is_none());
    let used = ScanEvent::ExceptionUsed {
        id: "one".to_owned(),
        score: score.score,
        score_unfiltered: score.score_unfiltered,
    };
    assert!(report.events.contains(&used));
    // It teaches no indicators. The other field does.
    let indicators = report.events.iter().filter_map(|event| match event {
        ScanEvent::Indicators { key, .. } => Some(&**key),
        _ => None,
    });
    assert_eq!(indicators.collect::<Vec<_>>(), [b"url_param#b"]);
}

#[test]
fn two_exceptions_on_one_field_both_count() {
    // Entry `exception-union`. The policy unites the indicators, and all of them are left out.
    let rules = Rules {
        words: &["<script", ">"],
        ..NOTHING
    };
    let uri = b"/?a=<script>";
    let without = with_rules(&NOTHING, uri).1;
    let (values, report) = with_rules(&rules, uri);
    let (score, _) = &values[1].scored[0];
    assert_eq!(score.filtered, words(&["<script", ">"]));
    assert_eq!(score.keywords, words(&["<", "probing"]));
    assert_eq!(score.score_unfiltered, without.best.unwrap().score.score);
    assert!(score.score < score.score_unfiltered);
    // The event has the words before anything is filtered, in both runs.
    let indicators = ScanEvent::Indicators {
        key: b"url_param#a".to_vec(),
        keywords: words(&["<", "<script", ">", "probing"]),
    };
    assert!(report.events.contains(&indicators) && without.events.contains(&indicators));
}

#[test]
fn a_skipped_field_is_scanned_but_gives_no_param_hit() {
    let rules = Rules {
        skipped: b"a",
        ..NOTHING
    };
    let uri = b"/?a=1|<script>&b=1|2";
    let (values, report) = with_rules(&rules, uri);
    assert_eq!(values[1].scans.len(), 1);
    let has = |key: &[u8]| {
        let mut events = report.events.iter();
        events.any(|event| match event {
            ScanEvent::ParamHit { key: other } | ScanEvent::TypeSample { key: other, .. } => {
                other == key
            }
            _ => false,
        })
    };
    assert!(!has(b"url_param#a") && has(b"url_param#b.pipe"));
    let (_, other) = with_rules(&NOTHING, uri);
    assert!(other.events.len() > report.events.len());
    // A fixed finding is left out too, so the text is scanned like any other.
    let (values, _) = with_rules(&rules, &[b"/?a=", ENTITY].concat());
    assert_eq!((values[1].skipped, values[1].scans.len()), (None, 1));
}

#[test]
fn samples_and_tokens_are_events() {
    let (values, report) = run(b"/?q=a|b", b"x-chkp-csrf-token=a%3Bb&c=1");
    let sample = ScanEvent::TypeSample {
        key: b"url_param#q".to_vec(),
        value: b"a|b".to_vec(),
    };
    assert!(report.events.contains(&sample));
    let token = ScanEvent::CsrfToken {
        location: Location::Body,
        value: b"a;b".to_vec(),
    };
    assert!(report.events.contains(&token));
    // The token is scanned like any other value.
    let token = values.iter().find(|value| value.value == b"a;b").unwrap();
    assert_eq!(token.scans.len(), 1);
}

// Limits.

#[test]
fn a_skipped_file_is_a_gap_but_the_report_is_complete() {
    let (values, report) = run(b"/", PNG);
    let skipped = Skipped::File(FileType::Png);
    assert_eq!(values.last().unwrap().content, Some(skipped));
    let [gap] = &*report.gaps else { unreachable!() };
    assert_eq!((gap.location, &*gap.name), (Location::Body, &b""[..]));
    assert_eq!(gap.reason, Reason::SkippedContent(skipped));
    assert!(report.is_complete());
}

#[test]
fn each_limit_gives_a_gap_and_an_incomplete_report() {
    let limits = Limits::default();
    let text = "x".repeat(200);
    let cases: [(LimitKind, Limits, String); 7] = [
        (
            LimitKind::Body,
            Limits {
                body_bytes: 10,
                ..limits
            },
            "a=12345&b=<script>".to_owned(),
        ),
        (
            LimitKind::Depth,
            Limits { depth: 2, ..limits },
            "{\"a\":{\"b\":{\"c\":\"<script>\"}}}".to_owned(),
        ),
        (
            LimitKind::Fields,
            Limits {
                fields: 2,
                ..limits
            },
            "a=1&b=2&c=<script>&d=4".to_owned(),
        ),
        (
            LimitKind::Layers,
            Limits {
                layers: 2,
                ..limits
            },
            "a=b%3Dc%253D%3Cscript%3E%2526d%253D1%26e%3D2&f=1".to_owned(),
        ),
        (
            LimitKind::Output,
            Limits {
                output_bytes: 100,
                ..limits
            },
            format!("a={text}&b=<script>"),
        ),
        (
            LimitKind::Ratio,
            Limits { ratio: 0, ..limits },
            format!("a=1&b=<script>&c={}", text.repeat(400)),
        ),
        (
            LimitKind::Work,
            Limits {
                work_bytes: 2_000,
                ..limits
            },
            format!("a={text}&b=<script>&c={}", text.repeat(20)),
        ),
    ];
    for (kind, limits, body) in cases {
        let engine = Engine { limits, ..engine() };
        let (_, report) = trace(&engine, &head(b"", &[]), &[body.as_bytes()]);
        assert!(!report.is_complete(), "{kind:?}");
        let gap = report.gaps.first().unwrap();
        assert_eq!(gap.reason, Reason::Limit(kind));
        assert_eq!((gap.location, &*gap.name), (Location::Body, &b""[..]));
        // The body is examined as it is, unless nothing is left for that.
        if kind != LimitKind::Work {
            assert!(report.best.is_some(), "{kind:?}");
        }
    }
}

#[test]
fn a_limit_in_the_head_still_examines_what_the_budget_allows() {
    let mut engine = engine();
    engine.limits.fields = 2;
    let headers: [Header<'_>; 2] = [(b"cookie", b"c=<b"), (b"x-a", b"1")];
    let uri = b"/a?p=1&q=2&r=<script>&s=3";
    let (values, report) = trace(&engine, &head(uri, &headers), &[b"body"]);
    let expected = [
        row("url", "", "/a"),
        row("url_param", "p", "1"),
        row("url_param", "q", "2"),
        // What was not divided is examined as it is.
        row("url_param", "", "p=1&q=2&r=<script>&s=3"),
        row("cookie", "", "c=<b"),
        row("header", "x-a", "1"),
        row("body", "", "body"),
    ];
    assert_eq!(rows(&values), expected);
    let found = report.best_after_head.unwrap();
    assert!(found.score.keywords.contains(&b"<script".to_vec()));
    let gaps = report.gaps.iter();
    let gaps: Vec<_> = gaps.map(|gap| (gap.location.name(), gap.reason)).collect();
    let limit = Reason::Limit(LimitKind::Fields);
    assert_eq!(gaps, [("url_param", limit), ("cookie", limit)]);
}

#[test]
fn a_limit_while_scoring_keeps_the_highest_single_score() {
    let uri = b"/?q=<script>";
    let head = head(uri, &[]);
    let whole = trace(&engine(), &head, &[]).1.best.unwrap();
    // The highest score that one of its keywords has alone.
    let alone = whole.score.keywords.iter().map(|word| {
        let list = std::slice::from_ref(word);
        MODEL.scores.score(Pool::Base, list).score
    });
    let highest = alone.fold(0.0, f64::max);
    assert!(highest < whole.score.score);
    let mut seen = BTreeSet::new();
    for work in (1..5_000).rev() {
        let mut engine = engine();
        engine.limits.work_bytes = work;
        let (_, report) = trace(&engine, &head, &[]);
        if report.is_complete() {
            assert_eq!(report.best.as_ref(), Some(&whole));
            continue;
        }
        let Some(found) = report.best else { break };
        if found.score.keywords == whole.score.keywords && found.score.scored.is_empty() {
            assert_eq!(found.score.score, highest);
            let kinds = report.gaps.iter().map(|gap| gap.reason);
            assert!(kinds.eq([Reason::Limit(LimitKind::Work)]));
            seen.insert(work);
        }
    }
    assert!(!seen.is_empty());
}

#[test]
fn the_work_grows_with_the_number_of_headers() {
    // Tiny values cost time too, so they end at a limit.
    let names: Vec<Vec<u8>> = (0..100_000_u32)
        .map(|number| format!("h{number}").into_bytes())
        .collect();
    let headers: Vec<Header<'_>> = names.iter().map(|name| (&**name, &b"1"[..])).collect();
    let (values, report) = trace(&engine(), &head(b"/", &headers), &[]);
    assert!(!report.is_complete());
    assert!(values.len() < 20_000, "{}", values.len());
    let (values, report) = trace(&engine(), &head(b"/", &headers[..1000]), &[]);
    assert!(report.is_complete());
    assert_eq!(values.len(), 1001);
}

#[test]
fn a_long_key_is_not_copied_for_every_segment() {
    // Each segment has the key of the whole path.
    let uri = [b"/<script>".to_vec(), b"/a".repeat(200_000)].concat();
    let (_, report) = run(&uri, b"");
    assert!(!report.is_complete());
    let keys = report.events.iter().map(|event| match event {
        ScanEvent::Indicators { key, .. }
        | ScanEvent::ParamHit { key }
        | ScanEvent::TypeSample { key, .. } => key.len(),
        _ => 0,
    });
    let most = usize::try_from(Limits::default().work_bytes).unwrap();
    assert!(keys.sum::<usize>() <= most);
    // The finding was not confirmed, and not refuted either.
    assert!(report.best.is_some());
}

/// Whether the report is complete with so many bytes of work.
fn is_complete_with(work: u64, uri: &[u8]) -> bool {
    let mut engine = engine();
    engine.limits.work_bytes = work;
    trace(&engine, &head(uri, &[]), &[]).1.is_complete()
}

#[test]
fn a_name_is_scanned_only_once_for_a_long_value() {
    // The value has 16 parts, and each of them belongs to the same unusual name.
    let name = [&b"A"[..], &b"/**/".repeat(16_000)].concat();
    let value = b"1".repeat(16 * 65_536 - 70_000);
    let uri = [b"/?", &*name, b"=", &value].concat();
    // One scan of the name of 64,001 bytes counts 240,000 bytes of work. With a scan for each part
    // the request needs 19.2 million bytes, with only one 15.9 million.
    assert!(is_complete_with(17_500_000, &uri));

    // Each part still tells the trace the scan of the name.
    let (values, _) = run(&uri, b"");
    assert_eq!(values.len(), 16);
    for part in &values[1..] {
        let kinds: Vec<_> = part.scans.iter().map(|(of, ..)| *of).collect();
        assert_eq!(kinds, [ScanOf::Name, ScanOf::Value]);
        assert_eq!(part.scans[0], values[1].scans[0]);
        assert_eq!(part.scans[0].1, name);
        assert_eq!(part.scored[0].0, values[1].scored[0].0);
    }
}

#[test]
fn a_repeated_name_is_scanned_only_once() {
    // A list in a path. Each item has the name of the list.
    let name = b"/**/".repeat(2_000);
    let uri = [b"{\"", &*name, b"\":[1", &b",1".repeat(499), b"]}"].concat();
    let (values, _) = run(&uri, b"");
    let names = values.iter().map(|value| value.scans[0].clone());
    assert_eq!(names.filter(|scan| scan.0 == ScanOf::Name).count(), 500);
    assert!(is_complete_with(38_000_000, &uri));
}

#[test]
fn a_text_that_is_name_and_value_is_scanned_only_once() {
    let name = b"/**/".repeat(16_000);
    let uri = [b"/?", &*name].concat();
    let (values, _) = run(&uri, b"");
    let [(of_name, first, _), (of_value, second, _)] = &*values[1].scans else {
        unreachable!()
    };
    assert_eq!((of_name, of_value), (&ScanOf::Name, &ScanOf::Value));
    assert_eq!((first, second), (&name, &name));
    // With two scans it would be 1,310,000 bytes, with one it is 1,070,000.
    assert!(is_complete_with(1_200_000, &uri));
}

#[test]
fn every_part_of_a_long_value_is_merged_with_the_name() {
    let text = [&b"1".repeat(65_536)[..], b"1 union select"].concat();
    let found = best(&[b"/?%3Cscript%3E=", &*text].concat(), b"");
    assert_eq!(found.text, b"<script>?1 union select");
    for word in ["<script", "union"] {
        assert!(found.score.keywords.contains(&word.into()), "{word}");
    }
}

// `ValueWork::Bounded`.

fn bounded<'a>() -> Engine<'a> {
    Engine {
        switches: Switches {
            value_work: ValueWork::Bounded,
            ..Switches::CPP
        },
        ..engine()
    }
}

/// Adds up what the scans of each value found, and keeps the outcomes.
#[derive(Default)]
struct Outcomes {
    /// Kind, input and outcome of each scan.
    scans: Vec<(ScanOf, Vec<u8>, Outcome)>,
    /// The bytes of the texts in the findings of all scans.
    texts: usize,
}

impl Trace for Outcomes {
    fn scan(&mut self, of: ScanOf, input: &[u8], result: &Scan) {
        self.scans.push((of, input.to_vec(), result.outcome));
        if let Some(findings) = &result.findings {
            let patterns = findings.patterns.values().flatten();
            let lists = findings.keywords.iter().chain(&findings.regexes);
            self.texts += lists.chain(patterns).map(Vec::len).sum::<usize>();
        }
    }
}

fn outcomes(engine: &Engine<'_>, uri: &[u8], body: &[u8]) -> (Outcomes, Report) {
    let mut seen = Outcomes::default();
    let mut inspection = Inspection::head(engine, &head(uri, &[]), &mut seen);
    inspection.body(body);
    let report = inspection.finish();
    (seen, report)
}

const STOPPED: Outcome = Outcome::Incomplete(LimitKind::Work);
const OF_WORK: Reason = Reason::Limit(LimitKind::Work);

/// A text of so many bytes that ends at the limit for the work of one scan.
fn expensive(bytes: usize) -> Vec<u8> {
    let start =
        b"[aa]'* id //c\n ../..2f \" \" %g1 %c0%ae \"a\",\"b\" 0x41/ /%c1%9c ^sele^ct \t/*%2525";
    let mut text = start.to_vec();
    while text.len() < bytes {
        text.extend(b"a ");
    }
    text.truncate(bytes);
    text
}

/// A text of so many bytes with patterns that match nearly all of it.
fn long_matches(bytes: usize) -> Vec<u8> {
    let end = b" $a . b }} } %> ' \" ) ` from a.b where c -- \n";
    let mut text = b"1 union select a /* ".to_vec();
    while text.len() + end.len() < bytes {
        text.extend(b"{a");
    }
    text.truncate(bytes - end.len());
    text.extend(end);
    text
}

/// All parts of a long value but the last have this length.
const PART: usize = 65_536;

/// A text in JSON, with quotes.
fn json(text: &[u8]) -> String {
    let escaped = text.iter().map(|byte| {
        if byte.is_ascii_alphanumeric() || *byte == b' ' {
            char::from(*byte).to_string()
        } else {
            format!("\\u{byte:04x}")
        }
    });
    format!("\"{}\"", escaped.collect::<String>())
}

fn base64(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut count) = (Vec::new(), 0_u32, 0);
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        bits = (bits << 6 | u32::from(digit)) & 0xFFFF;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from(bits >> count & 0xFF).unwrap());
        }
    }
    out
}

#[test]
fn the_golden_requests_have_the_same_report_with_the_switch() {
    let path = "../oas-eval/tests/golden/request.cases.jsonl.gz";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let lines = BufReader::new(GzDecoder::new(File::open(path).unwrap())).lines();
    let text = |value: &serde_json::Value| base64(value.as_str().unwrap());
    let mut different = Vec::new();
    let mut requests = 0;
    for line in lines {
        let case: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        requests += 1;
        let uri = text(&case["uri"]);
        let headers = case["headers"].as_array().unwrap().iter();
        let headers: Vec<_> = headers
            .map(|pair| (text(&pair[0]), text(&pair[1])))
            .collect();
        let headers: Vec<Header<'_>> = headers.iter().map(|(a, b)| (&**a, &**b)).collect();
        let body: Vec<_> = case["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(text)
            .collect();
        let body: Vec<&[u8]> = body.iter().map(Vec::as_slice).collect();
        let all = trace(&engine(), &head(&uri, &headers), &body).1;
        let ours = trace(&bounded(), &head(&uri, &headers), &body).1;
        if all != ours {
            different.push(case["id"].clone());
        }
    }
    assert_eq!(requests, 5_177);
    assert!(different.is_empty(), "{different:?}");
}

#[test]
fn one_value_cannot_use_the_budget_of_the_next() {
    // Together a little less than 1 MiB.
    let long = expensive(PART).repeat(15);
    let body = format!("{{\"a\":{},\"b\":\"<script>\"}}", json(&long));
    assert!((900_000..1_048_576).contains(&body.len()));
    let (seen, report) = outcomes(&bounded(), b"", body.as_bytes());
    let is_of_b = |event: &ScanEvent| matches!(event, ScanEvent::Detection { name, score, .. } if name == b"b" && *score > 6.0);
    assert!(report.events.iter().any(is_of_b));
    let (last, long) = seen.scans.split_last().unwrap();
    assert_eq!(last.2, Outcome::Complete);
    assert_eq!(long.len(), 15);
    assert!(long.iter().all(|scan| scan.2 == STOPPED));
    let gaps: Vec<_> = report.gaps.iter().map(|gap| gap.reason).collect();
    assert_eq!(gaps, [OF_WORK]);

    // A name can be as long. The values are still examined.
    let uri = [b"/?", &*expensive(900_000), b"=<script>&b=<script>"].concat();
    let (seen, report) = outcomes(&bounded(), &uri, b"");
    let scans: Vec<_> = seen.scans.iter().map(|scan| (scan.0, scan.2)).collect();
    let value = (ScanOf::Value, Outcome::Complete);
    assert_eq!(scans, [value, (ScanOf::Name, STOPPED), value, value]);
    assert!(!report.is_complete());
    let found = report.best_after_head.unwrap();
    assert!(found.score.keywords.contains(&b"<script".to_vec()));
}

#[test]
fn all_scans_of_a_request_end_at_their_limit() {
    let body = expensive(PART).repeat(15);
    let uri = [b"/?q=", &*body].concat();
    let (seen, report) = outcomes(&bounded(), &uri, &body);
    // The first scans have found something, and the last ones have nothing left. All are there.
    assert_eq!(seen.scans.len(), 1 + 30);
    assert_eq!(seen.scans.last().unwrap().2, STOPPED);
    assert!(report.best.is_some());
    assert_eq!(report.gaps.len(), 2);
}

/// Many short names below a long one.
fn names_below(long: usize, count: usize) -> Vec<u8> {
    let fields: Vec<_> = (0..count)
        .map(|number| format!("\"{number:x}\":1"))
        .collect();
    format!(
        "{{{}:{{{}}}}}",
        json(&b"/**/".repeat(long / 4)),
        fields.join(",")
    )
    .into_bytes()
}

#[test]
fn many_names_with_one_long_start_end_at_their_limit() {
    let limits = ValueWork::Bounded.limits().unwrap();
    let uri = names_below(1_000, 1_000);
    let (seen, report) = outcomes(&bounded(), &uri, b"");
    assert!(!report.is_complete());
    let names = || seen.scans.iter().filter(|scan| scan.0 == ScanOf::Name);
    let values = || seen.scans.iter().filter(|scan| scan.0 == ScanOf::Value);
    assert_eq!((names().count(), values().count()), (1_000, 1_000));
    // The scans of the names that are complete, counted again one by one.
    let work_of = |name: &[u8]| {
        let sample = Sample {
            value: name,
            stage: Stage::Url,
            binary: false,
            split: None,
        };
        let mut budget = Budget::new(Limits::default());
        let work = ValueWork::Bounded;
        let mut scratch = Scratch::default();
        let result = scan(&sample, &MODEL.signatures, work, &mut scratch, &mut budget);
        assert_eq!(result.outcome, Outcome::Complete);
        budget.work_used()
    };
    let is_complete = |scan: &&(ScanOf, Vec<u8>, Outcome)| scan.2 == Outcome::Complete;
    let complete: u64 = names()
        .filter(is_complete)
        .map(|scan| work_of(&scan.1))
        .sum();
    let all: u64 = names().map(|scan| work_of(&scan.1)).sum();
    assert!(
        (limits.names_work / 2..=limits.names_work).contains(&complete),
        "{complete}"
    );
    assert!(all > 3 * limits.names_work, "{all}");
    assert_eq!(names().next_back().unwrap().2, STOPPED);
    // The values do not depend on that.
    assert!(values().all(|scan| scan.2 == Outcome::Complete));
}

#[test]
fn a_value_is_scanned_again_if_the_scan_of_the_same_name_was_not_complete() {
    // The names use up their limit. The last one has the same text as its value.
    let names = (0..12_u32).map(|number| {
        let text = [&b"/**/".repeat(12_000)[..], number.to_string().as_bytes()].concat();
        [&*text, b"=1&"].concat()
    });
    let last = [&b"<script>"[..], &b"a".repeat(60_000)].concat();
    let uri = [
        b"/?",
        &*names.flatten().collect::<Vec<_>>(),
        &last,
        b"=",
        &last,
    ]
    .concat();
    let (seen, report) = outcomes(&bounded(), &uri, b"");
    let [.., of_name, of_value] = &*seen.scans else {
        unreachable!()
    };
    assert_eq!((of_name.0, of_name.2), (ScanOf::Name, STOPPED));
    assert_eq!((of_value.0, of_value.2), (ScanOf::Value, Outcome::Complete));
    assert!(of_name.1 == last && of_value.1 == last);
    assert!(report.gaps.iter().any(|gap| gap.reason == OF_WORK));
    let is_found =
        |event: &ScanEvent| matches!(event, ScanEvent::Detection { name, .. } if *name == last);
    assert!(report.events.iter().any(is_found));
}

#[test]
fn the_texts_of_all_scans_together_are_bounded() {
    let limits = ValueWork::Bounded.limits().unwrap();
    let parts = long_matches(PART).repeat(15);
    let uri = [b"/?q=", &*parts].concat();
    let (ours, report) = outcomes(&bounded(), &uri, &parts);
    // The short forms come in addition.
    let most = usize::try_from(limits.request_texts).unwrap() + 100_000;
    assert!((most / 2..=most).contains(&ours.texts), "{}", ours.texts);
    assert!(outcomes(&engine(), &uri, &parts).0.texts > most);
    let output = Reason::Limit(LimitKind::Output);
    assert!(report.gaps.iter().any(|gap| gap.reason == output));
}

#[test]
fn a_limit_keeps_the_score_of_what_was_found() {
    // The first pass finds everything, and the limit leaves out later steps.
    let value = [&expensive(30_000)[..], b" 1 union select a from b"].concat();
    let (seen, report) = outcomes(&bounded(), b"", &value);
    assert_eq!(seen.scans.last().unwrap().2, STOPPED);
    let found = report.best.unwrap();
    for word in ["union", "select", "from", "id"] {
        assert!(found.score.keywords.contains(&word.into()), "{word}");
    }
    let score = MODEL.scores.score(Pool::Base, &found.score.scored);
    assert_eq!(found.score.score, score.score);
    assert!(score.score > 8.0);

    // Texts that are not kept count for the score all the same.
    let value = long_matches(60_000);
    let (seen, ours) = outcomes(&bounded(), b"", &value);
    let (_, all) = outcomes(&engine(), b"", &value);
    let stopped = Outcome::Incomplete(LimitKind::Output);
    assert_eq!(seen.scans.last().unwrap().2, stopped);
    let (ours, all) = (ours.best.unwrap(), all.best.unwrap());
    assert_eq!(ours.score, all.score);
    assert_eq!(ours.attack_types, all.attack_types);
}

#[test]
fn only_name_and_data_of_a_part_are_values() {
    let headers: [Header<'_>; 1] = [(b"content-type", b"multipart/form-data; boundary=B")];
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b.txt\"\r\n\
                 Content-Type: text/plain\r\n\r\n1\r\n--B--\r\n";
    let (values, report) = trace(&engine(), &head(b"", &headers), &[body]);
    let values = rows(&values);
    let of_body = values.iter().filter(|row| row.0 == "body");
    assert!(of_body.eq([&row("body", "a", "1")]));
    assert_eq!(report.gaps, []);
}

fn examining_part_headers<'a>() -> Engine<'a> {
    let mut engine = engine();
    engine.switches.part_headers = PartHeaders::Examined;
    engine
}

#[test]
fn a_finding_in_a_file_name_has_the_name_of_its_field() {
    let headers: [Header<'_>; 1] = [(b"content-type", b"multipart/form-data; boundary=B")];
    let head = head(b"", &headers);
    let start = "--B\r\nContent-Disposition: form-data; name=\"a\"";
    let end = "Content-Type: text/plain\r\n\r\n1\r\n--B--\r\n";
    for (body, field) in [
        (
            format!("{start}; filename=\"<script>.txt\"\r\n{end}"),
            "a.filename",
        ),
        (
            format!("{start}; filename*=UTF-8''%3Cscript%3E.txt\r\n{end}"),
            "a.filename",
        ),
        (format!("{start}\r\nX-B: <script>\r\n{end}"), "a.header"),
    ] {
        let body = body.as_bytes();
        let (values, report) = trace(&examining_part_headers(), &head, &[body]);
        let best = report.best.clone().unwrap();
        assert_eq!(best.location, Location::Body);
        assert_eq!(best.name, field.as_bytes());
        assert!(best.score.keywords.contains(&b"<script".to_vec()));
        assert_eq!(report.gaps, []);
        // It comes before the data.
        let of_body = values
            .iter()
            .filter(|value| value.location == Location::Body);
        let names: Vec<_> = of_body.map(|value| &*value.name).collect();
        assert_eq!(names, [field.as_bytes(), b"a"]);
        let pieces: Vec<_> = body.chunks(3).collect();
        assert_eq!(trace(&examining_part_headers(), &head, &pieces).1, report);
        assert_eq!(trace(&engine(), &head, &[body]).1.best, None);
    }
}

#[test]
fn a_file_name_is_taken_apart_like_the_data_of_a_part() {
    let headers: [Header<'_>; 1] = [(b"content-type", b"multipart/form-data; boundary=B")];
    let head = head(b"", &headers);
    let of_body = |body: String| -> Vec<_> {
        let (values, _) = trace(&examining_part_headers(), &head, &[body.as_bytes()]);
        let of_body = rows(&values).into_iter().filter(|row| row.0 == "body");
        of_body.map(|(_, name, value)| (name, value)).collect()
    };
    for text in ["b.txt", "{'c':1}", "c=1&d=2", "b%2525", "aGVsbG8gd29ybGQ="] {
        let name = format!("filename*={text}");
        let of_name = of_body(format!(
            "--B\r\nContent-Disposition: form-data; name=a; {name}\r\n\r\n1\r\n--B--"
        ));
        let of_data = of_body(format!(
            "--B\r\nContent-Disposition: form-data; name=a.filename\r\n\r\n{text}\r\n--B--"
        ));
        let (last, of_name) = of_name.split_last().unwrap();
        assert_eq!(*last, ("a".to_owned(), "1".to_owned()));
        assert_eq!(of_name, of_data, "{text}");
    }
}

#[test]
fn a_file_name_is_never_taken_for_a_file() {
    let headers: [Header<'_>; 1] = [(b"content-type", b"multipart/form-data; boundary=B")];
    let head = head(b"", &headers);
    let png = [&PNG[..24], b"<script>", &PNG[24..]].concat();
    let png: String = png.iter().map(|byte| format!("%{byte:02X}")).collect();
    for file_name in ["%PDF-1.4 <script> %%EOF", &png] {
        let header = format!("Content-Disposition: form-data; name=a; filename=\"{file_name}\"");
        let body = format!("--B\r\n{header}\r\n\r\n1\r\n--B--\r\n");
        let (_, report) = trace(&examining_part_headers(), &head, &[body.as_bytes()]);
        assert_eq!(report.gaps, [], "{header}");
        let best = report.best.clone().unwrap();
        assert_eq!(best.name, b"a.filename", "{header}");
        assert!(best.score.keywords.contains(&b"<script".to_vec()));
        let pieces: Vec<_> = body.as_bytes().chunks(3).collect();
        assert_eq!(trace(&examining_part_headers(), &head, &pieces).1, report);
    }
}

#[test]
fn a_file_with_the_name_of_a_new_field_is_skipped_as_before() {
    let headers: [Header<'_>; 1] = [(b"content-type", b"multipart/form-data; boundary=B")];
    let head = head(b"", &headers);
    for name in ["a", "a.filename", "a.header"] {
        // Fields of the headers stand before the data and between two files.
        let start = format!(
            "--B\r\nContent-Disposition: form-data; name={name}; filename=b\r\nX: c\r\n\r\n"
        );
        let part = [start.as_bytes(), PNG, b"\r\n"].concat();
        let body = [&*part, &*part, b"--B--"].concat();
        let skipped = |engine: &Engine<'_>, pieces: &[&[u8]]| {
            let (values, _) = trace(engine, &head, pieces);
            let files = values.into_iter().filter(|value| value.content.is_some());
            files
                .map(|value| (value.name, value.content))
                .collect::<Vec<_>>()
        };
        let png = Some(Skipped::File(FileType::Png));
        let expected = vec![(name.as_bytes().to_vec(), png); 2];
        assert_eq!(skipped(&engine(), &[&body]), expected);
        assert_eq!(skipped(&examining_part_headers(), &[&body]), expected);
        let pieces: Vec<_> = body.chunks(3).collect();
        assert_eq!(skipped(&examining_part_headers(), &pieces), expected);
    }
}

#[test]
fn head_and_body_each_have_the_whole_limit_for_input() {
    let mut engine = engine();
    engine.limits.body_bytes = 20;
    let body = &b"a=12345678&b=9012345"[..];
    let gaps = |uri: &[u8], pieces: &[&[u8]]| {
        let (_, report) = trace(&engine, &head(uri, &[]), pieces);
        let gaps = report.gaps.iter().map(|gap| (gap.location, gap.reason));
        gaps.collect::<Vec<_>>()
    };
    let is_over = |location| (location, Reason::Limit(LimitKind::Body));
    assert_eq!(gaps(b"/?c=1", &[body]), []);
    let (start, end) = body.split_at(7);
    assert_eq!(gaps(b"/?c=1", &[b"", start, end]), []);
    assert_eq!(
        gaps(b"/?c=1", &[start, end, b"6"]),
        [is_over(Location::Body)]
    );
    // The head can go over it too. The body is still read then.
    let uri = b"/?c=1234567890123456789";
    assert_eq!(gaps(uri, &[]), gaps(uri, &[body]));
    assert!(gaps(uri, &[body]).contains(&is_over(Location::UrlParam)));
}

/// With parts of long values that overlap.
fn overlapping<'a>(bytes: usize) -> Engine<'a> {
    let mut engine = engine();
    engine.switches.long_values = LongValues::Overlapping { bytes };
    engine
}

const BORDER: &[u8] = b"1 union select";

/// `BORDER` at this place, with other text around it.
fn with_border_text(at: usize) -> Vec<u8> {
    let filler = |count| b"1 ".iter().copied().cycle().take(count);
    let mut value: Vec<u8> = filler(at).collect();
    value.extend_from_slice(b" ");
    value.extend_from_slice(BORDER);
    value.extend(b" ".iter().copied().chain(filler(200)));
    value
}

#[test]
fn a_text_on_the_border_of_two_windows_is_found() {
    let find = |engine: &Engine<'_>, at| trace(engine, &head(b"/", &[]), &[&with_border_text(at)]);
    let (_, alone) = find(&engine(), 1_000);
    let alone = alone.best.unwrap();
    let mut missing = 0;
    for at in 65_536 - 64..=65_536 + 64 {
        let (values, report) = find(&overlapping(1024), at);
        assert_eq!(values.len(), 3);
        assert!(report.is_complete());
        let found = report.best.unwrap();
        assert_eq!(found.location, Location::Body);
        assert_eq!(found.score, alone.score, "{at}");
        assert_eq!(found.patterns, alone.patterns, "{at}");
        assert_eq!(found.attack_types, alone.attack_types, "{at}");
        let (_, report) = find(&engine(), at);
        missing += usize::from(report.best.is_none_or(|found| found.score != alone.score));
    }
    assert!(missing > 0);
}

/// 672 characters of Base64 without a padding.
fn base64_text() -> String {
    "c29tZSB3b3Jkcy4u".repeat(42)
}

#[test]
fn a_text_on_the_border_is_found_before_a_part_that_is_taken_apart() {
    let score = |engine: &Engine<'_>, body: &[u8]| {
        let (_, report) = trace(engine, &head(b"/", &[]), &[body]);
        assert!(report.is_complete());
        report.best.map_or(0.0, |found| found.score.score)
    };
    let start = |at: usize| {
        let mut value = with_border_text(at);
        value.truncate(at + 1 + BORDER.len());
        value
    };
    let alone = score(&engine(), &start(1_000));
    let mut tails: Vec<String> = [" x|y", ";a;b", "=aGVsbG8gd29ybGQ=", r#"={"bcdef":"gh"}"#]
        .map(str::to_owned)
        .into();
    tails.extend(["", "a", "ab", "abc"].map(|more| [more, &base64_text()].concat()));
    for tail in &tails {
        let mut missing = 0;
        for at in 65_536 - 30..=65_536 + 8 {
            let value = [&start(at), tail.as_bytes()].concat();
            let text = std::str::from_utf8(&value).unwrap();
            let inner = format!(r#"{{"a":"{}"}}"#, text.replace('"', "\\\""));
            // Letters behind the text make another word of its end.
            let expected = if tail.starts_with(|first: char| first.is_ascii_alphabetic()) {
                let value = [&start(1_000), tail.as_bytes()].concat();
                score(&engine(), &value).min(alone)
            } else {
                alone
            };
            for body in [&value, inner.as_bytes()] {
                let found = score(&overlapping(1024), body);
                assert!(found >= expected, "{at} {tail}: {found} {expected}");
            }
            missing += usize::from(score(&engine(), &value) < expected);
        }
        assert!(missing > 0, "{tail}");
    }
}

#[test]
fn a_find_in_the_overlap_counts_once() {
    // The text is whole at the end of the first part and in the overlap.
    let value = with_border_text(65_536 - 150);
    let (values, report) = trace(&overlapping(1024), &head(b"/", &[]), &[&value]);
    let scores = |value: &Value| value.scored.iter().map(|(score, _)| score.score).collect();
    let scores: Vec<Vec<f64>> = values.iter().map(scores).collect();
    let best = report.best.unwrap();
    let score = best.score.score;
    assert_eq!(scores[1..], [vec![score], vec![score]]);
    // The first of the two is the best one, and it is the same as without an overlap.
    let accepted: Vec<_> = values[1..].iter().map(|value| value.scored[0].1).collect();
    assert_eq!(accepted, [Some(true), Some(false)]);
    let (_, parts) = trace(&engine(), &head(b"/", &[]), &[&value]);
    assert_eq!(parts.best.unwrap(), best);
}

#[test]
fn work_grows_by_less_than_two_percent() {
    let body = b"some words 12 ".repeat(1024 * 1024 / 14);
    // The smallest limit that is enough is what was counted.
    let work = |mut engine: Engine<'_>| {
        let (mut low, mut high) = (0, Limits::default().work_bytes);
        while low < high {
            engine.limits.work_bytes = (low + high) / 2;
            if inspect(&engine, &head(b"/", &[]), &body).is_complete() {
                high = engine.limits.work_bytes;
            } else {
                low = engine.limits.work_bytes + 1;
            }
        }
        low
    };
    let (parts, overlapping) = (work(engine()), work(overlapping(1024)));
    assert!(parts < Limits::default().work_bytes);
    assert!(overlapping > parts);
    assert!(
        (overlapping - parts) * 100 < parts * 2,
        "{parts} {overlapping}"
    );
}
