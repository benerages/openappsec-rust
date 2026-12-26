//! Reading and writing the files, as docs/learnd/behaviour/files.md says.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::thread;

use common::{again, bytes, canonical, kept, sequences, written};
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use oas_learn_core::{
    Budget, CarryOn, Central, Decided, Decisions, Encoding, FromFile, Groups, LimitKind, Limits,
    Log, Monitor, ReadError, ScannerState, State, StateFile, TextId, Texts, ToFile, Trust, Window,
    read,
};
use serde_json::{Value, json};

const KINDS: [&str; 7] = [
    "window",
    "state",
    "trust",
    "monitor",
    "scanners",
    "central",
    "decisions",
];

fn budget() -> Budget {
    Budget::new(Limits::DEFAULT)
}

fn load<T: FromFile>(file: impl AsRef<[u8]>) -> Result<T, ReadError> {
    read(&mut file.as_ref(), &mut budget()).map(|(value, _)| value)
}

fn error<T: FromFile>(file: impl AsRef<[u8]>) -> Option<ReadError> {
    load::<T>(file).err()
}

/// What is written for a file of a kind, as a value.
fn value(kind: &str, file: impl AsRef<[u8]>) -> Result<Value, ReadError> {
    again(kind, &mut file.as_ref(), &mut budget(), Encoding::Plain)
        .map(|(file, _)| serde_json::from_slice(&file).unwrap())
}

fn gzip(content: impl AsRef<[u8]>) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content.as_ref()).unwrap();
    encoder.finish().unwrap()
}

/// Random numbers that are the same in each run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        n ^ (n >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(end).unwrap()).unwrap()
    }
}

/// Gives pieces of the given sizes, again and again, and fails with an error at the end if there is one.
struct Pieces<'a> {
    data: &'a [u8],
    sizes: Vec<usize>,
    calls: usize,
    interrupted: bool,
    end: Option<io::ErrorKind>,
}

impl<'a> Pieces<'a> {
    fn new(data: &'a [u8], sizes: Vec<usize>) -> Self {
        Self {
            data,
            sizes,
            calls: 0,
            interrupted: false,
            end: None,
        }
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl BufRead for Pieces<'_> {
    /// Each second call is interrupted, which is no error.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.data.is_empty()
            && let Some(kind) = self.end
        {
            return Err(kind.into());
        }
        let size = self.sizes[self.calls % self.sizes.len()];
        Ok(&self.data[..size.min(self.data.len())])
    }

    fn consume(&mut self, amount: usize) {
        self.calls += 1;
        self.data = &self.data[amount..];
    }
}

// --- the recorded answers and the text

#[test]
fn every_example_of_the_text_reads_and_writes_the_same_meaning() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let texts = root.join("tools/learnd-oracle/texts");
    let (mut equal, mut listed, mut unexplained) = (0, 0, Vec::new());
    let mut places = common::Places::new();
    let mut compare = |name: String, kind: &str, go: &Value, ours: &Value| {
        if canonical(go) == canonical(ours) {
            equal += 1;
            return;
        }
        let (expected, found) = kept(kind, go);
        if canonical(&expected) != canonical(ours) {
            unexplained.push(format!("{name}: {go} but {ours}"));
            return;
        }
        listed += 1;
        for (place, count) in found {
            *places.entry(place).or_default() += count;
        }
    };

    let steps = texts.join("05-files.steps.jsonl");
    let mut damaged = 0;
    for sequence in sequences(&steps, &texts.join("05-files.answers.jsonl")) {
        for line in &sequence.steps {
            let Some(step) = line.get("read") else {
                continue;
            };
            let name = format!("{} {}", sequence.id, line["step"]);
            let kind = step["kind"].as_str().unwrap();
            let answers = &sequence.answers[&line["step"].as_u64().unwrap()];
            assert_eq!(answers.len(), 1, "{name}");
            let answer = &answers[0];
            let file = bytes(step);
            let result = again(kind, &mut &*file, &mut budget(), Encoding::Plain);
            if answer["error"] != "" {
                assert_eq!(result.err(), Some(ReadError::Damaged), "{name}");
                damaged += 1;
                continue;
            }
            let (file, encoding) = result.unwrap_or_else(|error| panic!("{name}: {error}"));
            let expected = match answer["encoding"].as_str().unwrap() {
                "plain" => Encoding::Plain,
                _ => Encoding::Gzip,
            };
            assert_eq!(encoding, expected, "{name}");
            let ours = serde_json::from_slice(&file).unwrap();
            compare(name, kind, &answer["value"], &ours);
        }
    }

    // The files in the text itself. Go gives `monitor` its own name.
    let text = include_str!("../../../docs/learnd/behaviour/files.md");
    let text = text.split_once("\n## The files\n").unwrap().1;
    let text = text.split_once("\n## Writing\n").unwrap().0;
    let examples = text.split("```json\n").skip(1);
    let examples: Vec<&str> = examples.map(|e| e.split_once("```").unwrap().0).collect();
    assert_eq!(examples.len(), KINDS.len());
    for (kind, example) in KINDS.iter().zip(examples) {
        let example = example.replace("\"monitor\"", "\"Monitor\"");
        let go = serde_json::from_str(&example).unwrap();
        let ours = value(kind, &example).unwrap();
        compare(format!("text {kind}"), kind, &go, &ours);
    }

    assert_eq!(unexplained, Vec::<String>::new());
    // 124 answers and 7 examples
    assert_eq!((damaged, equal, listed), (56, 37, 38));
    let expected = [
        ("false indicator", 2),
        ("no unifiedIndicators", 3),
        ("null for an empty list", 34),
        ("null for an empty map", 2),
    ];
    assert_eq!(places, expected.into());
}

#[test]
fn names_of_fields_ignore_case() {
    let file = r#"{"Window_Logger":[{"KEY":"a","vAlue":[{"\u212aey":"x","VALUE":["1"]}]}]}"#;
    let expected = json!({"window_logger":[{"key":"a","value":[{"key":"x","value":["1"]}]}]});
    assert_eq!(value("window", file).unwrap(), expected);
    assert!(
        load::<StateFile>(r#"{"confidence_ſet":[]}"#)
            .unwrap()
            .set
            .is_some()
    );
    assert!(
        load::<StateFile>(r#"{"confidence_\u017fet":[]}"#)
            .unwrap()
            .set
            .is_some()
    );
    // Other names, whatever their value is.
    for name in [
        "windowlogger",
        "window-logger",
        "window_logger ",
        "wındow_logger",
        "",
    ] {
        let file = format!(r#"{{"{name}":1}}"#);
        assert_eq!(
            value("window", file).unwrap(),
            json!({"window_logger":[]}),
            "{name}"
        );
    }
    // Names in maps are data.
    let file = r#"{"unifiedIndicators":{"logger":{"k":{"Types":{"a":[],"A":[]}},"K":{}}}}"#;
    let central = load::<Central>(file).unwrap();
    assert_eq!(central.entries.len(), 2);
    let k = central.texts.find("k").unwrap();
    assert_eq!(central.entries[&k].types.len(), 2);
}

#[test]
fn unknown_fields_and_null_are_ignored() {
    let file = r#"{"tracking_keys":["a",{"b":[1.5e3,true,false,null,"\u0041"]},{},[]],
        "confidence_set":[{"key":"k","value":null,"x":{}},{"key":null}],"version":null}"#;
    let expected = json!({"confidence_set":[
        {"key":"k","value":{"first":null,"second":0}},
        {"key":"","value":{"first":null,"second":0}}],"confidence_levels":null});
    assert_eq!(value("state", file).unwrap(), expected);
    // What is skipped has to be JSON all the same.
    for wrong in [
        "tru",
        "nul",
        "falsE",
        "01",
        "1.",
        ".1",
        "-",
        "+1",
        "1e",
        "1e+",
        "--1",
        "'a'",
        "[1,]",
        "[,]",
        "[1 2]",
        "{\"a\"}",
        "{\"a\":}",
        "{\"a\":1,}",
        "{1:2}",
        "{,}",
        "[}",
        "{]",
        "\"\\u12g4\"",
        "\"\\u12\"",
        "\"\n\"",
        "\"\\'\"",
        "NaN",
        "",
    ] {
        for file in [format!(r#"{{"x":{wrong}}}"#), format!(r#"{{"x":[{wrong}"#)] {
            assert_eq!(error::<Log>(&file), Some(ReadError::Damaged), "{file}");
        }
    }
    // A long name that nobody knows is no text over the limit.
    let long = "n".repeat(100_000);
    assert_eq!(error::<Log>(format!(r#"{{"{long}":"{long}"}}"#)), None);
}

#[test]
fn a_repeated_field_ends_like_in_go() {
    let entry = |content: &str| {
        let file = format!(r#"{{"window_logger":[{{"key":"k","value":[{{{content}}}]}}]}}"#);
        value("window", file).unwrap()["window_logger"][0]["value"][0].clone()
    };
    for (content, expected) in [
        (r#""key":"a","KEY":"b""#, json!({"key":"b","value":[]})),
        (
            r#""value":["1","2"],"value":["3"]"#,
            json!({"key":"","value":["3"]}),
        ),
        (
            r#""value":["1","2"],"value":[null,"3"]"#,
            json!({"key":"","value":["1","3"]}),
        ),
        (
            r#""value":["1","2","3"],"value":["4"],"value":[null,null,null]"#,
            json!({"key":"","value":["2","3","4"]}),
        ),
        (
            r#""value":["1"],"value":[],"value":[null]"#,
            json!({"key":"","value":[""]}),
        ),
        (
            r#""value":["1"],"value":null"#,
            json!({"key":"","value":[]}),
        ),
        (
            r#""value":["1"],"value":null,"value":[null]"#,
            json!({"key":"","value":[""]}),
        ),
    ] {
        assert_eq!(entry(content), expected, "{content}");
    }

    let file = r#"{"window_logger":[{"key":"a","value":[{"key":"x","value":["1","2"]}]}],
        "window_logger":[{"key":"b"}]}"#;
    let expected = json!({"window_logger":[{"key":"b","value":[{"key":"x","value":["1","2"]}]}]});
    assert_eq!(value("window", file).unwrap(), expected);

    let file = r#"{"confidence_set":[{"value":{"first":["a"],"second":5},"value":{"second":6}}]}"#;
    let expected = json!({"confidence_set":[{"key":"","value":{"first":["a"],"second":6}}],
        "confidence_levels":null});
    assert_eq!(value("state", file).unwrap(), expected);

    let file = r#"{"older":{"a":{"x":{"1":3}}},"older":{"a":{"y":{"2":4}},"b":{"z":{"3":5}}}}"#;
    let expected = json!({"window_logger":[],"older":{"a":{"y":{"2":4}},"b":{"z":{"3":5}}}});
    assert_eq!(value("window", file).unwrap(), expected);
    let file = r#"{"older":{"a":{"x":{"1":3}}},"older":null}"#;
    assert_eq!(value("window", file).unwrap(), json!({"window_logger":[]}));

    // The other lists and maps have the same rules.
    let file = r#"{"confidence_levels":[{"key":"k","value":[{"key":"x","value":1},{"key":"y","value":2}]}],
        "confidence_levels":[null,{"value":[{}]}],
        "confidence_levels":[{"value":[null,{"value":3}]}]}"#;
    let expected = json!({"confidence_set":null,"confidence_levels":[
        {"key":"k","value":[{"key":"x","value":1},{"key":"y","value":3}]}]});
    let state = value("state", file).unwrap();
    assert_eq!(canonical(&state), canonical(&expected));

    let file = r#"{"LastMonitors":[{"Monitor":{"1":{"k":{"x":true}},"2":{}}}],
        "LastMonitors":[{"Monitor":{"1":{"l":{"y":true}}}}]}"#;
    let expected = json!({"LastMonitors":[{"Monitor":{"1":{"l":{"y":true}},"2":{}}}]});
    assert_eq!(value("scanners", file).unwrap(), expected);

    let file = r#"{"unifiedIndicators":{"trustedSources":["1"],"logger":{"k":{}}},
        "unifiedIndicators":{"trustedSources":["1","2"],"trustedSources":[null],"logger":{"l":{}},
        "logger":{"m":{"indicators":{"x":["1"]},"indicators":{"y":["2"],"y":[null]}}}}}"#;
    let expected = json!({"unifiedIndicators":{"trustedSources":["1"],"logger":{
        "l":{"totalSources":[],"indicators":{},"types":{}},
        "m":{"totalSources":[],"indicators":{"x":["1"],"y":[""]},"types":{}}}}});
    assert_eq!(value("central", file).unwrap(), expected);

    let file = r#"{"decisions":[{"decision":"benign","eventType":"source","eventTitle":"1"}],
        "decisions":[{"eventTitle":"2","decision":null}]}"#;
    let expected = json!({"decisions":[
        {"decision":"benign","eventType":"source","eventTitle":"2"}]});
    assert_eq!(value("decisions", file).unwrap(), expected);
}

#[test]
fn wrong_kinds_of_values_are_damaged() {
    for (kind, files) in [
        (
            "window",
            vec![
                r#"{"window_logger":{}}"#,
                r#"{"window_logger":[[]]}"#,
                r#"{"window_logger":[{"key":1}]}"#,
                r#"{"window_logger":[{"value":"a"}]}"#,
                r#"{"window_logger":[{"value":[{"value":[1]}]}]}"#,
                r#"{"older":[]}"#,
                r#"{"older":{"a":1}}"#,
                r#"{"older":{"a":{"x":[]}}}"#,
                r#"{"older":{"a":{"x":{"1":"2"}}}}"#,
                r#"{"older":{"a":{"x":{"1":1.0}}}}"#,
            ],
        ),
        (
            "state",
            vec![
                r#"{"confidence_set":[{"value":[]}]}"#,
                r#"{"confidence_set":[{"value":{"first":{}}}]}"#,
                r#"{"confidence_set":[{"value":{"second":true}}]}"#,
                r#"{"last_window":"1"}"#,
                r#"{"confidence_levels":[{"value":[{"value":true}]}]}"#,
            ],
        ),
        ("monitor", vec![r#"{"monitor":{}}"#]),
        (
            "scanners",
            vec![
                r#"{"LastMonitors":{}}"#,
                r#"{"LastMonitors":[{"Monitor":[]}]}"#,
                r#"{"LastMonitors":[{"Monitor":{"1":{"k":{"x":1}}}}]}"#,
            ],
        ),
        (
            "central",
            vec![
                r#"{"unifiedIndicators":[]}"#,
                r#"{"unifiedIndicators":{"logger":[]}}"#,
                r#"{"unifiedIndicators":{"logger":{"k":[]}}}"#,
                r#"{"unifiedIndicators":{"logger":{"k":{"types":{"x":{}}}}}}"#,
            ],
        ),
        (
            "decisions",
            vec![
                r#"{"decisions":[{"eventTitle":1}]}"#,
                r#"{"decisions":["a"]}"#,
            ],
        ),
    ] {
        for file in files {
            assert_eq!(value(kind, file), Err(ReadError::Damaged), "{kind} {file}");
            if kind == "window" {
                assert_eq!(error::<Log>(file), Some(ReadError::Damaged), "log {file}");
            }
        }
    }
}

// --- texts and numbers

fn key(text: &[u8]) -> Result<String, ReadError> {
    let file = [br#"{"window_logger":[{"key":""#, text, br#""}]}"#].concat();
    let log = load::<Log>(file)?;
    let id = log.groups.entries.keys().next().unwrap();
    Ok(log.groups.texts.get(*id).unwrap().to_owned())
}

#[test]
fn bytes_that_are_no_text_are_replaced() {
    for (text, expected) in [
        (&b"\xff"[..], "\u{fffd}"),
        (b"\xed\xa0\x80", "\u{fffd}\u{fffd}\u{fffd}"),
        (b"\xe2\x82A", "\u{fffd}\u{fffd}A"),
        (b"\xf0\x9f\x98", "\u{fffd}\u{fffd}\u{fffd}"),
        (b"\xf0\x9f\x98\x80", "\u{1f600}"),
        (b"\xc3", "\u{fffd}"),
        (b"\xe2\\u0082", "\u{fffd}\u{82}"),
        (br"\ud800", "\u{fffd}"),
        (br"\ud800A", "\u{fffd}A"),
        (br"\ud800\n", "\u{fffd}\n"),
        (br"\ud800\u0041", "\u{fffd}A"),
        (br"\ud800\ud83d\ude00", "\u{fffd}\u{1f600}"),
        (br"\ud83d\uDE00", "\u{1f600}"),
        (br"\ude00\ud83d", "\u{fffd}\u{fffd}"),
        (br#"\"\\\/\b\f\n\r\t\u00e9"#, "\"\\/\u{8}\u{c}\n\r\t\u{e9}"),
        (b"\x7f", "\x7f"),
    ] {
        assert_eq!(
            key(text).as_deref(),
            Ok(expected),
            "{}",
            text.escape_ascii()
        );
    }
    for text in [
        &b"\x01"[..],
        b"\n",
        br"\x",
        br"\u12",
        br"\u12g4",
        br"\ud800\u12",
        b"\\",
    ] {
        assert_eq!(
            key(text),
            Err(ReadError::Damaged),
            "{}",
            text.escape_ascii()
        );
    }
    // Two keys that become the same text are one.
    let file = b"{\"window_logger\":[{\"key\":\"\xff\"},{\"key\":\"\\udfff\"}]}";
    assert_eq!(load::<Log>(file).unwrap().groups.entries.len(), 1);
}

#[test]
fn whole_numbers_have_no_point_and_no_exponent() {
    let version = |text: &str| {
        load::<StateFile>(format!(r#"{{"version":{text}}}"#)).map(|state| state.version)
    };
    for (text, expected) in [
        ("0", 0),
        ("-0", 0),
        ("48036", 48036),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ] {
        assert_eq!(version(text), Ok(expected), "{text}");
    }
    for text in [
        "-0.0",
        "0.0",
        "1.0",
        "1e2",
        "0e0",
        "1E0",
        "9223372036854775808",
        "-9223372036854775809",
        "01",
        "-",
        "99999999999999999999999999",
    ] {
        assert_eq!(version(text), Err(ReadError::Damaged), "{text}");
    }
}

fn level(text: &str) -> Result<f64, ReadError> {
    let file = format!(r#"{{"confidence_levels":[{{"value":[{{"value":{text}}}]}}]}}"#);
    load::<StateFile>(file).map(|state| state.levels.unwrap()[0].values.as_ref().unwrap()[0].1)
}

fn level_written(level: f64) -> String {
    let mut state = State::empty();
    let key = state.texts.add("k").unwrap();
    state.levels.insert(key, BTreeMap::from([(key, level)]));
    let file = String::from_utf8(written(&state, Encoding::Plain)).unwrap();
    let start = file.rfind("\"value\": ").unwrap() + "\"value\": ".len();
    file[start..].split_once('\n').unwrap().0.to_owned()
}

#[test]
fn numbers_are_written_like_in_go() {
    for (number, expected) in [
        (20.0, "20"),
        (12.5, "12.5"),
        (1e-7, "1e-7"),
        (1e21, "1e+21"),
        (0.1 + 0.2, "0.30000000000000004"),
        (0.000_001, "0.000001"),
        (1.5e-10, "1.5e-10"),
        (1e20, "100000000000000000000"),
        (-0.0, "-0"),
        (0.0, "0"),
        (-2.5e30, "-2.5e+30"),
        (5e-324, "5e-324"),
        (f64::MAX, "1.7976931348623157e+308"),
        (123_456_789.125, "123456789.125"),
    ] {
        assert_eq!(level_written(number), expected);
    }
    let mut random = Random(5);
    for _ in 0..20_000 {
        let number = f64::from_bits(random.next());
        let number = if number.is_finite() { number } else { 0.5 };
        let text = level_written(number);
        assert_eq!(level(&text).unwrap().to_bits(), number.to_bits(), "{text}");
    }
    // A level that is no number cannot be written.
    let mut state = State::empty();
    let key = state.texts.add("k").unwrap();
    state.levels.insert(key, BTreeMap::from([(key, f64::NAN)]));
    let result = oas_learn_core::write(&state, Encoding::Plain, &mut Vec::new());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn levels_are_the_nearest_number() {
    let zeros = "0".repeat(2000);
    // Halfway between two numbers, with something far behind it.
    let half = "1.00000000000000011102230246251565404236316680908203125";
    for (text, expected) in [
        ("1e2".to_owned(), 100.0),
        ("1E+2".to_owned(), 100.0),
        ("-0".to_owned(), -0.0),
        ("-0.0".to_owned(), -0.0),
        ("1e-999".to_owned(), 0.0),
        (format!("1{zeros}e-2000"), 1.0),
        (format!("0.{zeros}1e2001"), 1.0),
        (format!("0.{zeros}"), 0.0),
        ("0e99999999999999999999999".to_owned(), 0.0),
        ("1e-99999999999999999999999".to_owned(), 0.0),
        (half.to_owned(), 1.0),
        (format!("{half}{zeros}"), 1.0),
        (format!("{half}{zeros}1"), 1.0 + f64::EPSILON),
    ] {
        let got = level(&text).unwrap();
        assert_eq!(got.to_bits(), f64::to_bits(expected), "{text}");
    }
    for text in ["1e999", "-1e999", "1e99999999999999999999", "\"1\"", "[]"] {
        assert_eq!(level(text), Err(ReadError::Damaged), "{text}");
    }
}

// --- the whole file

#[test]
fn text_after_the_value_is_damaged() {
    for (file, good) in [
        ("{}", true),
        (" \t\r\n{} \t\r\n", true),
        ("null", true),
        ("{} x", false),
        ("{}{}", false),
        ("{},", false),
        ("null null", false),
        ("{}\0", false),
        ("\u{feff}{}", false),
        ("{}\u{a0}", false),
        ("[]", false),
        ("1", false),
        ("\"{}\"", false),
        ("true", false),
        ("nul", false),
        ("{", false),
        ("{\"window_logger\":[]", false),
    ] {
        for kind in KINDS {
            for bytes in [file.as_bytes().to_vec(), gzip(file)] {
                let result = value(kind, bytes).map(|_| ());
                let expected = if good {
                    Ok(())
                } else {
                    Err(ReadError::Damaged)
                };
                assert_eq!(result, expected, "{kind} {file:?}");
            }
        }
    }
    // Also far behind it.
    let file = format!("{{}}{}x", " ".repeat(100_000));
    assert_eq!(error::<Log>(file), Some(ReadError::Damaged));
}

#[test]
fn an_empty_file_is_damaged() {
    for file in [
        &b""[..],
        b" ",
        b"\n",
        &gzip(""),
        &gzip(" "),
        b"\x1f",
        b"\x1f\x8b",
    ] {
        for kind in KINDS {
            assert_eq!(value(kind, file), Err(ReadError::Damaged), "{kind}");
        }
    }
}

/// A log whose text does not pack well.
fn some_log(keys: usize) -> String {
    let mut random = Random(1);
    let mut text = |length| -> String {
        (0..length)
            .map(|_| char::from(b' ' + u8::try_from(random.below(64)).unwrap()))
            .map(|c| if c == '"' { 'é' } else { c })
            .map(|c| if c == '\\' { '\u{1f600}' } else { c })
            .collect()
    };
    let keys: Vec<Value> = (0..keys)
        .map(|_| json!({"key":text(9),"value":[{"key":text(5),"value":[text(3),text(4)]}]}))
        .collect();
    json!({"window_logger":keys,"x":[1.5,-3,true,"\u{0}"]}).to_string()
}

#[test]
fn a_gzip_without_its_end_is_read_as_far_as_it_goes() {
    let log = some_log(3);
    let whole = value("window", &log).unwrap();
    // White space at the end can be missing, the value cannot.
    let file = gzip(format!("{log}{}", " \n\t ".repeat(100)));
    let mut good = 0;
    for end in 0..=file.len() {
        let cut = &file[..end];
        // How much a reader of its own unpacks.
        let mut unpacked = Vec::new();
        let _ = flate2::read::DeflateDecoder::new(cut.get(10..).unwrap_or_default())
            .read_to_end(&mut unpacked);
        let expected = if unpacked.len() >= log.len() {
            good += 1;
            Ok(whole.clone())
        } else {
            Err(ReadError::Damaged)
        };
        assert_eq!(value("window", cut), expected, "{end} of {}", file.len());
    }
    assert!(good > 8, "{good}");
    for (content, expected) in [("{}", None), ("{", Some(ReadError::Damaged))] {
        let file = gzip(content);
        for missing in 0..=8 {
            let cut = &file[..file.len() - missing];
            assert_eq!(error::<Log>(cut), expected, "{content} without {missing}");
        }
    }
}

#[test]
fn a_wrong_checksum_is_damaged() {
    for content in ["{}".to_owned(), some_log(2)] {
        let file = gzip(content);
        assert_eq!(error::<Log>(&file), None);
        for place in 1..=8 {
            let mut wrong = file.clone();
            let place = wrong.len() - place;
            wrong[place] ^= 1;
            assert_eq!(error::<Log>(&wrong), Some(ReadError::Damaged));
            // The checksum of a member in the middle counts too.
            wrong.extend(gzip(""));
            assert_eq!(error::<Log>(&wrong), Some(ReadError::Damaged));
        }
    }
    // Packed data with an error.
    let mut file = gzip("{}");
    file[10] = 0xff;
    assert_eq!(error::<Log>(file), Some(ReadError::Damaged));
}

#[test]
fn two_gzip_members_are_one_file() {
    let join = |parts: &[&[u8]]| error::<Log>(parts.concat());
    let whole = gzip("{}");
    let damaged = Some(ReadError::Damaged);
    assert_eq!(join(&[&gzip("{"), &gzip("}")]), None);
    assert_eq!(
        join(&[&gzip("{"), &gzip(""), &gzip("}"), &gzip("\n")]),
        None
    );
    assert_eq!(join(&[&whole, &whole]), damaged);
    assert_eq!(join(&[&gzip("{"), b"}"]), damaged);
    // Behind a member, a header that is cut off is ignored, whatever its bytes are.
    for byte in [b"\0", b"x", b"\x1f", b"{"] {
        for count in 1..=9 {
            assert_eq!(join(&[&whole, &byte.repeat(count)]), None, "{count}");
        }
        for count in 10..20 {
            assert_eq!(join(&[&whole, &byte.repeat(count)]), damaged, "{count}");
        }
    }
    let named = GzBuilder::new()
        .filename("name")
        .comment("comment")
        .extra(b"extra".to_vec())
        .write(Vec::new(), Compression::fast())
        .finish()
        .unwrap();
    let header = named.len() - 10;
    for end in 0..=named.len() {
        assert_eq!(join(&[&whole, &named[..end]]), None, "{end}");
        // The value ends in the second member, so the file has to go on.
        assert_eq!(join(&[&gzip("{"), &named[..end]]), damaged, "{end}");
        // The first header has to be whole.
        if end < header {
            assert_eq!(join(&[&named[..end]]), damaged, "{end}");
        }
    }
    assert_eq!(join(&[&named, &whole]), None);
}

#[test]
fn the_header_of_gzip_is_checked() {
    let whole = gzip("{}");
    let body = &whole[10..];
    let file = |flags: u8, fields: &[u8]| {
        let mut file = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];
        file.extend(fields);
        if flags & 2 != 0 {
            let mut crc = flate2::Crc::new();
            crc.update(&file);
            file.extend(&crc.sum().to_le_bytes()[..2]);
        }
        file.extend(body);
        file
    };
    let name = |length| [&b"n".repeat(length)[..], b"\0"].concat();
    let extra = [&[0x2c, 1][..], &[7; 300]].concat();
    for flags in [0, 1, 0xe0] {
        assert_eq!(error::<Log>(file(flags, b"")), None);
    }
    assert_eq!(error::<Log>(file(4, &extra)), None);
    assert_eq!(error::<Log>(file(2, b"")), None);
    let all = [&extra[..], &name(511), &name(511)].concat();
    assert_eq!(error::<Log>(file(4 | 8 | 16 | 2, &all)), None);
    let damaged = Some(ReadError::Damaged);
    assert_eq!(error::<Log>(file(8, &name(512))), damaged);
    assert_eq!(error::<Log>(file(16, &name(512))), damaged);
    let mut wrong = file(2, b"");
    wrong[10] ^= 1;
    assert_eq!(error::<Log>(&wrong), damaged);
    let mut wrong = whole.clone();
    wrong[2] = 7;
    assert_eq!(error::<Log>(&wrong), damaged);
    assert_eq!(error::<Log>([whole, wrong].concat()), damaged);
}

// --- limits

#[test]
fn deep_unknown_values_do_not_use_the_stack() {
    let test = || {
        for (open, close) in [("[", "]"), ("{\"a\":", "}"), ("[{\"a\":", "}]")] {
            let units = open.matches(['[', '{']).count();
            // `count` are open at the same time, with the outermost object and all lists around.
            let file = |start: &str, around: usize, end: &str, count: usize| {
                let times = (count - around) / units;
                let odd = "[".repeat((count - around) % units);
                let inner = format!("{}{odd}1{}", open.repeat(times), odd.replace('[', "]"));
                format!("{start}{inner}{}{end}", close.repeat(times))
            };
            for (start, around, end) in [
                ("{\"x\":", 1, "}"),
                ("{\"window_logger\":[{\"value\":[{\"x\":", 5, "}]}]}"),
            ] {
                let check = |count| error::<Log>(file(start, around, end, count));
                assert_eq!(check(9_999), None);
                assert_eq!(check(10_000), None);
                assert_eq!(check(10_001), Some(ReadError::Damaged));
                assert_eq!(check(100_000), Some(ReadError::Damaged));
            }
        }
        // Only what is open at the same time counts.
        let wide = format!("{{\"x\":[{}[]]}}", "[],".repeat(20_000));
        assert_eq!(error::<Log>(wide), None);
        // The end is missing.
        assert_eq!(error::<Log>("[".repeat(100_000)), Some(ReadError::Damaged));
        let open = format!("{{\"x\":{}", "[".repeat(10_000));
        assert_eq!(error::<Log>(open), Some(ReadError::Damaged));
    };
    let thread = thread::Builder::new().stack_size(256 << 10);
    thread.spawn(test).unwrap().join().unwrap();
}

/// Counts the bytes that were read.
struct Counted<R> {
    from: R,
    bytes: u64,
}

impl<R: BufRead> Read for Counted<R> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl<R: BufRead> BufRead for Counted<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.from.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.bytes += u64::try_from(amount).unwrap();
        self.from.consume(amount);
    }
}

fn with(limits: Limits) -> Budget {
    Budget::new(limits)
}

#[test]
fn each_limit_ends_the_reading() {
    // One text, wherever it is.
    let limit = Limits::DEFAULT.text_bytes as usize;
    let places = [
        ("window", r#"{"window_logger":[{"key":"@"}]}"#),
        ("window", r#"{"window_logger":[{"value":[{"key":"@"}]}]}"#),
        (
            "window",
            r#"{"window_logger":[{"value":[{"value":["@"]}]}]}"#,
        ),
        ("window", r#"{"older":{"@":{"@":{"@":1}}}}"#),
        ("state", r#"{"confidence_set":[{"value":{"first":["@"]}}]}"#),
        (
            "scanners",
            r#"{"LastMonitors":[{"Monitor":{"@":{"@":{"@":true}}}}]}"#,
        ),
        (
            "central",
            r#"{"unifiedIndicators":{"trustedSources":["@"]}}"#,
        ),
        (
            "central",
            r#"{"unifiedIndicators":{"logger":{"k":{"types":{"@":[]}}}}}"#,
        ),
        ("decisions", r#"{"decisions":[{"decision":"@"}]}"#),
        ("decisions", r#"{"decisions":[{"eventTitle":"@"}]}"#),
    ];
    let text = Err(ReadError::Limit(LimitKind::Text));
    for (kind, file) in places {
        let check = |content: &str| value(kind, file.replace('@', content)).map(|_| ());
        assert_eq!(check(&"a".repeat(limit)), Ok(()), "{file}");
        assert_eq!(check(&"a".repeat(limit + 1)), text, "{file}");
        // The length after decoding counts.
        assert_eq!(check(&"\\u0041".repeat(limit)), Ok(()), "{file}");
        assert_eq!(check(&"\\u0041".repeat(limit + 1)), text, "{file}");
    }
    // What replaces a byte has three.
    let replaced = |count| key(&vec![0xff; count]).map(|text| text.len());
    assert_eq!(replaced(limit / 3), Ok(limit / 3 * 3));
    assert_eq!(
        replaced(limit / 3 + 1),
        Err(ReadError::Limit(LimitKind::Text))
    );

    // One file after unpacking.
    let limits = Limits {
        unpacked_bytes: 1000,
        ..Limits::DEFAULT
    };
    let unpacked = Some(ReadError::Limit(LimitKind::Unpacked));
    for (spaces, expected) in [(998, None), (999, unpacked), (100_000, unpacked)] {
        let file = format!("{{}}{}", " ".repeat(spaces));
        for file in [file.clone().into_bytes(), gzip(file)] {
            // Each file has the limit for itself.
            let mut budget = with(limits);
            for _ in 0..3 {
                assert_eq!(
                    read::<Log>(&mut &*file, &mut budget).err(),
                    expected,
                    "{spaces}"
                );
            }
        }
    }

    // The memory.
    let limits = Limits {
        memory_bytes: 100_000,
        ..Limits::DEFAULT
    };
    let result = read::<Log>(&mut some_log(10_000).as_bytes(), &mut with(limits)).err();
    assert_eq!(result, Some(ReadError::Limit(LimitKind::Memory)));
    // Fields that nobody reads do not count for it.
    let mut budget = with(limits);
    let file = some_log(10_000).replace("window_logger", "other");
    assert_eq!(read::<Log>(&mut file.as_bytes(), &mut budget).err(), None);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_file_that_unpacks_to_a_lot_ends_early() {
    let member = gzip(vec![b' '; 1 << 20]);
    let file = member.repeat(1024);
    let mut from = Counted {
        from: &*file,
        bytes: 0,
    };
    let result = read::<Log>(&mut from, &mut budget()).err();
    assert_eq!(result, Some(ReadError::Limit(LimitKind::Unpacked)));
    // 256 members and less than one more were unpacked.
    let members = from.bytes.div_ceil(u64::try_from(member.len()).unwrap());
    assert!((256..=257).contains(&members), "{members}");

    // The first zero byte is no JSON.
    let member = gzip(vec![0; 1 << 20]);
    let file = member.repeat(1024);
    let mut from = Counted {
        from: &*file,
        bytes: 0,
    };
    let result = read::<Log>(&mut from, &mut budget()).err();
    assert_eq!(result, Some(ReadError::Damaged));
    assert!(from.bytes <= u64::try_from(member.len()).unwrap());
}

#[test]
fn many_small_gzip_members_end_early() {
    let empty = gzip("");
    let members = |count| [gzip("{}"), empty.repeat(count)].concat();
    assert_eq!(error::<Log>(members(10_000)), None);
    let file = members(200_000);
    let mut from = Counted {
        from: &*file,
        bytes: 0,
    };
    let result = read::<Log>(&mut from, &mut budget()).err();
    assert_eq!(result, Some(ReadError::Limit(LimitKind::Unpacked)));
    // Each of them counts 4 KiB.
    let most = u64::try_from(empty.len()).unwrap() * ((256 << 8) + 2);
    assert!(from.bytes <= most, "{} bytes", from.bytes);
}

#[test]
fn packed_data_without_content_ends_early() {
    // Blocks without content, and one with a value at the end.
    let file = |blocks: usize| {
        let whole = gzip("{}");
        let mut file = whole[..10].to_vec();
        file.extend([0, 0, 0, 0xff, 0xff].repeat(blocks));
        file.extend([1, 2, 0, 0xfd, 0xff, b'{', b'}']);
        file.extend(&whole[whole.len() - 8..]);
        file
    };
    let bytes = |file: &[u8]| u64::try_from(file.len()).unwrap();
    let small = file(210_000);
    let large = file(1_000_000);
    let limits = |unpacked_bytes| Limits {
        unpacked_bytes,
        ..Limits::DEFAULT
    };
    let limit = bytes(&small) - (1 << 20);
    let over = Some(ReadError::Limit(LimitKind::Unpacked));
    for (file, limit, expected) in [
        (&small, limit, None),
        (&small, limit - 1, over),
        (&large, limit, over),
    ] {
        for size in [4096, 7, usize::MAX] {
            let mut from = Counted {
                from: Pieces::new(file, vec![size]),
                bytes: 0,
            };
            let result = read::<Log>(&mut from, &mut with(limits(limit))).err();
            assert_eq!(result, expected, "{size}");
            assert_eq!(from.bytes, bytes(file).min(limit + (1 << 20)));
        }
    }
}

#[test]
fn the_budget_covers_all_files_of_a_job() {
    let file = some_log(100);
    let mut one = budget();
    read::<Log>(&mut file.as_bytes(), &mut one).unwrap();
    let used = one.used();
    assert!(used > u64::try_from(file.len()).unwrap());
    let mut job = with(Limits {
        memory_bytes: used * 3,
        ..Limits::DEFAULT
    });
    for _ in 0..3 {
        assert_eq!(read::<Log>(&mut file.as_bytes(), &mut job).err(), None);
    }
    assert_eq!(job.used(), used * 3);
    let memory = Some(ReadError::Limit(LimitKind::Memory));
    assert_eq!(read::<Log>(&mut file.as_bytes(), &mut job).err(), memory);
    assert_eq!(
        read::<Trust>(&mut r#"{"logger":[{}]}"#.as_bytes(), &mut job).err(),
        memory
    );
    // The number of files is counted by the job itself.
    let mut job = with(Limits {
        files: 0,
        ..Limits::DEFAULT
    });
    assert_eq!(read::<Log>(&mut file.as_bytes(), &mut job).err(), None);
}

#[test]
fn an_error_of_the_source_is_io_and_not_damaged() {
    let log = some_log(2);
    for file in [log.clone().into_bytes(), gzip(log)] {
        for end in 0..=file.len() {
            let mut pieces = Pieces::new(&file[..end], vec![7]);
            pieces.end = Some(io::ErrorKind::TimedOut);
            let result = read::<Log>(&mut pieces, &mut budget()).err();
            assert_eq!(
                result,
                Some(ReadError::Io(io::ErrorKind::TimedOut)),
                "{end}"
            );
        }
    }
}

// --- what is kept

#[test]
fn a_state_of_the_agent_is_copied_as_it_is() {
    let content = json!({
        "confidence_set": [
            {"key": " url#/logo.png ", "value": {"first": ["b", "a", "b", " a", ""], "second": 48036}},
            {"key": "k", "value": {"first": null, "second": -1}},
            {"key": "k", "value": {"first": [], "second": 0}}
        ],
        "confidence_levels": [
            {"key": "k", "value": [{"key": "x", "value": 1.5}, {"key": "x", "value": 1}]},
            {"key": "k", "value": null},
            {"key": "a", "value": []}
        ]
    });
    let state = load::<StateFile>(content.to_string()).unwrap();
    assert_eq!((state.version, state.last_window), (0, 0));
    // The order is that of the file, so the lists are compared as they are.
    for encoding in [Encoding::Plain, Encoding::Gzip] {
        let file = written(&state, encoding);
        assert_eq!(file.starts_with(b"\x1f\x8b"), encoding == Encoding::Gzip);
        let (state, found) = read::<StateFile>(&mut &*file, &mut budget()).unwrap();
        assert_eq!(found, encoding);
        let copy: Value = serde_json::from_slice(&written(&state, Encoding::Plain)).unwrap();
        assert_eq!(copy["confidence_set"], content["confidence_set"]);
        let levels = &copy["confidence_levels"];
        assert_eq!(canonical(levels), canonical(&content["confidence_levels"]));
        assert_eq!(levels[0]["value"][0]["value"], json!(1.5));
        assert_eq!(copy.as_object().unwrap().len(), 2);
    }
    let copied = |file: &str| value("state", file).unwrap();
    let none = json!({"confidence_set": null, "confidence_levels": null});
    assert_eq!(copied(r#"{"version":0,"last_window":0}"#), none);
    let mut both = none.clone();
    both["version"] = json!(7);
    both["last_window"] = json!(-3);
    assert_eq!(
        copied(r#"{"last_window":-3,"version":7,"tracking_keys":[]}"#),
        both
    );
}

#[test]
fn the_order_of_the_file_is_kept_when_reading() {
    let file = r#"{"confidence_set":[{"key":"b","value":{"first":["2","1","2"]}},{"key":"a"},{"key":"b"}],
        "confidence_levels":[{"key":"z","value":[{"key":"y","value":2},{"key":"x","value":1}]},{"key":"a"}]}"#;
    let state = load::<StateFile>(file).unwrap();
    let text = |id: &TextId| state.texts.get(*id).unwrap();
    let set = state.set.as_ref().unwrap();
    assert_eq!(
        set.iter().map(|entry| text(&entry.key)).collect::<Vec<_>>(),
        ["b", "a", "b"]
    );
    let values = set[0].values.as_ref().unwrap();
    assert_eq!(values.iter().map(text).collect::<Vec<_>>(), ["2", "1", "2"]);
    assert!(set[1].values.is_none());
    let levels = state.levels.as_ref().unwrap();
    assert_eq!(
        levels
            .iter()
            .map(|entry| text(&entry.key))
            .collect::<Vec<_>>(),
        ["z", "a"]
    );
    let values = levels[0].values.as_ref().unwrap();
    assert_eq!(
        values.iter().map(|(id, _)| text(id)).collect::<Vec<_>>(),
        ["y", "x"]
    );

    let file = r#"{"decisions":[{"decision":"Benign","eventTitle":"b"},{"decision":"benign","eventTitle":"a"}]}"#;
    let decisions = load::<Decisions>(file).unwrap().0;
    let titles: Vec<_> = decisions
        .iter()
        .map(|d| (d.decided, d.title.as_str()))
        .collect();
    assert_eq!(titles, [(Decided::Other, "b"), (Decided::Benign, "a")]);
}

#[test]
fn a_log_leaves_older_out() {
    let file = r#"{"window_logger":[{"key":"a"}],"older":{"a":{"x":{"1":13}}}}"#;
    let carried = load::<CarryOn>(file).unwrap();
    let text = |id: &TextId| carried.log.groups.texts.get(*id).unwrap();
    let (key, values) = carried.older.iter().next().unwrap();
    let (value, sources) = values.iter().next().unwrap();
    let (source, number) = sources.iter().next().unwrap();
    assert_eq!(
        (text(key), text(value), text(source), *number),
        ("a", "x", "1", 13)
    );
    let written: Value =
        serde_json::from_slice(&written(&load::<Log>(file).unwrap(), Encoding::Plain)).unwrap();
    assert_eq!(written, json!({"window_logger":[{"key":"a","value":[]}]}));
}

#[test]
fn a_computed_state_has_sorted_lists() {
    let texts = ["url#/é", "b", "a", " a", "", "url#/", "\u{1f600}"];
    let build = |order: &[usize]| {
        let mut state = State::empty();
        for n in order {
            let id = state.texts.add(texts[*n]).unwrap();
            let mut ids: Vec<TextId> = order
                .iter()
                .map(|n| state.texts.add(texts[*n]).unwrap())
                .collect();
            ids.sort_unstable();
            let levels = order.iter().map(|m| {
                let level = f64::from(u8::try_from(n * 10 + m).unwrap());
                (state.texts.find(texts[*m]).unwrap(), level)
            });
            state.levels.insert(id, levels.collect());
            state.set.insert(id, if *n == 1 { Vec::new() } else { ids });
        }
        state.last_window = Some(Window::from_number(14));
        written(&state, Encoding::Plain)
    };
    let file = build(&[0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(build(&[6, 2, 4, 1, 0, 5, 3]), file);
    let value: Value = serde_json::from_slice(&file).unwrap();
    let mut sorted = texts;
    sorted.sort_unstable();
    let keys = |list: &Value| -> Vec<Value> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["key"].clone())
            .collect()
    };
    assert_eq!(json!(keys(&value["confidence_set"])), json!(sorted));
    assert_eq!(
        value["confidence_set"][0]["value"],
        json!({"first": sorted, "second": 0})
    );
    assert_eq!(json!(keys(&value["confidence_levels"])), json!(sorted));
    assert_eq!(
        json!(keys(&value["confidence_levels"][0]["value"])),
        json!(sorted)
    );
    // A key with an empty list stays.
    let b = &value["confidence_set"][sorted.iter().position(|text| *text == "b").unwrap()];
    assert_eq!(b["value"]["first"], json!([]));
    assert_eq!(
        (&value["version"], &value["last_window"]),
        (&json!(1), &json!(14))
    );

    // The form of the text, byte by byte.
    let empty =
        "{\n    \"version\": 1,\n    \"confidence_set\": [],\n    \"confidence_levels\": []\n}";
    let mut state = State::empty();
    assert_eq!(written(&state, Encoding::Plain), empty.as_bytes());
    state.last_window = Some(Window::from_number(0));
    assert_eq!(written(&state, Encoding::Plain), empty.as_bytes());
    let key = state.texts.add("url_param#q").unwrap();
    let x = state.texts.add("x").unwrap();
    state.set.insert(key, vec![x]);
    state.levels.insert(key, BTreeMap::from([(x, 112.5)]));
    state.last_window = Some(Window::from_number(14));
    let text = include_str!("../../../docs/learnd/behaviour/files.md");
    let example = text.split("`state`:\n\n```json\n").nth(1).unwrap();
    let example = example.split("\n```").next().unwrap();
    assert_eq!(
        String::from_utf8(written(&state, Encoding::Plain)).unwrap(),
        example
    );
}

#[test]
fn texts_are_written_with_few_escapes() {
    let mut log = Log::default();
    let all: String = (0..0x20)
        .map(char::from)
        .chain("\"\\/<>&\x7fé\u{2028}😀".chars())
        .collect();
    let key = log.groups.texts.add(&all).unwrap();
    log.groups.entries.insert(key, BTreeMap::new());
    let file = written(&log, Encoding::Plain);
    let value: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(value["window_logger"][0]["key"], json!(all));
    let file = String::from_utf8(file).unwrap();
    assert!(file.contains("\\\"\\\\/<>&\x7fé\u{2028}😀\""), "{file}");
    assert!(!file.ends_with('\n'));
    // A number that is not from these texts cannot be written.
    let mut other = Groups::default();
    other.entries.insert(key, BTreeMap::new());
    let result = oas_learn_core::write(&Log { groups: other }, Encoding::Plain, &mut Vec::new());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn an_error_of_the_target_is_given_back() {
    struct Full(usize);
    impl Write for Full {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.0 < data.len() {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.0 -= data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for encoding in [Encoding::Plain, Encoding::Gzip] {
        for (file, room) in [("{}".to_owned(), 5), (some_log(1000), 20_000)] {
            let log = load::<Log>(file).unwrap();
            let result = oas_learn_core::write(&log, encoding, &mut Full(room));
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
        }
    }
}

// --- texts and groups

#[test]
fn a_text_is_stored_once() {
    let mut texts = Texts::default();
    assert_eq!(texts.find(""), None);
    let mut random = Random(2);
    let mut ids = BTreeMap::new();
    for n in 0..20_000 {
        let length = if n % 1000 == 0 {
            100_000
        } else {
            random.below(6)
        };
        let text: String = (0..length)
            .map(|_| ["a", "b", "é"][random.below(3)])
            .collect();
        let found = texts.find(&text);
        let id = texts.add(&text).unwrap();
        assert_eq!(found, ids.get(&text).copied());
        assert_eq!(*ids.entry(text).or_insert(id), id);
    }
    let copy = texts.clone();
    let mut in_order: Vec<TextId> = ids.values().copied().collect();
    in_order.sort_unstable();
    in_order.dedup();
    assert_eq!(in_order.len(), ids.len());
    for (text, id) in &ids {
        assert_eq!(copy.get(*id), Some(&**text));
        assert_eq!(copy.find(text), Some(*id));
    }
    assert_eq!(Texts::default().get(in_order[0]), None);
    // The numbers have the order in which the texts came.
    let mut texts = Texts::default();
    let ids: Vec<_> = ["z", "a", "", "m"]
        .iter()
        .map(|text| texts.add(text).unwrap())
        .collect();
    assert!(ids.is_sorted());
}

type Simple = BTreeMap<String, BTreeMap<String, Vec<String>>>;

fn simple(groups: &Groups) -> Simple {
    let text = |id: &TextId| groups.texts.get(*id).unwrap().to_owned();
    let values = |values: &BTreeMap<TextId, Vec<TextId>>| {
        values
            .iter()
            .map(|(value, sources)| {
                assert!(sources.is_sorted_by(|a, b| a < b), "sorted, and each once");
                let mut sources: Vec<String> = sources.iter().map(text).collect();
                sources.sort_unstable();
                (text(value), sources)
            })
            .collect()
    };
    groups
        .entries
        .iter()
        .map(|(key, v)| (text(key), values(v)))
        .collect()
}

#[test]
fn merging_translates_the_numbers() {
    let mut random = Random(3);
    for round in 0..200 {
        let mut files = Vec::new();
        let mut expected = Simple::new();
        for _ in 0..4 {
            let mut keys = Vec::new();
            for _ in 0..random.below(4) {
                let key = format!("k{}", random.below(4));
                let entry = expected.entry(key.clone()).or_default();
                let mut values = Vec::new();
                for _ in 0..random.below(4) {
                    let value = format!("{}", random.below(5));
                    let sources: Vec<String> =
                        (0..random.below(if round % 10 == 0 { 100 } else { 5 }))
                            .map(|_| format!("{}", random.below(60)))
                            .collect();
                    entry
                        .entry(value.clone())
                        .or_default()
                        .extend(sources.clone());
                    values.push(json!({"key":value,"value":sources}));
                }
                keys.push(json!({"key":key,"value":values}));
            }
            files.push(json!({"window_logger":keys}).to_string());
        }
        for sources in expected.values_mut().flat_map(BTreeMap::values_mut) {
            sources.sort_unstable();
            sources.dedup();
        }
        let mut written_before = None;
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
            let mut log = Log::default();
            for n in order {
                log.groups.merge(load::<Log>(&files[n]).unwrap().groups);
            }
            assert_eq!(simple(&log.groups), expected);
            let file = written(&log, Encoding::Plain);
            assert_eq!(*written_before.get_or_insert_with(|| file.clone()), file);
        }
    }
}

#[test]
fn merging_keeps_the_numbers_that_are_there() {
    // `older` has numbers of the same texts, also if the log has no entries.
    let mut carried = load::<CarryOn>(r#"{"older":{"a":{"x":{"1":13}}}}"#).unwrap();
    let log = load::<Log>(r#"{"window_logger":[{"key":"b"}]}"#).unwrap();
    carried.log.groups.merge(log.groups);
    let expected = json!({"window_logger":[{"key":"b","value":[]}],
        "older":{"a":{"x":{"1":13}}}});
    let file = written(&carried, Encoding::Plain);
    assert_eq!(serde_json::from_slice::<Value>(&file).unwrap(), expected);
}

// --- pieces

/// What a file gives, with the memory that was counted.
fn outcome<T: FromFile + ToFile>(from: &mut dyn BufRead, limits: Limits) -> String {
    let mut budget = with(limits);
    match read::<T>(from, &mut budget) {
        Ok((value, encoding)) => {
            let file = String::from_utf8(written(&value, Encoding::Plain)).unwrap();
            format!("{encoding:?} {} {file}", budget.used())
        }
        Err(error) => format!("{error:?} {}", budget.used()),
    }
}

#[test]
fn every_split_gives_the_same() {
    let mut random = Random(4);
    let log = some_log(200);
    let mut files = vec![
        log.clone().into_bytes(),
        gzip(&log),
        [gzip(&log[..1]), gzip(&log[1..]), gzip(" ")].concat(),
        gzip(format!("{log}x")),
        gzip(" ".repeat(200_000)),
        r#"{"window_logger":[{"key":"\ud83d\ude00\ud800é😀"}],"older":{"a":{"b":{"c":-12}}}}"#
            .into(),
        b"{\"window_logger\":[{\"key\":\"\xf0\x9f\x98\xe2\x82\"}]}".to_vec(),
    ];
    // Bytes that are damaged somewhere, also in the packed data.
    for _ in 0..60 {
        let mut file = files[random.below(3)].clone();
        let place = random.below(file.len());
        file[place] ^= 1 << random.below(8);
        files.push(file);
    }
    let small = Limits {
        unpacked_bytes: 9_000,
        ..Limits::DEFAULT
    };
    let short = Limits {
        text_bytes: 12,
        ..Limits::DEFAULT
    };
    let little = Limits {
        memory_bytes: 60_000,
        ..Limits::DEFAULT
    };
    let (mut good, mut results) = (0, BTreeSet::new());
    for file in files {
        for limits in [Limits::DEFAULT, small, short, little] {
            let whole = outcome::<CarryOn>(&mut &*file, limits);
            good += usize::from(whole.starts_with("Plain") || whole.starts_with("Gzip"));
            results.insert(whole.split(' ').next().unwrap().to_owned());
            let mut splits = vec![vec![1], vec![4096]];
            for _ in 0..3 {
                splits.push((0..50).map(|_| 1 + random.below(300)).collect());
            }
            for sizes in splits {
                let name = format!("{:?}", &sizes[..1]);
                let mut pieces = Pieces::new(&file, sizes);
                assert_eq!(outcome::<CarryOn>(&mut pieces, limits), whole, "{name}");
            }
        }
    }
    assert!(good > 10, "{good}");
    let kinds = [
        "Damaged",
        "Gzip",
        "Limit(Memory)",
        "Limit(Text)",
        "Limit(Unpacked)",
        "Plain",
    ];
    assert_eq!(results, kinds.map(str::to_owned).into());
}

/// These types can be read, and all can be written.
#[test]
fn every_type_goes_there_and_back() {
    fn check<T: FromFile + ToFile>(file: &str) {
        for encoding in [Encoding::Plain, Encoding::Gzip] {
            let first = written(&load::<T>(file).unwrap(), encoding);
            let (value, found) = read::<T>(&mut &*first, &mut budget()).unwrap();
            assert_eq!(found, encoding);
            assert_eq!(written(&value, encoding), first);
        }
    }
    let log = some_log(20);
    check::<Log>(&log);
    check::<CarryOn>(&log);
    check::<Trust>(&log.replace("window_logger", "logger"));
    check::<Monitor>(&log.replace("window_logger", "monitor"));
    check::<ScannerState>(r#"{"LastMonitors":[{"Monitor":{"1":{"k":{"y":true,"x":false}}}},{}]}"#);
    check::<Central>(
        r#"{"unifiedIndicators":{"trustedSources":["2","1"],"logger":{"k":{"types":{"b":["2"],"a":["1"]}}}}}"#,
    );
    check::<Decisions>(r#"{"decisions":[{"decision":"x","eventType":"source"}]}"#);
    check::<StateFile>(r#"{"version":1,"confidence_set":[{"key":"a"}]}"#);
}
