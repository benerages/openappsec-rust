//! What a scan finds in one value. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_decode::{Budget, Limits, Outcome, Split};
use oas_engine::{Findings, Sample, Scratch, Signatures, Stage, ValueWork, scan, scan_response};
use oas_eval::golden::read_lines;
use serde::Deserialize;

const VALUES: usize = 18_100;
const RESPONSES: usize = 2_200;

/// How often each step runs for the values.
const STEPS: [(&str, usize); 22] = [
    ("8 split", 2_973),
    ("9 os_cmd_ev", 368),
    ("10 quotes", 1_883),
    ("11 invalid hex", 1_395),
    ("12 broken UTF-8", 355),
    ("13 comment", 737),
    ("14 path", 21),
    ("15 tab", 2_368),
    ("16 quotes and space", 695),
    ("17 %c0", 691),
    ("18 comma", 584),
    ("19 a hex", 219),
    ("19 b hex raw", 210),
    ("19 c bad hex", 3),
    ("19 d bad hex raw", 175),
    ("19 e dot", 1),
    ("19 f dot raw", 127),
    ("20 caret", 589),
    ("21 a evasion", 8_065),
    ("21 b shell", 10_166),
    ("22 second decoding", 253),
    // No other step may run.
    ("other", 0),
];

#[derive(Deserialize)]
struct Case {
    id: u64,
    value: String,
    stage: String,
    binary: bool,
    split: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    id: u64,
    suspicious: bool,
    keywords: Vec<String>,
    regexes: Vec<String>,
    patterns: BTreeMap<String, Vec<String>>,
    unescaped: String,
    regex_errors: u64,
}

fn bytes(text: &String) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

/// Sorted, with repeats.
fn sorted(mut texts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    texts.sort_unstable();
    texts
}

fn all_sorted(findings: Findings) -> Findings {
    let patterns = findings.patterns.into_iter();
    Findings {
        keywords: sorted(findings.keywords),
        regexes: sorted(findings.regexes),
        patterns: patterns
            .map(|(name, texts)| (name, sorted(texts)))
            .collect(),
        unescaped: findings.unescaped,
    }
}

fn findings_of(answer: &Answer) -> Findings {
    let texts = |texts: &[String]| texts.iter().map(bytes).collect();
    let patterns = answer.patterns.iter();
    all_sorted(Findings {
        keywords: texts(&answer.keywords),
        regexes: texts(&answer.regexes),
        patterns: patterns
            .map(|(name, list)| (name.clone(), texts(list)))
            .collect(),
        unescaped: bytes(&answer.unescaped),
    })
}

fn stage_of(name: &str) -> Stage {
    match name {
        "url" => Stage::Url,
        "referer" => Stage::Referer,
        "header" => Stage::Header,
        "cookie" => Stage::Cookie,
        "url_param" | "body" => Stage::Other,
        _ => panic!("{name}"),
    }
}

#[test]
fn a_scan_finds_the_same_as_cpp() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let model = serde_json::from_reader(GzDecoder::new(File::open(path).unwrap())).unwrap();
    let signatures = Signatures::from_json(&model).unwrap();
    let cases: Vec<Case> = read_lines("apply.cases");
    let answers: Vec<Answer> = read_lines("apply.oracle");
    assert_eq!(cases.len(), VALUES + RESPONSES);
    assert_eq!(answers.len(), cases.len());

    let mut scratch = Scratch::default();
    let mut steps: BTreeMap<&str, usize> = STEPS.iter().map(|(name, _)| (*name, 0)).collect();
    let (mut values, mut responses) = (0, 0);
    let mut different = Vec::new();
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!((case.id, 0), (answer.id, answer.regex_errors));
        let value = bytes(&case.value);
        let mut budget = Budget::new(Limits::default());
        let result = if case.stage.starts_with("resp_") {
            responses += 1;
            scan_response(&value, &signatures, &mut budget)
        } else {
            values += 1;
            let sample = Sample {
                value: &value,
                stage: stage_of(&case.stage),
                binary: case.binary,
                split: case.split.as_deref().map(|split| match split {
                    "sem" => Split::Semicolon,
                    "pipe" => Split::Pipe,
                    _ => panic!("{split}"),
                }),
            };
            let work = ValueWork::Unbounded;
            let result = scan(&sample, &signatures, work, &mut scratch, &mut budget);
            for step in scratch.steps() {
                let known = steps.contains_key(step);
                *steps.entry(if known { step } else { "other" }).or_default() += 1;
            }
            result
        };
        assert_eq!(result.outcome, Outcome::Complete, "{}", case.id);
        let ours = result.findings.map(all_sorted);
        let cpp = answer.suspicious.then(|| findings_of(answer));
        if !answer.suspicious {
            assert_eq!(findings_of(answer), Findings::default(), "{}", case.id);
        }
        if ours != cpp {
            different.push(format!("{} {}", case.id, value.escape_ascii()));
        }
    }
    let first = different.get(..10).unwrap_or(&different);
    assert!(different.is_empty(), "{}: {first:#?}", different.len());
    assert_eq!((values, responses), (VALUES, RESPONSES));
    assert_eq!(steps, BTreeMap::from(STEPS));
}
