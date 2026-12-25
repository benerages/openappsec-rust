//! The files in `tests/golden` and `testdata` are complete, so that no comparison passes because
//! there is little to compare.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use oas_eval::golden::read_lines;
use serde_json::Value;
use sha2::{Digest, Sha256};

const DECODERS: [&str; 18] = [
    "percent",
    "pairs",
    "delimited",
    "screened",
    "header_value",
    "content_type",
    "multipart",
    "xml",
    "html",
    "confluence",
    "pdf",
    "file",
    "sensor",
    "binary",
    "gzip",
    "graphql",
    "php",
    "urlencoded_options",
];

const FUNCTIONS: [&str; 18] = [
    "unescape",
    "invalid_utf8",
    "broken_utf8",
    "percent",
    "base64_test",
    "base64_decode",
    "utf16",
    "url_encoded",
    "is_json",
    "json_param",
    "prefixed_json",
    "screened_json",
    "html_tag",
    "normalise_uri",
    "normalise_param",
    "sample_type",
    "is_binary",
    "is_wbxml",
];

const PATTERNS: usize = 2005;
const MAX_FILE_BYTES: u64 = 5_000_000;
const MAX_ALL_BYTES: u64 = 15_000_000;

fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn unpacked(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let mut data = Vec::new();
    let file = File::open(folder.join(name)).unwrap();
    GzDecoder::new(file).read_to_end(&mut data).unwrap();
    data
}

/// Cases and answers. The ids count from 1 in both files, and every answer has a result.
fn pairs(name: &str) -> Vec<(Value, Value)> {
    let cases: Vec<Value> = read_lines(&format!("{name}.cases"));
    let answers: Vec<Value> = read_lines(&format!("{name}.oracle"));
    assert_eq!(cases.len(), answers.len(), "{name}");
    for (id, (case, answer)) in (1_u64..).zip(cases.iter().zip(&answers)) {
        assert_eq!(case["id"], id, "{name}");
        assert_eq!(answer["id"], id, "{name}");
        assert!(!answer["error"].is_string(), "{name}: {answer}");
    }
    cases.into_iter().zip(answers).collect()
}

/// The number of cases that differ in more than the id.
fn different(pairs: &[(Value, Value)]) -> usize {
    let without_id = |case: &Value| {
        let mut case = case.clone();
        case.as_object_mut().unwrap().remove("id");
        case.to_string()
    };
    let all: HashSet<_> = pairs.iter().map(|(case, _)| without_id(case)).collect();
    all.len()
}

#[test]
fn every_decoder_has_2000_inputs_whole_and_in_pieces() {
    for name in DECODERS {
        let pairs = pairs(name);
        let mut answers = BTreeMap::new();
        let mut cut = 0;
        for (case, answer) in &pairs {
            let chunks: Vec<_> = case["chunks"].as_array().unwrap().iter().collect();
            assert!(chunks.iter().all(|chunk| *chunk != ""), "{name}: {case}");
            cut += usize::from(chunks.len() > 1);
            let bytes: Vec<u8> = chunks.iter().flat_map(|chunk| from_base64(chunk)).collect();
            let input = (case["args"].to_string(), bytes);
            let found = (&answer["fields"], &answer["error"]);
            let first = answers.entry(input).or_insert(found);
            assert_eq!(*first, found, "{name}: the pieces have another answer");
        }
        assert!(answers.len() >= 2000, "{name}: {} inputs", answers.len());
        assert!(cut >= 1000, "{name}: {cut} inputs in pieces");
        let errors = answers.values().filter(|(_, error)| **error == true);
        let errors = errors.count();
        assert!(
            errors >= 100 || ["binary", "header_value", "content_type"].contains(&name),
            "{name}: {errors} errors"
        );
        assert!(answers.len() - errors >= 300, "{name}: {errors} errors");
    }
}

#[test]
fn every_function_has_2000_inputs_and_more_than_one_result() {
    for name in FUNCTIONS {
        let pairs = pairs(&format!("function_{name}"));
        assert!(different(&pairs) >= 2000, "{name}: {}", different(&pairs));
        let mut results = BTreeMap::<String, usize>::new();
        for (_, answer) in &pairs {
            *results.entry(answer["result"].to_string()).or_default() += 1;
        }
        let most = results.values().max().unwrap();
        assert!(*most <= pairs.len() - 100, "{name}: {most} equal results");
    }
}

#[test]
fn values_lists_and_sequences_are_enough() {
    let gate = pairs("gate");
    assert!(different(&gate) >= 20_000);
    let apply = pairs("apply");
    assert!(different(&apply) >= 20_000);
    let of_responses = |pair: &&(Value, Value)| {
        let stage = pair.0["stage"].as_str().unwrap();
        stage.starts_with("resp_")
    };
    assert!(apply.iter().filter(of_responses).count() >= 2000);
    let score = pairs("score");
    assert!(different(&score) >= 2000);
    let with = |test: fn(&[u8]) -> bool| {
        let has = |pair: &&(Value, Value)| {
            let keywords = pair.0["keywords"].as_array().unwrap();
            keywords.iter().any(|keyword| test(&from_base64(keyword)))
        };
        score.iter().filter(has).count()
    };
    // Both belong to the entry score-key-nul.
    assert!(with(|keyword| keyword.contains(&0)) >= 40);
    assert!(with(<[u8]>::is_empty) >= 1);

    let stage2 = pairs("stage2");
    assert!(different(&stage2) >= 200);
    let longest = stage2.iter().map(|(case, _)| {
        let events = case["events"].as_array().unwrap().iter();
        events
            .map(|event| event["repeat"].as_u64().unwrap_or(1))
            .sum::<u64>()
    });
    assert!(longest.max().unwrap() > 200_000);
}

#[test]
fn every_pattern_matches_a_value() {
    let table = String::from_utf8(unpacked("patterns.tsv.gz")).unwrap();
    let rows: Vec<Vec<_>> = table
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), PATTERNS + 1);
    assert_eq!(
        rows[0],
        [
            "list", "index", "name", "compiles", "feature", "pcre2", "rust"
        ]
    );
    assert!(rows.iter().all(|row| row.len() == rows[0].len()));

    let mut found = BTreeSet::new();
    for (_, answer) in pairs("pattern_ranges") {
        for entry in answer["matches"].as_array().unwrap() {
            let ranges = entry[1].as_array().unwrap();
            assert!((1..=5).contains(&ranges.len()), "{entry}");
            found.insert(usize::try_from(entry[0].as_u64().unwrap()).unwrap());
        }
    }
    let missing: Vec<_> = (0..PATTERNS)
        .filter(|pattern| !found.contains(pattern))
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn the_model_is_the_one_of_the_tag() {
    let data = unpacked("waap.data.gz");
    let hash: String = Sha256::digest(&data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        hash,
        "fa59e952a0559376ba3b5a90211881a4b0bfd15f47dbb30101587c8365064e87"
    );
}

#[test]
fn the_readme_describes_every_file() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let readme = fs::read_to_string(folder.join("README.md")).unwrap();
    let mut described = BTreeSet::new();
    for line in readme.lines().filter(|line| line.starts_with("| `")) {
        let names = line.split('|').nth(1).unwrap();
        described.extend(names.split('`').skip(1).step_by(2).map(str::to_owned));
    }
    let mut files = 0;
    for entry in fs::read_dir(golden()).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let name = file.split('.').next().unwrap();
        assert!(described.contains(name), "{name}");
        files += 1;
    }
    assert!(files >= 80, "{files}");
}

#[test]
fn the_files_are_small() {
    let mut all = 0;
    for entry in fs::read_dir(golden()).unwrap() {
        let entry = entry.unwrap();
        let bytes = entry.metadata().unwrap().len();
        assert!(bytes <= MAX_FILE_BYTES, "{:?}: {bytes}", entry.file_name());
        all += bytes;
    }
    assert!(all <= MAX_ALL_BYTES, "{all}");
}

fn from_base64(text: &Value) -> Vec<u8> {
    use base64::Engine;
    let text = text.as_str().unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}
