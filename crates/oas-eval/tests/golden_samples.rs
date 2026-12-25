//! The types of a sample. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_decode::Samples;
use oas_engine::Signatures;
use oas_eval::golden::read_lines;
use serde_json::Value;

const VALUES: usize = 2050;

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let model = serde_json::from_reader(GzDecoder::new(File::open(path).unwrap())).unwrap();
    Signatures::from_json(&model).unwrap()
});

/// Each value with the answer of C++.
fn values(name: &str) -> Vec<(Vec<u8>, Value)> {
    let cases: Vec<Value> = read_lines(&format!("function_{name}.cases"));
    let answers: Vec<Value> = read_lines(&format!("function_{name}.oracle"));
    assert_eq!((cases.len(), answers.len()), (VALUES, VALUES), "{name}");
    let values = cases.into_iter().zip(answers).map(|(case, mut answer)| {
        assert_eq!(case["id"], answer["id"], "{name}");
        let value = STANDARD.decode(case["value"].as_str().unwrap());
        (value.unwrap(), answer["result"].take())
    });
    values.collect()
}

#[test]
fn sample_type() {
    let mut seen = BTreeSet::new();
    for (value, cpp) in values("sample_type") {
        let cpp: Vec<String> = serde_json::from_value(cpp).unwrap();
        let mut cpp: BTreeSet<&str> = cpp.iter().map(String::as_str).collect();
        if cpp == BTreeSet::from(["unknown"]) {
            cpp.clear();
        }
        let types = SIGNATURES.types(&value);
        let ours: BTreeSet<&str> = types.iter().map(|kind| kind.name()).collect();
        assert_eq!(ours, cpp, "{}", value.escape_ascii());
        seen.extend(ours);
    }
    assert_eq!(seen.len(), 12, "{seen:?}");
}

#[test]
fn is_binary() {
    let mut binary = 0;
    for (value, cpp) in values("is_binary") {
        let ours = SIGNATURES.is_binary(&value);
        assert_eq!(Value::from(ours), cpp, "{}", value.escape_ascii());
        binary += usize::from(ours);
    }
    assert!((1..VALUES).contains(&binary), "{binary}");
}
