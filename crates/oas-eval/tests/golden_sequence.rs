//! Requests on a state that goes on from one to the next. The answers are from the C++ agent. The
//! requests are described in `tools/golden/sequence.py`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::io::Read;
use std::path::Path;

use common::{oas_eval, scratch};
use flate2::read::GzDecoder;
use serde_json::{Value, json};

fn golden(name: &str) -> String {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let file = std::fs::File::open(folder.join(name)).unwrap();
    let mut text = String::new();
    GzDecoder::new(file).read_to_string(&mut text).unwrap();
    text
}

/// The exit code and the output, with these answers.
fn compare(name: &str, answers: &str) -> (Option<i32>, String) {
    let dir = scratch(name);
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let (cases, oracle) = (path("cases"), path("answers"));
    std::fs::write(&cases, golden("sequence.cases.jsonl.gz")).unwrap();
    std::fs::write(&oracle, answers).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let of = |path: &str| root.join(path).to_str().unwrap().to_owned();
    let output = oas_eval(&[
        "compare-requests",
        "--sequence",
        "--oracle",
        &oracle,
        "--cases",
        &cases,
        "--allow",
        &of("../../docs/differences"),
        "--model",
        &of("../../testdata/waap.data.gz"),
        "--policy",
        &of("tests/golden/policy.json"),
    ]);
    let text = [output.stdout, output.stderr].concat();
    (output.status.code(), String::from_utf8(text).unwrap())
}

#[test]
fn the_state_goes_on_as_in_cpp() {
    let (code, text) = compare("sequence", &golden("sequence.oracle.jsonl.gz"));
    // Only the consent to an entry is open.
    assert_eq!(code, Some(4), "{text}");
    // Later requests have other numbers after a listed difference or a limit. They are the same
    // with the state of C++.
    for line in [
        "1103 requests",
        "equal: 1021",
        "json-control-byte: 2",
        "over the limit Depth: 2",
        "other only because of the state: 116, first ids 4, ",
        "C++ blocks, Rust passes: critical 0, ",
    ] {
        assert!(text.contains(&format!("\n{line}")), "{line}: {text}");
    }
    assert!(!text.contains("first difference"), "{text}");
}

/// The numbers of the state count, also where they change no verdict.
#[test]
fn another_state_of_cpp_is_a_difference() {
    let answers = golden("sequence.oracle.jsonl.gz");
    for field in ["reputation", "mean", "variance"] {
        let mut lines: Vec<_> = answers.lines().map(str::to_owned).collect();
        let is_judged = |line: &String| !line.contains("\"stage2\":{\"head\":null");
        let at = lines.iter().rposition(is_judged).unwrap();
        let mut answer: Value = serde_json::from_str(&lines[at]).unwrap();
        let number = &mut answer["stage2"]["head"][field];
        *number = json!(number.as_f64().unwrap() * 1.000_000_01);
        lines[at] = answer.to_string();
        let (code, text) = compare("sequence_changed", &(lines.join("\n") + "\n"));
        assert_eq!(code, Some(3), "{field}: {text}");
        let expected = format!("id {}: Stage2 at 0", answer["id"]);
        assert!(text.contains(&expected), "{field}: {text}");
    }
}
