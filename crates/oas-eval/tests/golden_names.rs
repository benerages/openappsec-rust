//! The names for learning. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_engine::{normalise_param, normalise_uri};
use oas_eval::golden::read_lines;
use serde_json::Value;

fn check(name: &str, ours: impl Fn(&[u8]) -> Vec<u8>) {
    let cases: Vec<Value> = read_lines(&format!("function_{name}.cases"));
    let answers: Vec<Value> = read_lines(&format!("function_{name}.oracle"));
    assert_eq!(cases.len(), 2050, "{name}");
    assert_eq!(answers.len(), 2050, "{name}");
    let from_base64 = |text: &Value| STANDARD.decode(text.as_str().unwrap()).unwrap();
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!(case["id"], answer["id"], "{name}");
        let value = from_base64(&case["value"]);
        let (ours, cpp) = (ours(&value), from_base64(&answer["result"]));
        let texts = [&value, &ours, &cpp].map(|text| text.escape_ascii().to_string());
        assert_eq!(texts[1], texts[2], "{name} of {}", texts[0]);
    }
}

#[test]
fn normalised_uris() {
    check("normalise_uri", normalise_uri);
}

#[test]
fn normalised_names_of_parameters() {
    check("normalise_param", normalise_param);
}
