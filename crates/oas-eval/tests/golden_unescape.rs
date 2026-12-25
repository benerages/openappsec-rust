//! `unescape` and the two repairs of escapes. The answers are from the C++ agent.
#![allow(clippy::unwrap_used)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::{Budget, Limits};
use oas_engine::normalise::{fix_broken_utf8, fix_invalid_hex};
use oas_engine::unescape;
use oas_eval::golden::read_lines;
use serde_json::Value;

fn from_base64(text: &Value) -> Vec<u8> {
    STANDARD.decode(text.as_str().unwrap()).unwrap()
}

/// Every value has the answer of C++. There is no accepted difference.
fn check(file: &str, function: &str, mut ours: impl FnMut(&[u8], &mut Vec<u8>)) {
    let cases: Vec<Value> = read_lines(&format!("{file}.cases"));
    let answers: Vec<Value> = read_lines(&format!("{file}.oracle"));
    assert_eq!((cases.len(), answers.len()), (2050, 2050), "{file}");
    let mut out = Vec::new();
    let mut different = Vec::new();
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!(case["id"], answer["id"], "{file}");
        assert_eq!(case["function"], function, "{file}");
        let (value, cpp) = (from_base64(&case["value"]), from_base64(&answer["result"]));
        ours(&value, &mut out);
        if out != cpp {
            let [value, ours, cpp] = [&value, &out, &cpp].map(|text| text.escape_ascii());
            different.push(format!("{value}: {ours}, C++ has {cpp}"));
        }
    }
    let count = different.len();
    assert_eq!(count, 0, "{file}, the first is {:?}", different.first());
}

#[test]
fn function_unescape() {
    let mut tmp = Vec::new();
    check("function_unescape", "unescape", |value, out| {
        let mut budget = Budget::new(Limits::default());
        unescape(value, out, &mut tmp, &mut budget).unwrap();
    });
}

#[test]
fn function_invalid_utf8() {
    check("function_invalid_utf8", "invalid-utf8", fix_invalid_hex);
}

#[test]
fn function_broken_utf8() {
    check("function_broken_utf8", "broken-utf8", fix_broken_utf8);
}
