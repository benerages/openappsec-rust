//! Joining what trusted sources sent.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::{canonical, written};
use oas_learn_core::{Budget, Encoding, Limits, Trust, read};
use serde_json::Value;

/// A file from the list of its keys.
fn trust(keys: &str) -> Trust {
    let file = format!(r#"{{"logger":[{keys}]}}"#);
    let mut budget = Budget::new(Limits::DEFAULT);
    read(&mut file.as_bytes(), &mut budget).unwrap().0
}

fn text(trust: &Trust) -> String {
    String::from_utf8(written(trust, Encoding::Plain)).unwrap()
}

/// What the file means, without the order of its lists.
fn meaning(file: &str) -> String {
    canonical(&serde_json::from_str::<Value>(file).unwrap())
}

fn joined(files: &[&str]) -> String {
    let mut all = Trust::default();
    for file in files {
        all.merge(trust(file));
    }
    text(&all)
}

const STATE: &str = r#"{"key":"k","value":[{"key":"v","value":["1","2"]}]}"#;
const WINDOW: &str =
    r#"{"key":"k","value":[{"key":"v","value":["2","3"]},{"key":"w","value":["4"]}]}"#;

#[test]
fn trust_is_the_union_and_only_grows() {
    let all = joined(&[STATE, WINDOW]);
    let expected = r#"{"logger":[{"key":"k","value":[
        {"key":"v","value":["1","2","3"]},{"key":"w","value":["4"]}]}]}"#;
    assert_eq!(meaning(&all), meaning(expected));

    // The order of the files does not matter, and a file that comes again changes nothing.
    let other = r#"{"key":"j","value":[{"key":"v","value":["3","0"]}]}"#;
    let all = joined(&[STATE, WINDOW, other]);
    for files in [
        [STATE, other, WINDOW, STATE],
        [WINDOW, STATE, other, other],
        [WINDOW, other, STATE, WINDOW],
        [other, STATE, WINDOW, other],
        [other, WINDOW, STATE, STATE],
    ] {
        assert_eq!(joined(&files), all);
    }
}

#[test]
fn an_empty_window_writes_the_state_of_trust_again() {
    let keys = r#"{"key":"k","value":[{"key":"v","value":["1","2"]},{"key":"no sources"}]},
        {"key":"no values"},{"key":"","value":[{"key":"","value":[""]}]}"#;
    let mut state = trust(keys);
    let before = text(&state);
    state.merge(Trust::default());
    assert_eq!(text(&state), before);
    // The same for a file without keys.
    state.merge(trust(""));
    assert_eq!(text(&state), before);

    // What has no values or sources stays, also if it comes from the window.
    let mut state = Trust::default();
    state.merge(trust(keys));
    assert_eq!(text(&state), before);
    let mut state = trust(STATE);
    state.merge(trust(keys));
    assert_eq!(text(&state), before);
    let expected = r#"{"logger":[{"key":"","value":[{"key":"","value":[""]}]},
        {"key":"k","value":[{"key":"no sources","value":[]},{"key":"v","value":["1","2"]}]},
        {"key":"no values","value":[]}]}"#;
    assert_eq!(meaning(&before), meaning(expected));
}
