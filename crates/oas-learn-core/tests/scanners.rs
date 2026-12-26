//! Finding the sources that look like scanners.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::written;
use oas_learn_core::{Budget, Encoding, Limits, Monitor, ScannerState, read};
use serde_json::{Value, json};

/// Source -> key -> indicators.
type Plain = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

/// The file of a window, with the parts in the order in which they are given.
fn monitor<'a>(parts: impl IntoIterator<Item = (&'a str, &'a str, Vec<&'a str>)>) -> Monitor {
    let parts = parts.into_iter().map(|(source, key, indicators)| {
        json!({"key": source, "value": [{"key": key, "value": indicators}]})
    });
    let file = json!({"monitor": parts.collect::<Vec<Value>>()}).to_string();
    let mut budget = Budget::new(Limits::DEFAULT);
    read(&mut file.as_bytes(), &mut budget).unwrap().0
}

/// What the source `1` has sent, such as `a: x y, b: x`.
fn window(keys: &str) -> Monitor {
    let keys = keys.split(", ").filter(|part| !part.is_empty());
    monitor(keys.map(|part| {
        let (key, indicators) = part.split_once(':').unwrap();
        ("1", key, indicators.split_whitespace().collect())
    }))
}

fn state(windows: &[&str]) -> ScannerState {
    let mut state = ScannerState::default();
    for keys in windows {
        state.push(window(keys));
    }
    state
}

fn text(state: &ScannerState) -> String {
    String::from_utf8(written(state, Encoding::Plain)).unwrap()
}

/// Whether the source `1` is a scanner after these windows.
fn is_scanner(windows: &[&str]) -> bool {
    let suspects = state(windows).suspects().0;
    assert!(suspects.iter().all(|source| source == "1"));
    !suspects.is_empty()
}

#[test]
fn three_equal_sets_make_a_scanner() {
    assert!(is_scanner(&["a: x, b: x, c: x"]));
    assert!(is_scanner(&["a: x, b: x, c: x, d: y"]));
    assert!(is_scanner(&["d: y, c: x, b: x, a: x"]));
    assert!(is_scanner(&["a: x y, b: y x, c: x y"]));
    assert!(is_scanner(&["a:, b:, c:"]));

    assert!(!is_scanner(&["a: x, b: x, c: y, d: y, e: z"]));
    assert!(!is_scanner(&["a: x, b: x"]));
    assert!(!is_scanner(&["a: x, b: x, c: x y"]));
    assert!(!is_scanner(&["a: x, b: y, c: x y"]));
    assert!(!is_scanner(&["a:, b:, c: x"]));
    assert!(!is_scanner(&[""]));
    assert!(!is_scanner(&[]));

    // Each source counts alone.
    let mut state = ScannerState::default();
    state.push(monitor([
        ("1", "a", vec!["x"]),
        ("2", "b", vec!["x"]),
        ("3", "c", vec!["x"]),
        ("2", "a", vec!["x"]),
        ("2", "c", vec!["x"]),
        ("3", "a", vec!["x"]),
    ]));
    assert_eq!(state.suspects().0, BTreeSet::from(["2".to_owned()]));
}

#[test]
fn equal_means_equal_after_five_windows_are_joined() {
    // The keys can be in different windows, and so can the indicators of a key.
    assert!(is_scanner(&["a: x", "b: x", "", "c: x"]));
    assert!(is_scanner(&["a: x, b: y, c: x", "c: y, b: x", "a: y"]));
    assert!(is_scanner(&["a:, b: x, c: x", "a: x"]));

    let mut state = state(&["", "a: y", "a: x, b: x, c: x"]);
    let before = text(&state);
    assert!(state.suspects().0.is_empty());
    assert_eq!(text(&state), before);

    state.push(window(""));
    state.push(window(""));
    assert!(state.suspects().0.is_empty());
    state.push(window(""));
    assert!(state.suspects().0.is_empty());
    // Now the window with y has left the state.
    state.push(window(""));
    assert_eq!(state.suspects().0, BTreeSet::from(["1".to_owned()]));

    // A later window adds y.
    assert!(!is_scanner(&["a: x, b: x, c: x", "a: y"]));
}

#[test]
fn the_sixth_window_pushes_the_first_out() {
    let six = ["a: 1", "a: 2", "a: 3", "a: 4", "a: 5", "a: 6"];
    assert_eq!(state(&six[..5]).windows.len(), 5);
    let all = state(&six);
    assert_eq!(all.windows.len(), 5);
    assert_eq!(text(&all), text(&state(&six[1..])));
}

fn file_state(windows: Vec<Value>) -> ScannerState {
    let file = json!({"LastMonitors": windows}).to_string();
    let mut budget = Budget::new(Limits::DEFAULT);
    read(&mut file.as_bytes(), &mut budget).unwrap().0
}

#[test]
fn a_state_with_more_than_five_windows_is_cut_to_five() {
    // More windows than the service writes.
    let windows = (0..1_000).map(|n| json!({"Monitor": {"1": {"a": {n.to_string(): true}}}}));
    let mut long = file_state(windows.collect());
    assert_eq!(long.windows.len(), 1_000);
    long.push(window("a: new"));
    let expected = state(&["a: 996", "a: 997", "a: 998", "a: 999", "a: new"]);
    assert_eq!(text(&long), text(&expected));

    // Until a window comes, all windows of the file count.
    let windows = (0..1_000)
        .map(|n| json!({"Monitor": {n.to_string(): {"a": {}}, "1": {n.to_string(): {}}}}));
    let long = file_state(windows.collect());
    assert_eq!(long.suspects().0, BTreeSet::from(["1".to_owned()]));
}

#[test]
fn a_window_without_monitor_files_still_takes_a_place() {
    let mut state = state(&["a: x, b: x, c: x"]);
    for _ in 0..4 {
        state.push(Monitor::default());
        assert_eq!(state.suspects().0.len(), 1);
    }
    state.push(Monitor::default());
    assert!(state.suspects().0.is_empty());
    let empty = r#"{"LastMonitors":[{"Monitor":{}},{"Monitor":{}},{"Monitor":{}},{"Monitor":{}},{"Monitor":{}}]}"#;
    let ours: Value = serde_json::from_str(&text(&state)).unwrap();
    assert_eq!(ours, serde_json::from_str::<Value>(empty).unwrap());
}

/// Numbers that are the same in each run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005);
        self.0 = self.0.wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % end
    }

    fn one_of<'a>(&mut self, texts: &[&'a str]) -> &'a str {
        texts[self.below(texts.len())]
    }
}

fn plain_suspects(windows: &[Plain]) -> BTreeSet<String> {
    let mut all = Plain::new();
    for (source, keys) in windows.iter().flatten() {
        for (key, indicators) in keys {
            let known = all.entry(source.clone()).or_default();
            let known = known.entry(key.clone()).or_default();
            known.extend(indicators.iter().cloned());
        }
    }
    let equal = |keys: &BTreeMap<String, BTreeSet<String>>| {
        keys.values()
            .any(|one| keys.values().filter(|other| *other == one).count() >= 3)
    };
    let found = all.into_iter().filter(|(_, keys)| equal(keys));
    found.map(|(source, _)| source).collect()
}

#[test]
fn a_plain_version_gives_the_same() {
    const SOURCES: [&str; 5] = ["1", "2", "", "k", "x"];
    const KEYS: [&str; 6] = ["k", "a", "b", "", "x", "1"];
    const INDICATORS: [&str; 4] = ["x", "", "y", "k"];
    let mut numbers = Numbers(1);
    let (mut some, mut none) = (0, 0);
    for _ in 0..5_000 {
        let mut state = ScannerState::default();
        let mut plain: Vec<Plain> = Vec::new();
        for _ in 0..numbers.below(8) {
            let mut parts = Vec::new();
            for _ in 0..numbers.below(20) {
                let indicators = (0..numbers.below(3)).map(|_| numbers.one_of(&INDICATORS));
                let indicators: Vec<_> = indicators.collect();
                parts.push((numbers.one_of(&SOURCES), numbers.one_of(&KEYS), indicators));
            }
            // Two files of one window.
            let (first, second) = parts.split_at(numbers.below(parts.len() + 1));
            let mut window = monitor(first.iter().cloned());
            window.merge(monitor(second.iter().cloned()));
            state.push(window);

            let mut window = Plain::new();
            for (source, key, indicators) in parts {
                let keys = window.entry(source.to_owned()).or_default();
                let known = keys.entry(key.to_owned()).or_default();
                known.extend(indicators.into_iter().map(str::to_owned));
            }
            plain.push(window);
            if plain.len() > 5 {
                plain.remove(0);
            }

            let expected = plain_suspects(&plain);
            assert!(state.suspects().0 == expected, "{plain:?}");
            *(if expected.is_empty() {
                &mut none
            } else {
                &mut some
            }) += 1;
        }
        let monitors = plain.iter().map(|window| {
            let sources = window.iter().map(|(source, keys)| {
                let keys = keys.iter().map(|(key, indicators)| {
                    let set = indicators.iter().map(|name| (name.clone(), json!(true)));
                    (key.clone(), Value::Object(set.collect()))
                });
                (source.clone(), Value::Object(keys.collect()))
            });
            json!({"Monitor": Value::Object(sources.collect())})
        });
        let expected = json!({"LastMonitors": monitors.collect::<Vec<_>>()});
        let ours: Value = serde_json::from_str(&text(&state)).unwrap();
        assert_eq!(ours, expected);
    }
    // Both results are frequent enough to mean something.
    assert!(some > 1_000 && none > 1_000, "{some} and {none}");
}
