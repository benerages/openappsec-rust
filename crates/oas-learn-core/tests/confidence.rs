//! The levels of a window, with the examples of docs/learnd/behaviour/learning.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{canonical, written};
use oas_learn_core::{
    Budget, CarryOn, Decisions, Encoding, FromFile, INDICATORS, Input, LimitKind, Limits, Log,
    Output, Params, Report, State, StateFile, Suspects, Switches, TYPES, Window, learn, read, step,
};
use serde_json::{Value, json};

const Q: &str = "url_param#q";

type Keys<'a> = &'a [(&'a str, &'a [(&'a str, &'a str)])];

/// The file of a window: key -> value -> sources, which are separated by spaces.
fn file(keys: Keys<'_>) -> String {
    let keys = keys.iter().map(|(key, values)| {
        let values = values.iter().map(|(value, sources)| {
            let sources: Vec<&str> = sources.split_whitespace().collect();
            json!({"key": value, "value": sources})
        });
        json!({"key": key, "value": values.collect::<Vec<_>>()})
    });
    json!({"window_logger": keys.collect::<Vec<_>>()}).to_string()
}

/// The file of a window with only the parameter `q`.
fn q(values: &[(&str, &str)]) -> String {
    file(&[(Q, values)])
}

/// These sources in the null value of the indicators and in `x`.
fn both(sources: &str) -> String {
    q(&[("", sources), ("x", sources)])
}

/// So many sources.
fn many(count: usize) -> String {
    let sources: Vec<String> = (1..=count).map(|n| n.to_string()).collect();
    sources.join(" ")
}

fn parse<T: FromFile>(text: &str) -> T {
    let mut budget = Budget::new(Limits::DEFAULT);
    read(&mut text.as_bytes(), &mut budget).unwrap().0
}

fn json_of(file: &[u8]) -> Value {
    serde_json::from_slice(file).unwrap()
}

/// An asset between its windows. The state and the data that waits are written and read each time.
struct Asset {
    state: Vec<u8>,
    /// Name of a window -> the data that waits for it.
    waiting: BTreeMap<String, Vec<u8>>,
    decisions: Decisions,
    scanners: Suspects,
    params: &'static Params,
    learn_all_paths: bool,
    report: Report,
}

fn asset() -> Asset {
    Asset {
        state: br#"{"version":1,"confidence_set":[],"confidence_levels":[]}"#.to_vec(),
        waiting: BTreeMap::new(),
        decisions: Decisions::default(),
        scanners: Suspects::default(),
        params: &INDICATORS,
        learn_all_paths: false,
        report: Report::default(),
    }
}

impl Asset {
    fn types() -> Self {
        Self {
            params: &TYPES,
            ..asset()
        }
    }

    fn levels(mut self, keys: &[(&str, &[(&str, f64)])]) -> Self {
        let keys = keys.iter().map(|(key, levels)| {
            let levels = levels
                .iter()
                .map(|(value, level)| json!({"key": value, "value": level}));
            json!({"key": key, "value": levels.collect::<Vec<_>>()})
        });
        let mut state = json_of(&self.state);
        state["confidence_levels"] = keys.collect();
        self.state = state.to_string().into_bytes();
        self
    }

    fn x(self, level: f64) -> Self {
        self.levels(&[(Q, &[("x", level)])])
    }

    fn learned(mut self, keys: &[(&str, &[&str])]) -> Self {
        let keys = keys
            .iter()
            .map(|(key, values)| json!({"key": key, "value": {"first": values, "second": 0}}));
        let mut state = json_of(&self.state);
        state["confidence_set"] = keys.collect();
        self.state = state.to_string().into_bytes();
        self
    }

    fn scanners(mut self, sources: &str) -> Self {
        let sources = sources.split_whitespace().map(str::to_owned);
        self.scanners = Suspects(sources.collect());
        self
    }

    /// Decisions as text, type and title.
    fn decided(mut self, decisions: &[(&str, &str, &str)]) -> Self {
        let decisions = decisions.iter().map(
            |(text, kind, title)| json!({"decision": text, "eventType": kind, "eventTitle": title}),
        );
        let decisions = json!({"decisions": decisions.collect::<Vec<_>>()});
        self.decisions = parse(&decisions.to_string());
        self
    }

    fn benign_q(self) -> Self {
        self.decided(&[("benign", "parameterName", "q")])
    }

    fn window(mut self, name: &str, file: &str) -> Self {
        self.learn(name, parse(file));
        self
    }

    fn learn(&mut self, name: &str, log: Log) {
        let state = parse::<StateFile>(std::str::from_utf8(&self.state).unwrap()).state();
        let carried = state.carried_in(Window::parse(name)).map(Window::name);
        let carried = carried.and_then(|name| self.waiting.get(&name));
        let carried = carried.map(|file| parse::<CarryOn>(std::str::from_utf8(file).unwrap()));
        let input = Input {
            window: name,
            log,
            carried,
            state,
            decisions: &self.decisions,
            scanners: Some(&self.scanners),
            params: self.params,
            switches: &Switches::GO,
            learn_all_paths: self.learn_all_paths,
        };
        let output = learn(input, &mut Budget::new(Limits::DEFAULT)).unwrap();
        self.state = written(&output.state, Encoding::Plain);
        if let Some((window, data)) = output.carry_on {
            let file = written(&data, Encoding::Plain);
            self.waiting.insert(window.name(), file);
        }
        self.report = output.report;
    }

    fn json(&self) -> Value {
        json_of(&self.state)
    }

    fn level_of(&self, key: &str, value: &str) -> Option<f64> {
        let state = self.json();
        let find = |list: &Value, name: &str| {
            let mut entries = list.as_array().unwrap().iter();
            entries
                .find(|entry| entry["key"] == name)
                .map(|entry| entry["value"].clone())
        };
        find(&find(&state["confidence_levels"], key)?, value)?.as_f64()
    }

    /// The level of `x`.
    fn level(&self) -> Option<f64> {
        self.level_of(Q, "x")
    }

    fn set_of(&self, key: &str) -> Option<Vec<String>> {
        let state = self.json();
        let entry = state["confidence_set"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)?;
        let values = entry["value"]["first"].as_array().unwrap().iter();
        Some(values.map(|v| v.as_str().unwrap().to_owned()).collect())
    }

    fn last_window(&self) -> Option<i64> {
        self.json().get("last_window")?.as_i64()
    }

    /// Nothing waits, for no window.
    fn nothing_waits(&self) -> bool {
        self.waiting.is_empty()
    }

    fn check_waiting(&self, window: &str, expected: &str) {
        let found = self.waiting.get(window).expect("no data waits");
        let expected = serde_json::from_str(expected).unwrap();
        assert_eq!(canonical(&json_of(found)), canonical(&expected));
    }
}

#[test]
fn steps_have_the_bits_of_go() {
    let rows = [
        (&INDICATORS, 3, 3, false, 0x4039_0000_0000_0000_u64),
        (&INDICATORS, 3, 6, false, 0x4029_0000_0000_0000),
        (&INDICATORS, 1, 3, false, 0),
        (&INDICATORS, 2, 3, false, 0x4025_07ef_13e2_1775),
        (&INDICATORS, 3, 4, false, 0x4032_c000_0000_0000),
        (&INDICATORS, 4, 4, false, 0x403f_8be6_9dd3_2331),
        (&INDICATORS, 5, 20, false, 0x4022_4fea_4ee4_5e53),
        (&INDICATORS, 9, 9, false, 0x4049_0000_0000_0002),
        (&INDICATORS, 100, 100, false, 0x405a_32e3_f659_271f),
        (&INDICATORS, 0, 3, false, 0xc034_0000_0000_0000),
        (&INDICATORS, 1, 3, true, 0x4015_07ef_13e2_1775),
        (&INDICATORS, 1, 5, true, 0x400f_8be6_9dd3_2331),
        (&INDICATORS, 3, 3, true, 0x4039_0000_0000_0000),
        (&INDICATORS, 0, 3, true, 0xc034_0000_0000_0000),
        (&TYPES, 10, 10, false, 0x4039_0000_0000_0000),
        (&TYPES, 9, 10, false, 0x4035_786f_d5b0_2276),
        (&TYPES, 5, 10, false, 0x4021_7968_7481_b458),
        (&TYPES, 11, 11, false, 0x403a_08e9_c67e_347c),
    ];
    for (params, count, total, benign, bits) in rows {
        let step = step(count, total, benign, params);
        assert_eq!(step.to_bits(), bits, "{count} of {total}: {step}");
    }
    assert_eq!(step(9, 9, false, &INDICATORS), 50.000000000000014);
    assert_eq!(step(3, 6, false, &INDICATORS), 12.5);
}

#[test]
fn a_benign_parameter_counts_twice() {
    let file = q(&[("", "1 2 3"), ("x", "1")]);
    for (kind, title, learned) in [
        ("parameterName", "q", true),
        ("parametername", "q", true),
        ("PARAMETERNAME", "q", true),
        ("parameterName", "url_param#q", false),
        ("url", "q", false),
        ("", "q", false),
    ] {
        let asset = asset()
            .decided(&[("benign", kind, title)])
            .window("window_1_1", &file);
        let bits = if learned { 0x4025_07ef_13e2_1775 } else { 0 };
        assert_eq!(asset.level().unwrap().to_bits(), bits, "{kind} {title}");
    }
    assert_eq!(10.515495892857624_f64.to_bits(), 0x4025_07ef_13e2_1775);
}

#[test]
fn learned_at_100_and_kept_afterwards() {
    let mut asset = asset();
    for (window, level) in [(1, 25.0), (2, 50.0), (3, 75.0), (4, 100.0)] {
        assert_eq!(asset.set_of(Q), None);
        asset = asset.window(&format!("window_1_{window}"), &both("1 2 3"));
        assert_eq!(asset.level(), Some(level));
        assert_eq!(asset.report.raised, 1);
        assert_eq!(asset.report.learned, u64::from(window == 4));
    }
    assert_eq!(asset.set_of(Q), Some(vec!["x".to_owned()]));
    let asset = asset.window("window_1_5", &q(&[("", "1 2 3"), ("y", "1")]));
    assert_eq!(asset.level(), Some(80.0));
    assert_eq!(asset.level_of(Q, "y"), Some(0.0));
    assert_eq!(asset.set_of(Q), Some(vec!["x".to_owned()]));
    let report = Report {
        keys: 1,
        lowered: 1,
        ..Report::default()
    };
    assert_eq!(asset.report, report);
}

#[test]
fn unseen_values_fall_to_four_fifths() {
    for (before, after) in [(75.0, 60.0), (100.0, 80.0), (12.5, 10.0)] {
        let asset = asset()
            .x(before)
            .window("window_1_1", &q(&[("", "1 2 3"), ("y", "1")]));
        assert_eq!(asset.level(), Some(after));
    }
    // A level on the null value is like any other one if the window has no null value.
    let asset = asset()
        .levels(&[(Q, &[("", 50.0), ("x", 50.0)])])
        .window("window_1_1", &q(&[("x", "1 2 3")]));
    assert_eq!(asset.level_of(Q, ""), Some(40.0));
    assert_eq!(asset.level(), Some(50.0));
}

#[test]
fn a_key_that_is_not_in_the_window_keeps_its_levels() {
    let asset = asset()
        .levels(&[(Q, &[("x", 75.0)]), ("url_param#r", &[("x", 75.0)])])
        .window("window_1_1", &q(&[("", "1 2 3"), ("y", "1")]));
    assert_eq!(asset.level_of("url_param#r", "x"), Some(75.0));
}

#[test]
fn too_few_sources_change_nothing_and_wait() {
    let asset = asset()
        .x(75.0)
        .window("window_1_1", &q(&[("", "1 2"), ("y", "1"), ("z", "")]));
    assert_eq!(asset.level(), Some(75.0));
    assert_eq!(asset.level_of(Q, "y"), None);
    assert_eq!(asset.last_window(), Some(13));
    asset.check_waiting("window_1_2", &q(&[("", "1 2"), ("y", "1")]));
    let report = Report {
        keys: 1,
        waiting: 1,
        ..Report::default()
    };
    assert_eq!(asset.report, report);
}

#[test]
fn a_single_value_never_waits() {
    for value in ["", "y"] {
        let asset = asset().x(75.0).window("window_1_1", &q(&[(value, "1 2")]));
        assert_eq!(asset.level(), Some(75.0), "{value}");
        assert!(asset.nothing_waits());
        // With enough sources it lowers the other values.
        let asset = asset.window("window_1_2", &q(&[(value, "1 2 3")]));
        assert_eq!(asset.level(), Some(60.0), "{value}");
        assert_eq!(asset.level_of(Q, "y"), None);
        assert!(asset.nothing_waits());
    }
}

#[test]
fn a_key_without_values_is_carried_on() {
    let empty = q(&[]);
    for file in [&empty, &q(&[("", ""), ("x", "")])] {
        let asset = asset().window("window_1_1", file);
        asset.check_waiting("window_1_2", &empty);
        assert_eq!(asset.json()["confidence_levels"], json!([]));
    }
}

#[test]
fn scanners_leave_the_values_only_if_the_total_had_one() {
    let with = asset()
        .scanners("1")
        .window("window_1_1", &q(&[("", "1 2 3"), ("x", "1")]));
    with.check_waiting("window_1_2", &q(&[("", "2 3")]));
    assert_eq!(with.level(), None);
    let file = q(&[("", "2 3"), ("x", "1")]);
    let without = asset().scanners("1").window("window_1_1", &file);
    without.check_waiting("window_1_2", &file);
}

#[test]
fn a_key_with_only_scanners_is_not_carried_on() {
    let file = both("1");
    let scanner = asset().scanners("1").window("window_1_1", &file);
    assert!(scanner.nothing_waits());
    assert_eq!(scanner.level(), None);
    // Types have no scanners.
    let types = Asset::types()
        .scanners("1")
        .window("window_1_1", &q(&[("unknown", "1"), ("x", "1")]));
    types.check_waiting("window_1_2", &q(&[("unknown", "1"), ("x", "1")]));
}

#[test]
fn waiting_data_counts_once() {
    let asset = asset()
        .window("window_1_1", &both("1"))
        .window("window_1_2", &both("2"));
    let waiting = json!({
        "window_logger": json_of(both("1 2").as_bytes())["window_logger"],
        "older": {Q: {"": {"1": 13}, "x": {"1": 13}}},
    });
    asset.check_waiting("window_1_3", &waiting.to_string());
    let asset = asset.window("window_1_3", &both("3"));
    assert_eq!(asset.level(), Some(25.0));
    assert!(!asset.waiting.contains_key("window_1_4"));
    let asset = asset.window("window_1_4", &both("4"));
    assert_eq!(asset.level(), Some(25.0));
}

#[test]
fn a_source_in_two_windows_counts_once() {
    let asset = asset()
        .window("window_1_1", &both("1"))
        .window("window_1_2", &both("1 2"));
    // The source is as new as its last window.
    asset.check_waiting("window_1_3", &both("1 2"));
    assert_eq!(asset.level(), None);
    // 1200 and 1210, 1211, 1222: only the second time of the source 1 is new enough.
    let asset = windows(&[
        ("window_100_0", "1"),
        ("window_100_10", "1"),
        ("window_100_11", "2"),
        ("window_101_10", "3"),
    ]);
    assert_eq!(asset.level(), Some(25.0));
}

/// Windows with sources in the null value and in `x`.
fn windows(windows: &[(&str, &str)]) -> Asset {
    let windows = windows.iter();
    windows.fold(asset(), |asset, (window, sources)| {
        asset.window(window, &both(sources))
    })
}

#[test]
fn waiting_data_ends_after_twelve_windows() {
    let rows: [(&[&str], f64); 8] = [
        (&["100_1", "100_2", "100_3"], 25.0),
        (&["100_1", "100_2", "100_4"], 25.0),
        (&["100_1", "100_3", "100_5"], 25.0),
        (&["100_9", "100_11", "101_1"], 25.0),
        (&["100_2", "100_3", "101_3"], 25.0),
        (&["100_1", "100_3", "101_3"], 0.0),
        (&["100_1", "100_2", "101_4"], 0.0),
        (
            &["100_1", "100_2", "100_4", "100_6", "100_8", "100_10"],
            50.0,
        ),
    ];
    for (names, level) in rows {
        let mut asset = asset();
        for (n, name) in (1..).zip(names) {
            asset = asset.window(&format!("window_{name}"), &both(&format!("{n}")));
        }
        assert_eq!(asset.level().unwrap_or(0.0), level, "{names:?}");
    }
}

#[test]
fn a_late_window_replaces_what_it_used() {
    let asset = windows(&[("window_1_3", "1 2"), ("window_1_1", "3")]);
    assert_eq!(asset.level(), Some(25.0));
    assert_eq!(asset.last_window(), Some(15));
    asset.check_waiting("window_1_4", r#"{"window_logger":[]}"#);
    assert_eq!(asset.report.waiting, 0);
    let asset = asset.window("window_1_4", &both("4"));
    asset.check_waiting("window_1_5", &both("4"));
    assert_eq!(asset.level(), Some(25.0));
}

#[test]
fn a_late_window_joins_what_waits() {
    let asset = windows(&[("window_1_3", "1"), ("window_1_1", "2")]);
    assert_eq!(asset.last_window(), Some(15));
    let waiting = json!({
        "window_logger": json_of(both("1 2").as_bytes())["window_logger"],
        "older": {Q: {"": {"2": 13}, "x": {"2": 13}}},
    });
    asset.check_waiting("window_1_4", &waiting.to_string());
    let asset = asset.window("window_1_4", &both("3"));
    assert_eq!(asset.level(), Some(25.0));
}

#[test]
fn a_very_late_window_stays_alone() {
    let asset = windows(&[("window_101_8", "1 2"), ("window_100_0", "3")]);
    assert_eq!(asset.level(), None);
    assert_eq!(asset.last_window(), Some(1220));
    assert_eq!(asset.waiting.len(), 1);
    asset.check_waiting("window_101_9", &both("1 2"));
    let asset = asset.window("window_101_9", &both("4"));
    assert_eq!(asset.level(), Some(25.0));
}

#[test]
fn an_unknown_window_name_learns_without_waiting() {
    let largest = "window_9223372036854775807_1";
    for name in ["remote", "window_1", "window_x_1", largest] {
        let asset = asset()
            .window("window_1_1", &both("1 2"))
            .window(name, &both("4"));
        assert_eq!(asset.level(), None, "{name}");
        assert_eq!(asset.last_window(), Some(13));
        assert_eq!(asset.waiting.len(), 1);
        asset.check_waiting("window_1_2", &both("1 2"));
        let asset = asset.window(name, &both("4 5 6"));
        assert_eq!(asset.level(), Some(25.0));
        assert_eq!(asset.last_window(), Some(13));
    }
    // Without a last window there is none afterwards.
    let asset = asset().window("remote", &both("1"));
    assert_eq!(asset.last_window(), None);
    assert!(asset.nothing_waits());
}

#[test]
fn data_of_an_unknown_window_is_not_joined() {
    let state = parse::<StateFile>(r#"{"version":1}"#).state();
    let output = learn(
        Input {
            window: "remote",
            log: parse(&both("3")),
            carried: Some(parse(&both("1 2"))),
            state,
            decisions: &Decisions::default(),
            scanners: None,
            params: &INDICATORS,
            switches: &Switches::GO,
            learn_all_paths: false,
        },
        &mut Budget::new(Limits::DEFAULT),
    )
    .unwrap();
    assert!(output.state.levels.is_empty() && output.carry_on.is_none());
}

#[test]
fn nothing_is_stored_behind_the_last_number() {
    let name = Window::from_number(i64::MAX).name();
    let asset = asset().window(&name, &both("1"));
    assert_eq!(asset.last_window(), Some(i64::MAX));
    assert!(asset.nothing_waits());
}

#[test]
fn window_0_is_like_no_last_window() {
    let asset = asset().window("window_0_0", &both("1"));
    assert_eq!(asset.last_window(), None);
    asset.check_waiting("window_0_1", &both("1"));
    // The window -1 has data that waits for the window 1, as the last one stays 0.
    let asset = asset.window("window_0_-1", &both("2"));
    assert_eq!(asset.last_window(), None);
    let waiting = json!({
        "window_logger": json_of(both("2").as_bytes())["window_logger"],
        "older": {Q: {"": {"2": -1}, "x": {"2": -1}}},
    });
    asset.check_waiting("window_0_1", &waiting.to_string());
}

#[test]
fn data_without_a_last_window_waits_in_the_folder_of_the_window() {
    for (name, level) in [("window_1_2", Some(25.0)), ("window_1_3", None)] {
        let mut asset = asset();
        let file = both("1 2").into_bytes();
        asset.waiting.insert("window_1_2".to_owned(), file);
        assert_eq!(asset.window(name, &both("3")).level(), level, "{name}");
    }
}

#[test]
fn a_late_window_measures_the_age_from_the_last_one() {
    // The last window is 1213 and the late one 1205. The source 1 is from 1200 or from 1199.
    for (first, level) in [(1200, Some(25.0)), (1199, None)] {
        let mut asset = asset();
        asset.state = br#"{"version":1,"last_window":1213}"#.to_vec();
        let waiting = json!({
            "window_logger": json_of(both("1").as_bytes())["window_logger"],
            "older": {Q: {"": {"1": first}, "x": {"1": first}}},
        });
        let file = waiting.to_string().into_bytes();
        asset.waiting.insert("window_101_2".to_owned(), file);
        let asset = asset.window("window_100_5", &both("2 3"));
        assert_eq!(asset.level(), level, "{first}");
        assert_eq!(asset.last_window(), Some(1213));
    }
}

const NEVER: &str = "url#/.env";

fn never_asset() -> Asset {
    asset()
        .levels(&[(NEVER, &[("x", 100.0)]), ("url#/a", &[("x", 100.0)])])
        .learned(&[(NEVER, &["x"]), ("url#/a", &["x"])])
}

#[test]
fn never_learned_keys_leave_log_levels_and_set() {
    let of_key = |key| file(&[(key, &[("", "1 2 3"), ("x", "1 2 3")])]);
    let all = "1 2 3";
    // In the window, or in another window that does not have the key.
    for file in [of_key(NEVER), of_key("url#/a")] {
        let asset = never_asset().window("window_1_1", &file);
        assert_eq!(asset.level_of(NEVER, "x"), None);
        assert_eq!(asset.set_of(NEVER), None);
        assert!(asset.level_of("url#/a", "x").is_some());
        assert!(asset.set_of("url#/a").is_some());
        assert_eq!(asset.report.lowered, 0);
    }
    // It does not wait, and is not there if it has waited.
    let one: Keys<'_> = &[("body#/.env", &[("", "1"), ("x", "1")])];
    let mut asset = asset().window("window_1_1", &file(one));
    assert!(asset.nothing_waits());
    assert_eq!(asset.report, Report::default());
    let waited: Keys<'_> = &[("body#/.env", &[("", all), ("x", all)])];
    let name = "window_1_2".to_owned();
    asset.waiting.insert(name, file(waited).into_bytes());
    let asset = asset.window("window_1_2", &file(&[]));
    assert_eq!(asset.json()["confidence_levels"], json!([]));
    assert_eq!(asset.report.keys, 0);
}

#[test]
fn never_learned_keys_stay_if_they_are_benign_or_all_paths_are_learned() {
    let file = file(&[(NEVER, &[("", "1 2 3"), ("x", "1 2 3")])]);
    let benign = never_asset()
        .decided(&[("benign", "parameterName", "/.env")])
        .window("window_1_1", &file);
    assert_eq!(benign.level_of(NEVER, "x"), Some(150.0));
    assert!(benign.set_of(NEVER).is_some());
    let mut all = never_asset();
    all.learn_all_paths = true;
    let all = all.window("window_1_1", &file);
    assert_eq!(all.level_of(NEVER, "x"), Some(125.0));
    assert!(all.set_of(NEVER).is_some());
}

#[test]
fn endings_take_over_levels_but_not_the_set() {
    let asset = asset()
        .levels(&[
            ("url#/a.html.#base64", &[("w", 1.0)]),
            ("url#/a.html", &[("x", 20.0), ("z", 5.0)]),
            ("url#/a", &[("x", 40.0), ("y", 10.0)]),
            // No key without the ending, and one of which no level is known.
            ("url#/b.html", &[("x", 5.0)]),
            ("url#/c", &[("x", 5.0)]),
            ("url#/c.html", &[]),
        ])
        .learned(&[("url#/a", &["x"]), ("url#/a.html", &["z"])])
        .window("window_1_1", &file(&[]));
    let levels = |key: &str| ["w", "x", "y", "z"].map(|value| asset.level_of(key, value));
    assert_eq!(levels("url#/a"), [None, Some(40.0), Some(10.0), None]);
    let html = levels("url#/a.html");
    assert_eq!(html, [None, Some(40.0), Some(10.0), Some(5.0)]);
    let base64 = levels("url#/a.html.#base64");
    assert_eq!(base64, [Some(1.0), Some(40.0), Some(10.0), Some(5.0)]);
    assert_eq!(levels("url#/b.html"), [None, Some(5.0), None, None]);
    assert_eq!(levels("url#/c.html"), [None; 4]);
    assert_eq!(asset.set_of("url#/a.html"), Some(vec!["z".to_owned()]));
    assert_eq!(asset.set_of("url#/a.html.#base64"), None);
    // x, y in the second one, and x, y, z in the third one.
    assert_eq!(asset.report.raised, 5);
}

#[test]
fn trimmed_values_share_the_larger_level() {
    let after = |levels: &[(&str, f64)]| {
        let asset = asset()
            .levels(&[("k", levels)])
            .window("window_1_1", &file(&[]));
        [" a", "a", "a "].map(|value| asset.level_of("k", value))
    };
    let same = [Some(50.0), Some(50.0), None];
    assert_eq!(after(&[(" a", 50.0), ("a", 30.0)]), same);
    assert_eq!(after(&[("a", 30.0), (" a", 50.0)]), same);
    assert_eq!(after(&[(" a", 30.0), ("a", 50.0)]), same);
    assert_eq!(after(&[("a", 50.0), (" a", 30.0)]), same);
    let apart = [Some(50.0), None, Some(30.0)];
    assert_eq!(after(&[(" a", 50.0), ("a ", 30.0)]), apart);
    // White space is looked at after the endings.
    let asset = asset()
        .levels(&[("k", &[("a", 70.0)]), ("k.html", &[(" a", 20.0)])])
        .window("window_1_1", &file(&[]));
    assert_eq!(asset.level_of("k.html", " a"), Some(70.0));
}

#[test]
fn many_sources_raise_a_level_in_one_window() {
    let asset = asset().window("window_1_1", &both(&many(100)));
    let level = asset.level().unwrap();
    assert_eq!(level, 104.79516371446924);
    assert_eq!(level.to_bits(), 0x405a_32e3_f659_271f);
    assert_eq!(asset.set_of(Q), Some(vec!["x".to_owned()]));
}

#[test]
fn a_benign_key_never_falls_by_a_fifth() {
    let asset = asset()
        .x(75.0)
        .benign_q()
        .window("window_1_1", &q(&[("", "1 2 3"), ("y", "1")]));
    assert_eq!(asset.level(), Some(75.0));
    assert_eq!(asset.level_of(Q, "y"), Some(10.515495892857624));
    // A value without sources falls by twice the step.
    let asset = asset.window("window_1_2", &q(&[("", "1 2 3"), ("x", "")]));
    assert_eq!(asset.level(), Some(35.0));
}

#[test]
fn a_negative_level_counts_as_zero() {
    let asset = asset().x(-1680.0).window("window_1_1", &both("2 3 4"));
    assert_eq!(asset.level(), Some(25.0));
    // No level falls below 0.
    let mut asset = Asset::x(self::asset(), 30.0).scanners("1");
    for level in [10.0, 0.0, 0.0] {
        asset = asset.window("window_1_1", &q(&[("", "1 2 3 4"), ("x", "1")]));
        assert_eq!(asset.level(), Some(level));
    }
}

#[test]
fn a_benign_source_counts_as_the_least_sources() {
    let nobody: &[(&str, &str, &str)] = &[];
    let parameter: &[_] = &[("benign", "parameterName", "q")];
    let source = |source| ("benign", "source", source);
    let all: &[_] = &[source("1"), source("2"), source("3")];
    let one: &[_] = &[("benign", "Source", "1")];
    let rows = [
        ("1 2 3", "1 2 3", nobody, None),
        ("1 2 3", "1 2 3", parameter, Some(50.0)),
        ("1", "1", parameter, None),
        ("1 2 3", "1 2 3", all, Some(50.000000000000014)),
        ("1", "1", one, Some(25.0)),
        ("1 2", "1 2", one, Some(25.0)),
        ("1 2", "1", &[source("3")], None),
    ];
    for (sources, scanners, decisions, level) in rows {
        let asset = asset()
            .scanners(scanners)
            .decided(decisions)
            .window("window_1_1", &both(sources));
        assert_eq!(asset.level(), level, "{sources}, scanners {scanners}");
    }
    // One of the types counts as ten.
    let types = Asset::types()
        .decided(one)
        .window("window_1_1", &q(&[("unknown", "1"), ("x", "1")]));
    assert_eq!(types.level(), Some(25.0));
}

#[test]
fn a_benign_parameter_can_wait_for_scanners() {
    let mut asset = asset().benign_q().scanners("1 2 3");
    for source in ["1", "2", "3"] {
        assert_eq!(asset.level(), None);
        asset = asset.window(&format!("window_1_{source}"), &both(source));
    }
    assert_eq!(asset.level(), Some(50.0));
}

#[test]
fn a_decision_other_than_benign_changes_nothing() {
    let file = q(&[("", "1 2 3"), ("x", "1")]);
    for text in ["malicious", "Benign", "benign ", "exception", ""] {
        let asset = asset()
            .decided(&[(text, "parameterName", "q"), (text, "source", "1")])
            .window("window_1_1", &file);
        assert_eq!(asset.level(), Some(0.0), "{text}");
    }
}

#[test]
fn the_title_is_the_part_after_the_first_hash() {
    let rows = [
        ("url#/.env", "/.env"),
        ("body#a#b", "a#b"),
        ("alone", "alone"),
        ("url#", ""),
    ];
    for (key, title) in rows {
        for (decided, level) in [(title, 50.0), (key, 25.0)] {
            if key == title && level == 25.0 {
                continue;
            }
            let mut asset = asset().decided(&[("benign", "parameterName", decided)]);
            asset.learn_all_paths = true;
            let file = file(&[(key, &[("", "1 2 3"), ("x", "1 2 3")])]);
            let asset = asset.window("window_1_1", &file);
            assert_eq!(asset.level_of(key, "x"), Some(level), "{key} {decided}");
        }
    }
}

#[test]
fn a_state_is_read_with_joined_keys() {
    let file = r#"{"version":3,"last_window":-4,
        "confidence_set":[
            {"key":"k","value":{"first":["b","a"],"second":7}},
            {"key":"e","value":{"first":[]}},
            {"key":"k","value":{"first":["a","c"]}}],
        "confidence_levels":[
            {"key":"k","value":[{"key":"a","value":1},{"key":"b","value":2}]},
            {"key":"l","value":null},
            {"key":"k","value":[{"key":"a","value":0.5},{"key":" a ","value":0.25}]}]}"#;
    let state = parse::<StateFile>(file);
    assert!(!state.must_rebase());
    let state = state.state();
    assert_eq!(state.last_window, Some(Window::from_number(-4)));
    let expected = json!({"version": 1, "last_window": -4,
        "confidence_set": [
            {"key": "e", "value": {"first": [], "second": 0}},
            {"key": "k", "value": {"first": ["a", "b", "c"], "second": 0}}],
        "confidence_levels": [
            {"key": "k", "value": [
                {"key": " a ", "value": 0.25}, {"key": "a", "value": 0.5}, {"key": "b", "value": 2}]},
            {"key": "l", "value": []}]});
    let ours = json_of(&written(&state, Encoding::Plain));
    assert_eq!(canonical(&ours), canonical(&expected));

    for (file, rebase) in [
        ("{}", true),
        (r#"{"version":0}"#, true),
        (r#"{"version":1}"#, false),
        (r#"{"version":-1}"#, false),
    ] {
        assert_eq!(parse::<StateFile>(file).must_rebase(), rebase, "{file}");
    }
    let none = parse::<StateFile>(r#"{"last_window":0}"#).state();
    assert_eq!(none.last_window, None);
}

#[test]
fn empty_lists_of_a_state_are_left_out() {
    let mut asset = asset();
    asset.state = br#"{"version":1,
        "confidence_set":[{"key":"a","value":{"first":[]}},{"key":"b"},{"key":"c","value":{"first":[""]}},
            {"key":"d","value":{"first":["","x"]}}],
        "confidence_levels":[{"key":"a","value":[]},{"key":"b"}]}"#
        .to_vec();
    let asset = asset.window("window_1_1", &file(&[]));
    assert_eq!(asset.json()["confidence_levels"], json!([]));
    assert_eq!((asset.set_of("a"), asset.set_of("b")), (None, None));
    assert_eq!(asset.set_of("c"), Some(vec![]));
    assert_eq!(asset.set_of("d"), Some(vec!["x".to_owned()]));
    // The next window finds an empty list.
    let asset = asset.window("window_1_2", &file(&[]));
    assert_eq!(asset.set_of("c"), None);
}

#[test]
fn the_empty_value_of_a_type_is_learned_but_not_listed() {
    let ten = many(10);
    let types = Asset::types()
        .levels(&[(Q, &[("", 90.0)])])
        .window("window_1_1", &q(&[("unknown", &ten), ("", &ten)]));
    assert_eq!(types.level_of(Q, ""), Some(115.0));
    assert_eq!(types.set_of(Q), Some(vec![]));
    assert_eq!(types.report.learned, 0);
}

#[test]
fn the_files_of_a_window_are_joined() {
    let mut log = parse::<Log>(&q(&[("", "1 2"), ("x", "1"), ("y", "")]));
    log.merge(parse(&q(&[("", "3 2"), ("x", "3 2")])));
    log.merge(parse(&file(&[("k", &[])])));
    let expected = file(&[(Q, &[("", "1 2 3"), ("x", "1 2 3"), ("y", "")]), ("k", &[])]);
    let joined = json_of(&written(&log, Encoding::Plain));
    assert_eq!(canonical(&joined), canonical(&json_of(expected.as_bytes())));
    let mut asset = asset();
    asset.learn("window_1_1", log);
    assert_eq!(asset.level(), Some(25.0));
    assert_eq!(asset.level_of(Q, "y"), Some(0.0));
}

/// The rows of "More examples" in learning.md that no other test has.
#[test]
fn the_other_rows() {
    // Before, window, and what is there afterwards.
    let learned = asset().x(75.0).window("window_1_1", &both("1 2 3"));
    assert_eq!(learned.level(), Some(100.0));
    assert_eq!(learned.set_of(Q), Some(vec!["x".to_owned()]));

    let unseen = asset()
        .x(100.0)
        .learned(&[(Q, &["x"])])
        .window("window_1_1", &q(&[("", "1 2 3"), ("y", "1")]));
    assert_eq!(unseen.level(), Some(80.0));
    assert_eq!(unseen.level_of(Q, "y"), Some(0.0));
    assert_eq!(unseen.set_of(Q), Some(vec!["x".to_owned()]));

    let scanner = asset()
        .x(75.0)
        .scanners("1")
        .window("window_1_1", &q(&[("", "1 2 3")]));
    assert_eq!(scanner.level(), Some(75.0));

    let only_x = asset()
        .levels(&[(Q, &[("x", 75.0), ("y", 75.0)])])
        .window("window_1_1", &q(&[("x", "1 2 3")]));
    assert_eq!(only_x.level(), Some(75.0));
    assert_eq!(only_x.level_of(Q, "y"), Some(60.0));

    let waits = asset().window("window_1_1", &q(&[("", "1 2"), ("x", "1"), ("y", "")]));
    waits.check_waiting("window_1_2", &q(&[("", "1 2"), ("x", "1")]));

    let no_total = q(&[("x", "1"), ("y", "2")]);
    let asset = asset().window("window_1_1", &no_total);
    asset.check_waiting("window_1_2", &no_total);
}

/// Numbers that are always the same.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    fn shuffle<T>(&mut self, list: &mut [T]) {
        for n in (1..list.len()).rev() {
            list.swap(n, self.below(n + 1));
        }
    }
}

type Entry = (String, Vec<(String, Vec<String>)>);

const KEYS: [&str; 8] = [
    Q,
    "body#a#b",
    "url#/a",
    "url#/a.html",
    "url#/a.html.#base64",
    "url#/.env",
    "header#h",
    "k.#base64",
];
const VALUES: [&str; 7] = ["", "unknown", "x", " x", "x ", "y", "z"];

/// The files of a window, as lists.
fn random_files(random: &mut Random) -> Vec<Vec<Entry>> {
    let files = 1 + random.below(3);
    (0..files)
        .map(|_| {
            let keys = 1 + random.below(5);
            (0..keys)
                .map(|_| {
                    let values = (0..random.below(5)).map(|_| {
                        let sources =
                            (0..random.below(7)).map(|_| (random.below(12) + 1).to_string());
                        let sources = sources.collect();
                        (random.pick(&VALUES).to_owned(), sources)
                    });
                    let values = values.collect();
                    (random.pick(&KEYS).to_owned(), values)
                })
                .collect()
        })
        .collect()
}

fn log_of(files: &[Vec<Entry>], budget: &mut Budget) -> Log {
    let mut all = Log::default();
    for file in files {
        let keys = file.iter().map(|(key, values)| {
            let values = values
                .iter()
                .map(|(value, sources)| json!({"key": value, "value": sources}));
            json!({"key": key, "value": values.collect::<Vec<_>>()})
        });
        let file = json!({"window_logger": keys.collect::<Vec<_>>()}).to_string();
        all.merge(read(&mut file.as_bytes(), budget).unwrap().0);
    }
    all
}

fn shuffled(random: &mut Random, files: &[Vec<Entry>]) -> Vec<Vec<Entry>> {
    let mut files = files.to_vec();
    random.shuffle(&mut files);
    for file in &mut files {
        random.shuffle(file);
        for (_, values) in file {
            random.shuffle(values);
            for (_, sources) in values {
                random.shuffle(sources);
            }
        }
    }
    files
}

/// Key and value -> level.
fn levels(state: &State) -> BTreeMap<(String, String), f64> {
    let text = |id| state.texts.get(id).unwrap().to_owned();
    let levels = state.levels.iter().flat_map(|(key, values)| {
        let values = values.iter();
        values.map(move |(value, level)| ((text(*key), text(*value)), *level))
    });
    levels.collect()
}

/// Key and learned value.
fn learned(state: &State) -> BTreeSet<(String, String)> {
    let text = |id| state.texts.get(id).unwrap().to_owned();
    let set = state.set.iter().flat_map(|(key, values)| {
        let values = values.iter();
        values.map(move |value| (text(*key), text(*value)))
    });
    set.collect()
}

/// A key and a value for which the levels and the set only follow the windows.
fn is_plain((key, value): &(String, String)) -> bool {
    key != "url#/.env"
        && !key.ends_with(".html")
        && !key.ends_with(".#base64")
        && !value.is_empty()
        && value.trim() == value
}

/// The files that a window leaves behind.
type Files = (Vec<u8>, Option<(String, Vec<u8>)>);

fn files_of(output: &Output) -> Files {
    let waiting = output.carry_on.as_ref().map(|(window, data)| {
        let file = written(data, Encoding::Plain);
        (window.name(), file)
    });
    (written(&output.state, Encoding::Plain), waiting)
}

#[test]
fn random_windows_keep_the_rules() {
    let decisions = parse::<Decisions>(
        r#"{"decisions":[{"decision":"benign","eventType":"source","eventTitle":"7"},
            {"decision":"benign","eventType":"parameterName","eventTitle":"h"}]}"#,
    );
    let scanners = Suspects(["2", "5", "7"].map(str::to_owned).into());
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut stored, mut refused, mut sets) = (0, 0, 0);
    for sequence in 0..300 {
        let params = if sequence % 3 == 0 {
            &TYPES
        } else {
            &INDICATORS
        };
        let mut state = br#"{"version":1}"#.to_vec();
        let mut waiting: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut now = 1200;
        for _ in 0..8 {
            now += [1, 1, 1, 0, 2, 13, 14, -1, -3][random.below(9)];
            let window = Window::from_number(now);
            let name = if random.below(12) == 0 {
                "remote".to_owned()
            } else {
                window.name()
            };
            let files = random_files(&mut random);
            // Everything of a job with this memory.
            let run = |files: &[Vec<Entry>], memory_bytes: u64, name: &str| {
                let mut reading = Budget::new(Limits::DEFAULT);
                let log = log_of(files, &mut reading);
                let (file, _) = read::<StateFile>(&mut &*state, &mut reading).unwrap();
                let state = file.state();
                let carried = state.carried_in(Window::parse(name)).map(Window::name);
                let carried = carried.and_then(|name| waiting.get(&name));
                let carried = carried.map(|file| read(&mut &**file, &mut reading).unwrap().0);
                let mut budget = Budget::new(Limits {
                    memory_bytes,
                    ..Limits::DEFAULT
                });
                let input = Input {
                    window: name,
                    log,
                    carried,
                    state: state.clone(),
                    decisions: &decisions,
                    scanners: Some(&scanners),
                    params,
                    switches: &Switches::GO,
                    learn_all_paths: false,
                };
                (state, learn(input, &mut budget), budget.used())
            };
            let (before, output, used) = run(&files, Limits::DEFAULT.memory_bytes, &name);
            let output = output.ok().unwrap();
            let expected = files_of(&output);

            // The order changes nothing.
            let other = shuffled(&mut random, &files);
            let (_, again, _) = run(&other, Limits::DEFAULT.memory_bytes, &name);
            assert!(files_of(&again.ok().unwrap()) == expected);

            // Exactly the memory that is needed is enough, and with less there is an error.
            let (_, exact, _) = run(&files, used, &name);
            assert!(files_of(&exact.ok().unwrap()) == expected);
            for memory in [0, used / 2, used.saturating_sub(1)] {
                if memory < used {
                    let (_, less, _) = run(&files, memory, &name);
                    assert_eq!(less.err(), Some(LimitKind::Memory));
                    refused += 1;
                }
            }

            let (old, new) = (levels(&before), levels(&output.state));
            assert!(new.values().all(|level| *level >= 0.0));
            let (old_set, new_set) = (learned(&before), learned(&output.state));
            let mut plain = old_set.iter().filter(|name| is_plain(name));
            assert!(plain.all(|name| new_set.contains(name)));
            sets += new_set.len();
            assert!(output.report.raised + output.report.lowered <= new.len() as u64);

            // Nothing in the window: no level changes, except by endings and white space.
            let (_, quiet, _) = run(&[], Limits::DEFAULT.memory_bytes, "remote");
            let quiet = levels(&quiet.ok().unwrap().state);
            for (name, level) in old.iter().filter(|(name, _)| is_plain(name)) {
                assert_eq!(quiet.get(name), Some(level));
            }

            stored += usize::from(output.carry_on.is_some());
            state = expected.0;
            if let Some((window, file)) = expected.1 {
                waiting.insert(window, file);
            }
        }
    }
    // The random sequences have what they are for.
    assert!(
        stored > 1000 && refused > 1000 && sets > 100,
        "{stored} {refused} {sets}"
    );
}
