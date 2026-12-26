//! Files with the data for levels and trust in one.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::written;
use oas_learn_core::{Budget, Central, Encoding, INDICATORS, Limits, TYPES, ToFile, read};
use serde_json::{Value, json};

/// Key -> value -> sources.
type Plain = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

fn central(file: &str) -> Central {
    let mut budget = Budget::new(Limits::DEFAULT);
    read(&mut file.as_bytes(), &mut budget).unwrap().0
}

/// A file with these trusted sources and keys.
fn data(trusted: &str, logger: &Value) -> Central {
    let trusted: Vec<_> = trusted.split_whitespace().collect();
    let data = json!({"trustedSources": trusted, "logger": logger});
    central(&json!({"unifiedIndicators": data}).to_string())
}

fn text(value: &impl ToFile) -> String {
    String::from_utf8(written(value, Encoding::Plain)).unwrap()
}

/// The keys of a file with one list, one line for each value: `k: v: 1 2`.
fn lines(value: &impl ToFile) -> Vec<String> {
    let file: Value = serde_json::from_str(&text(value)).unwrap();
    let list = file.as_object().unwrap().values().next().unwrap();
    let mut lines = Vec::new();
    for key in list.as_array().unwrap() {
        let name = key["key"].as_str().unwrap();
        let values = key["value"].as_array().unwrap();
        if values.is_empty() {
            lines.push(format!("{name}: no values"));
        }
        for value in values {
            let sources = value["value"].as_array().unwrap().iter();
            let sources: Vec<_> = sources.map(|source| source.as_str().unwrap()).collect();
            let value = value["key"].as_str().unwrap();
            lines.push(format!("{name}: {value}: {}", sources.join(" ")));
        }
    }
    lines
}

/// The levels and the trust of the indicators, then those of the types.
fn four(central: &Central) -> [Vec<String>; 4] {
    [
        lines(&central.log(&INDICATORS)),
        lines(&central.trust(false)),
        lines(&central.log(&TYPES)),
        lines(&central.trust(true)),
    ]
}

#[test]
fn central_data_gives_all_four_logs() {
    let entry = json!({"totalSources": ["1", "2", "3"], "indicators": {"x": ["1", "2"]},
        "types": {"t": ["2"], "long_random_text": ["1"]}});
    let [indicators, trusted, types, trusted_types] = four(&data("1", &json!({"k": entry})));
    assert_eq!(indicators, ["k: : 1 2 3", "k: x: 1 2"]);
    assert_eq!(types, ["k: t: 2", "k: unknown: 1 2 3"]);
    assert_eq!(trusted, ["k: x: 1"]);
    assert_eq!(trusted_types, ["k: long_random_text: 1"]);

    // The total goes before a value of the same name, but only if it is not empty.
    let mut entry = json!({"totalSources": ["1", "2"], "indicators": {"": ["3"], "unknown": ["4"]},
        "types": {"unknown": ["3"], "": ["4"], "long_random_text": ["4"]}});
    let central = data("", &json!({"k": entry}));
    assert_eq!(
        lines(&central.log(&INDICATORS)),
        ["k: : 1 2", "k: unknown: 4"]
    );
    assert_eq!(lines(&central.log(&TYPES)), ["k: : 4", "k: unknown: 1 2"]);
    entry["totalSources"] = json!([]);
    let central = data("", &json!({"k": entry}));
    assert_eq!(
        lines(&central.log(&INDICATORS)),
        ["k: : 3", "k: unknown: 4"]
    );
    assert_eq!(lines(&central.log(&TYPES)), ["k: : 4", "k: unknown: 3"]);

    // A value without sources and a key without values stay in the logs for the levels.
    let entry = json!({"indicators": {"x": []}, "types": {"long_random_text": ["1"]}});
    let central = data("1", &json!({"k": entry}));
    let none: [&str; 0] = [];
    assert_eq!(lines(&central.log(&INDICATORS)), ["k: x: "]);
    assert_eq!(lines(&central.log(&TYPES)), ["k: no values"]);
    assert_eq!(lines(&central.trust(false)), none);
}

#[test]
fn central_trust_needs_a_trusted_source_in_the_total() {
    let logger = json!({
        "other total": {"totalSources": ["2"], "indicators": {"x": ["1"]}, "types": {"t": ["1"]}},
        "no total": {"indicators": {"x": ["1"]}, "types": {"t": ["1"]}},
        "only the total": {"totalSources": ["1"], "indicators": {"x": ["2"]}, "types": {}},
        "k": {"totalSources": ["1", "2"], "indicators": {"x": ["3", "2", "1"], "y": ["2"], "z": []},
            "types": {"t": ["3"], "u": ["2"]}},
    });
    let central = data("1 3", &logger);
    assert_eq!(lines(&central.trust(false)), ["k: x: 1 3"]);
    assert_eq!(lines(&central.trust(true)), ["k: t: 3"]);

    // Without trusted sources, or with others only, nothing is trusted.
    for trusted in ["", "4"] {
        let central = data(trusted, &logger);
        assert!(lines(&central.trust(false)).is_empty());
        assert!(lines(&central.trust(true)).is_empty());
    }
}

#[test]
fn empty_central_data_is_an_empty_log() {
    for file in [
        "{}",
        "null",
        r#"{"unifiedIndicators":null}"#,
        r#"{"unifiedIndicators":{}}"#,
    ] {
        let mut joined = Central::default();
        joined.merge(central(file));
        joined.merge(central(file));
        for central in [central(file), joined] {
            for lines in four(&central) {
                assert!(lines.is_empty(), "{file}");
            }
        }
    }
}

#[test]
fn central_files_are_joined() {
    let first = r#"{"unifiedIndicators":{"trustedSources":["1"],"logger":{
        "k":{"totalSources":["1","2"],"indicators":{"x":["2"]},"types":{"t":["1"]}},
        "no values":{}}}}"#;
    let second = r#"{"unifiedIndicators":{"trustedSources":["3","1"],"logger":{
        "j":{"totalSources":["3"],"indicators":{"x":["3"]}},
        "k":{"totalSources":["3","2"],"indicators":{"y":[],"x":["3","2"]},"types":{"t":["0"]}}}}}"#;
    let third = r#"{"unifiedIndicators":{"logger":{
        "k":{"totalSources":["0"],"indicators":{"y":["0"]},"types":{"u":["3"]}}}}}"#;
    let join = |files: &[&str]| {
        let mut all = Central::default();
        for file in files {
            all.merge(central(file));
        }
        all
    };

    let two = join(&[first, second]);
    assert_eq!(text(&two), text(&join(&[second, first])));
    let expected = [
        vec![
            "j: : 3",
            "j: x: 3",
            "k: : 1 2 3",
            "k: x: 2 3",
            "k: y: ",
            "no values: no values",
        ],
        vec!["j: x: 3", "k: x: 3"],
        vec![
            "j: unknown: 3",
            "k: t: 0 1",
            "k: unknown: 1 2 3",
            "no values: no values",
        ],
        vec!["k: t: 1"],
    ];
    assert_eq!(four(&two), expected);

    let three = join(&[first, second, third]);
    let expected = [
        vec![
            "j: : 3",
            "j: x: 3",
            "k: : 0 1 2 3",
            "k: x: 2 3",
            "k: y: 0",
            "no values: no values",
        ],
        vec!["j: x: 3", "k: x: 3"],
        vec![
            "j: unknown: 3",
            "k: t: 0 1",
            "k: u: 3",
            "k: unknown: 0 1 2 3",
            "no values: no values",
        ],
        vec!["k: t: 1", "k: u: 3"],
    ];
    assert_eq!(four(&three), expected);
    // Files without data are at each place once.
    for files in [
        ["{}", first, third, second],
        [second, "null", first, third],
        [second, third, "{}", first],
        [third, first, second, "null"],
        [third, second, r#"{"unifiedIndicators":{}}"#, first],
    ] {
        assert_eq!(text(&join(&files)), text(&three));
    }
}

/// Numbers that are the same in each run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005);
        self.0 = self.0.wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % end
    }

    fn some(&mut self, texts: &[&str]) -> BTreeSet<String> {
        let count = self.below(texts.len() + 1);
        let texts = (0..count).map(|_| texts[self.below(texts.len())].to_owned());
        texts.collect()
    }
}

/// What one or more files say, in maps of texts.
#[derive(Default)]
struct PlainCentral {
    trusted: BTreeSet<String>,
    total: BTreeMap<String, BTreeSet<String>>,
    indicators: Plain,
    types: Plain,
}

impl PlainCentral {
    fn log(&self, values: &Plain, null: &str, left_out: &str) -> Plain {
        let mut log = Plain::new();
        for (key, total) in &self.total {
            let mut values = values[key].clone();
            values.remove(left_out);
            if !total.is_empty() {
                values.insert(null.to_owned(), total.clone());
            }
            log.insert(key.clone(), values);
        }
        log
    }

    fn trust(&self, values: &Plain) -> Plain {
        let mut trust = Plain::new();
        for (key, total) in &self.total {
            if total.is_disjoint(&self.trusted) {
                continue;
            }
            for (value, sources) in &values[key] {
                for source in sources.intersection(&self.trusted) {
                    let values = trust.entry(key.clone()).or_default();
                    let sources = values.entry(value.clone()).or_default();
                    sources.insert(source.clone());
                }
            }
        }
        trust
    }
}

fn plain_lines(plain: &Plain) -> Vec<String> {
    let mut lines = Vec::new();
    for (key, values) in plain {
        if values.is_empty() {
            lines.push(format!("{key}: no values"));
        }
        for (value, sources) in values {
            let sources: Vec<_> = sources.iter().map(String::as_str).collect();
            lines.push(format!("{key}: {value}: {}", sources.join(" ")));
        }
    }
    lines
}

#[test]
fn a_plain_version_gives_the_same_logs() {
    const SOURCES: [&str; 5] = ["1", "k", "", "2", "unknown"];
    const KEYS: [&str; 4] = ["k", "", "unknown", "1"];
    const VALUES: [&str; 6] = ["x", "", "unknown", "long_random_text", "k", "1"];
    let mut numbers = Numbers(1);
    let mut trusted = 0;
    for _ in 0..5_000 {
        let mut ours = Central::default();
        let mut plain = PlainCentral::default();
        for _ in 0..numbers.below(4) {
            let trusted = numbers.some(&SOURCES);
            let mut logger = json!({});
            for key in numbers.some(&KEYS) {
                let total = numbers.some(&SOURCES);
                let mut entry = json!({"totalSources": total, "indicators": {}, "types": {}});
                plain.total.entry(key.clone()).or_default().extend(total);
                for (name, all) in [
                    ("indicators", &mut plain.indicators),
                    ("types", &mut plain.types),
                ] {
                    let known = all.entry(key.clone()).or_default();
                    for value in numbers.some(&VALUES) {
                        let sources = numbers.some(&SOURCES);
                        entry[name][&value] = json!(sources);
                        known.entry(value).or_default().extend(sources);
                    }
                }
                logger[&key] = entry;
            }
            let file = json!({"unifiedIndicators": {"trustedSources": trusted, "logger": logger}});
            plain.trusted.extend(trusted);
            ours.merge(central(&file.to_string()));
        }
        let expected = [
            plain_lines(&plain.log(&plain.indicators, "", "no such value")),
            plain_lines(&plain.trust(&plain.indicators)),
            plain_lines(&plain.log(&plain.types, "unknown", "long_random_text")),
            plain_lines(&plain.trust(&plain.types)),
        ];
        assert_eq!(four(&ours), expected);
        trusted += usize::from(!expected[1].is_empty());
    }
    assert!(trusted > 1_000, "{trusted}");
}
