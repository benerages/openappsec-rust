//! Steps, answers and files for the tests of this crate.
#![allow(dead_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_learn_core::{
    Budget, CarryOn, Central, Decisions, Encoding, FromFile, Limits, Monitor, ReadError,
    ScannerState, StateFile, ToFile, Trust, read, write,
};
use serde_json::{Map, Value, json};

/// The lines with one `id`. A line without an answer has no entry in `answers`.
pub struct Sequence {
    pub id: u64,
    /// The whole lines, in their order.
    pub steps: Vec<Value>,
    /// Step -> every answer that Go can give.
    pub answers: BTreeMap<u64, Vec<Value>>,
}

fn lines(path: &Path) -> Vec<Value> {
    let file = File::open(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let reader: Box<dyn Read> = if path.extension().is_some_and(|end| end == "gz") {
        Box::new(flate2::read::MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    BufReader::new(reader)
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

/// Reads steps and their answers, from `.jsonl` or `.jsonl.gz`.
pub fn sequences(steps: &Path, answers: &Path) -> Vec<Sequence> {
    let mut sequences: Vec<Sequence> = Vec::new();
    for line in lines(steps) {
        let id = line["id"].as_u64().unwrap();
        if sequences.last().is_none_or(|last| last.id != id) {
            sequences.push(Sequence {
                id,
                steps: Vec::new(),
                answers: BTreeMap::new(),
            });
        }
        sequences.last_mut().unwrap().steps.push(line);
    }
    let places: BTreeMap<u64, usize> = (0..).zip(&sequences).map(|(n, s)| (s.id, n)).collect();
    for line in lines(answers) {
        let place = places[&line["id"].as_u64().unwrap()];
        let step = line["step"].as_u64().unwrap();
        let answers = line["answers"].as_array().unwrap().clone();
        let before = sequences[place].answers.insert(step, answers);
        assert!(before.is_none(), "two lines with answers for step {step}");
    }
    sequences
}

/// Two values mean the same if these texts are equal: fields are sorted, numbers are compared bit by
/// bit, and lists have no order, except for `LastMonitors`.
pub fn canonical(value: &Value) -> String {
    fn put(value: &Value, ordered: bool) -> String {
        match value {
            Value::Object(fields) => {
                let mut fields: Vec<_> = fields.iter().collect();
                fields.sort_by_key(|(name, _)| *name);
                let fields: Vec<String> = fields
                    .into_iter()
                    .map(|(name, value)| {
                        format!("{}:{}", json!(name), put(value, name == "LastMonitors"))
                    })
                    .collect();
                format!("{{{}}}", fields.join(","))
            }
            Value::Array(parts) => {
                let mut parts: Vec<String> = parts.iter().map(|part| put(part, false)).collect();
                if !ordered {
                    parts.sort_unstable();
                }
                format!("[{}]", parts.join(","))
            }
            Value::Number(number) => format!("{:016x}", number.as_f64().unwrap().to_bits()),
            _ => value.to_string(),
        }
    }
    put(value, false)
}

/// The bytes of a file in a step: `text` or `base64`.
pub fn bytes(content: &Value) -> Vec<u8> {
    match (content.get("text"), content.get("base64")) {
        (Some(text), None) => text.as_str().unwrap().as_bytes().to_vec(),
        (None, Some(packed)) => STANDARD.decode(packed.as_str().unwrap()).unwrap(),
        _ => panic!("exactly one of text and base64 is needed"),
    }
}

pub fn written<T: ToFile>(value: &T, encoding: Encoding) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, encoding, &mut out).unwrap();
    out
}

/// Reads a file of a kind of docs/learnd/behaviour/steps.md and writes it again.
pub fn again(
    kind: &str,
    from: &mut dyn BufRead,
    budget: &mut Budget,
    encoding: Encoding,
) -> Result<(Vec<u8>, Encoding), ReadError> {
    fn both<T: FromFile + ToFile>(
        from: &mut dyn BufRead,
        budget: &mut Budget,
        encoding: Encoding,
    ) -> Result<(Vec<u8>, Encoding), ReadError> {
        read::<T>(from, budget).map(|(value, found)| (written(&value, encoding), found))
    }
    let both = match kind {
        "window" => both::<CarryOn>,
        "state" => both::<StateFile>,
        "trust" => both::<Trust>,
        "monitor" => both::<Monitor>,
        "scanners" => both::<ScannerState>,
        "central" => both::<Central>,
        "decisions" => both::<Decisions>,
        _ => panic!("unknown kind {kind}"),
    };
    both(from, budget, encoding)
}

/// How often a value of Go has something that our types do not keep, by its place.
pub type Places = BTreeMap<&'static str, usize>;

/// What our types write for a value that Go writes. Only the places where they keep less are changed.
pub fn kept(kind: &str, value: &Value) -> (Value, Places) {
    let mut places = Places::new();
    let count = &mut places;
    let value = match kind {
        "window" => {
            let mut fields = Map::new();
            let groups = groups(&value["window_logger"], count);
            fields.insert("window_logger".into(), groups);
            if let Some(older) = value.get("older") {
                let older = entries(older, count, |values, count| {
                    entries(values, count, |sources, count| {
                        entries(sources, count, |number, _| number.clone())
                    })
                });
                fields.insert("older".into(), older);
            }
            Value::Object(fields)
        }
        "trust" => json!({"logger": groups(&value["logger"], count)}),
        "monitor" => json!({"Monitor": groups(&value["Monitor"], count)}),
        "scanners" => {
            let windows = list(&value["LastMonitors"], count);
            let windows = windows.iter().map(|window| {
                json!({"Monitor": entries(&window["Monitor"], count, |keys, count| {
                    entries(keys, count, |indicators, count| {
                        entries(indicators, count, |seen, count| {
                            if seen != &json!(true) {
                                add(count, "false indicator");
                            }
                            json!(true)
                        })
                    })
                })})
            });
            json!({"LastMonitors": windows.collect::<Vec<_>>()})
        }
        "central" => {
            let data = &value["unifiedIndicators"];
            if data.is_null() {
                add(count, "no unifiedIndicators");
            }
            let logger = match data.get("logger") {
                None => json!({}),
                Some(logger) => entries(logger, count, |entry, count| {
                    let indicators = entries(&entry["indicators"], count, texts);
                    let types = entries(&entry["types"], count, texts);
                    let total = texts(&entry["totalSources"], count);
                    json!({"totalSources": total, "indicators": indicators, "types": types})
                }),
            };
            let trusted = match data.get("trustedSources") {
                None => json!([]),
                Some(trusted) => texts(trusted, count),
            };
            json!({"unifiedIndicators": {"trustedSources": trusted, "logger": logger}})
        }
        "decisions" => {
            let decisions = list(&value["decisions"], count).into_iter();
            let decisions = decisions.map(|mut decision| {
                if decision["decision"] != "benign" && decision["decision"] != "" {
                    add(count, "other decision");
                    decision["decision"] = json!("");
                }
                decision
            });
            json!({"decisions": decisions.collect::<Vec<_>>()})
        }
        _ => value.clone(),
    };
    (value, places)
}

/// Counts how what we have read compares with what Go has read.
#[derive(Default)]
pub struct Reading {
    pub equal: usize,
    /// Equal but for what our types do not keep. The places say how often.
    pub listed: usize,
    pub damaged: usize,
    pub places: Places,
    pub unexplained: Vec<String>,
}

impl Reading {
    /// Compares the value that Go writes for a file with the one that we write.
    pub fn compare(&mut self, name: &str, kind: &str, go: &Value, ours: &Value) {
        if canonical(go) == canonical(ours) {
            self.equal += 1;
            return;
        }
        let (expected, found) = kept(kind, go);
        if canonical(&expected) != canonical(ours) {
            self.unexplained.push(format!("{name}: {go} but {ours}"));
            return;
        }
        self.listed += 1;
        for (place, count) in found {
            *self.places.entry(place).or_default() += count;
        }
    }

    /// Reads and writes the files of all `read` steps, and compares with the answers.
    pub fn steps(&mut self, sequence: &Sequence) {
        for line in &sequence.steps {
            let Some(step) = line.get("read") else {
                continue;
            };
            let name = format!("sequence {} step {}", sequence.id, line["step"]);
            let kind = step["kind"].as_str().unwrap();
            let answers = &sequence.answers[&line["step"].as_u64().unwrap()];
            assert_eq!(answers.len(), 1, "{name}");
            let answer = &answers[0];
            let mut budget = Budget::new(Limits::DEFAULT);
            let result = again(kind, &mut &*bytes(step), &mut budget, Encoding::Plain);
            if answer["error"] != "" {
                assert_eq!(result.err(), Some(ReadError::Damaged), "{name}");
                self.damaged += 1;
                continue;
            }
            let (file, encoding) = result.unwrap_or_else(|error| panic!("{name}: {error}"));
            let expected = match answer["encoding"].as_str().unwrap() {
                "plain" => Encoding::Plain,
                _ => Encoding::Gzip,
            };
            assert_eq!(encoding, expected, "{name}");
            let ours = serde_json::from_slice(&file).unwrap();
            self.compare(&name, kind, &answer["value"], &ours);
        }
    }
}

fn add(places: &mut Places, place: &'static str) {
    *places.entry(place).or_default() += 1;
}

fn list(value: &Value, places: &mut Places) -> Vec<Value> {
    if value.is_null() {
        add(places, "null for an empty list");
        return Vec::new();
    }
    value.as_array().unwrap().clone()
}

fn entries(
    value: &Value,
    places: &mut Places,
    mut change: impl FnMut(&Value, &mut Places) -> Value,
) -> Value {
    if value.is_null() {
        add(places, "null for an empty map");
        return json!({});
    }
    let entries = value.as_object().unwrap().iter();
    Value::Object(
        entries
            .map(|(name, value)| (name.clone(), change(value, places)))
            .collect(),
    )
}

/// Each text once.
fn texts(value: &Value, places: &mut Places) -> Value {
    let mut texts = list(value, places);
    texts.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let before = texts.len();
    texts.dedup();
    if texts.len() < before {
        add(places, "repeated text");
    }
    json!(texts)
}

/// The entries of a key are joined, and those of a value too.
fn groups(value: &Value, places: &mut Places) -> Value {
    let mut keys: BTreeMap<String, BTreeMap<String, Vec<Value>>> = BTreeMap::new();
    for key in list(value, places) {
        let name = key["key"].as_str().unwrap().to_owned();
        if keys.contains_key(&name) {
            add(places, "repeated key");
        }
        let values = keys.entry(name).or_default();
        for value in list(&key["value"], places) {
            let name = value["key"].as_str().unwrap().to_owned();
            if values.contains_key(&name) {
                add(places, "repeated value");
            }
            let sources = list(&value["value"], places);
            values.entry(name).or_default().extend(sources);
        }
    }
    let keys = keys.into_iter().map(|(key, values)| {
        let values = values
            .into_iter()
            .map(|(value, sources)| json!({"key": value, "value": texts(&json!(sources), places)}));
        json!({"key": key, "value": values.collect::<Vec<_>>()})
    });
    Value::Array(keys.collect())
}
