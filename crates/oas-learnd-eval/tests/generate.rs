//! What `generate` gives: the same bytes for the same seed, each kind of step, and nothing of what
//! docs/learnd/behaviour/steps.md excludes. The kinds are found in the steps themselves.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use oas_learn_core::never_learned;
use oas_learnd_eval::generate::{
    Action, Content, Fault, FaultKind, On, Options, Step, Steps, generate,
};
use serde_json::Value;

const LEARNERS: [&str; 4] = [
    "Indicators/Confidence",
    "Type/Confidence",
    "Indicators/Trust",
    "Type/Trust",
];

fn bytes(seed: u64, sequences: u64, faults: bool, playable: bool) -> Vec<u8> {
    let options = Options {
        seed,
        sequences,
        faults,
        playable,
    };
    let mut out = Vec::new();
    generate(&options, &mut out).unwrap();
    out
}

fn sequences(seed: u64, count: u64, faults: bool, playable: bool) -> Vec<Vec<Step>> {
    let all = Steps::new(&bytes(seed, count, faults, playable)[..]).collect();
    let all: Vec<Vec<Step>> = Result::unwrap(all);
    assert_eq!(all.len() as u64, count);
    all
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |sum, byte| {
        (sum ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn content(content: &Content) -> Vec<u8> {
    match content {
        Content::Text(text) => text.clone().into_bytes(),
        Content::Bytes(bytes) => bytes.clone(),
    }
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x1f\x8b")
}

/// The JSON value of a file, or `None` if it is damaged.
fn parse(bytes: &[u8]) -> Option<Value> {
    let mut plain = Vec::new();
    if is_gzip(bytes) {
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut plain)
            .ok()?;
    } else {
        plain = bytes.to_vec();
    }
    let value: Value = serde_json::from_str(&String::from_utf8_lossy(&plain)).ok()?;
    // a known field with a number in place of a list or an object
    let wrong = value["logger"].is_number();
    (!value.is_array() && !wrong).then_some(value)
}

/// The number of a window, by the rules of learning.md.
fn number(window: &str) -> Option<i64> {
    let parts: Vec<_> = window.split('_').collect();
    let [_, day, n] = parts[..] else { return None };
    day.parse::<i64>()
        .ok()?
        .checked_mul(12)?
        .checked_add(n.parse().ok()?)
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value[name].as_array().map_or(&[], Vec::as_slice)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// Key, value and sources of a window, of data that waits, or of trusted sources.
fn groups(file: &Value) -> Vec<(String, String, Vec<String>)> {
    let mut all = Vec::new();
    for key in list(file, "window_logger")
        .iter()
        .chain(list(file, "logger"))
    {
        for value in list(key, "value") {
            let sources = list(value, "value").iter().map(|s| text(s).to_owned());
            all.push((
                text(&key["key"]).to_owned(),
                text(&value["key"]).to_owned(),
                sources.collect(),
            ));
        }
    }
    if let Some(logger) = file["unifiedIndicators"]["logger"].as_object() {
        for (key, entry) in logger {
            let sources = |list: &Value| -> Vec<String> {
                let list = list.as_array().map_or(&[][..], Vec::as_slice);
                list.iter().map(|s| text(s).to_owned()).collect()
            };
            all.push((key.clone(), String::new(), sources(&entry["totalSources"])));
            for kind in ["indicators", "types"] {
                for (value, list) in entry[kind].as_object().into_iter().flatten() {
                    all.push((key.clone(), value.clone(), sources(list)));
                }
            }
        }
    }
    all
}

/// Keys of a file, also those without values.
fn keys(file: &Value) -> Vec<String> {
    let lists = [
        "window_logger",
        "logger",
        "confidence_set",
        "confidence_levels",
    ];
    let mut keys: Vec<String> = lists
        .iter()
        .flat_map(|name| list(file, name))
        .map(|entry| text(&entry["key"]).to_owned())
        .collect();
    let central = file["unifiedIndicators"]["logger"].as_object();
    keys.extend(central.into_iter().flatten().map(|(key, _)| key.clone()));
    keys
}

/// Key, value and level of a state.
fn levels(file: &Value) -> Vec<(String, String, f64)> {
    let mut all = Vec::new();
    for key in list(file, "confidence_levels") {
        for value in list(key, "value") {
            all.push((
                text(&key["key"]).to_owned(),
                text(&value["key"]).to_owned(),
                value["value"].as_f64().unwrap_or(0.0),
            ));
        }
    }
    all
}

/// The values of each key of a file in their order.
fn values(file: &Value) -> Vec<(String, Vec<String>)> {
    let mut all = Vec::new();
    for name in ["window_logger", "logger", "confidence_levels"] {
        for key in list(file, name) {
            let values = list(key, "value")
                .iter()
                .map(|v| text(&v["key"]).to_owned());
            all.push((text(&key["key"]).to_owned(), values.collect()));
        }
    }
    for key in list(file, "confidence_set") {
        let values = list(&key["value"], "first")
            .iter()
            .map(|v| text(v).to_owned());
        all.push((text(&key["key"]).to_owned(), values.collect()));
    }
    let central = file["unifiedIndicators"]["logger"].as_object();
    for (key, entry) in central.into_iter().flatten() {
        for kind in ["indicators", "types"] {
            let values = entry[kind].as_object().into_iter().flatten();
            all.push((
                key.clone(),
                values.map(|(value, _)| value.clone()).collect(),
            ));
        }
    }
    all
}

fn is_state(path: &str) -> bool {
    path.ends_with("/remote/confidence.data") || path.ends_with("/processed/confidence.data")
}

fn is_benign(decisions: Option<&Value>, kind: &str, title: &str) -> bool {
    decisions.is_some_and(|file| {
        list(file, "decisions").iter().any(|d| {
            text(&d["decision"]) == "benign"
                && text(&d["eventType"]).eq_ignore_ascii_case(kind)
                && text(&d["eventTitle"]) == title
        })
    })
}

/// The files of a sequence, as they are put.
fn files(sequence: &[Step]) -> Vec<(&str, Vec<u8>)> {
    let files = sequence.iter().filter_map(|step| match &step.action {
        Action::Put(put) => Some((put.path.as_str(), content(&put.content))),
        _ => None,
    });
    files.collect()
}

fn syncs(sequence: &[Step]) -> usize {
    let is_sync = |step: &&Step| matches!(step.action, Action::Sync(_));
    sequence.iter().filter(is_sync).count()
}

fn faults(sequence: &[Step]) -> Vec<&Fault> {
    let faults = sequence.iter().filter_map(|step| match &step.action {
        Action::Fault(fault) => Some(fault),
        _ => None,
    });
    faults.collect()
}

fn runs(sequence: &[Step]) -> u32 {
    match &sequence[0].action {
        Action::Start(start) => start.runs.unwrap_or(8),
        _ => 8,
    }
}

fn has_central(sequence: &[Step]) -> bool {
    sequence
        .iter()
        .any(|step| matches!(&step.action, Action::Sync(sync) if sync.kind == "CentralizedData"))
}

/// All values with white space at an end of which the trimmed form is there too, with the key.
fn space_groups(sequence: &[Step]) -> BTreeSet<(String, String)> {
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, bytes) in files(sequence) {
        for (key, values) in parse(&bytes).iter().flat_map(values) {
            all.entry(key).or_default().extend(values);
        }
    }
    let mut found = BTreeSet::new();
    for (key, values) in &all {
        for value in values {
            if value.trim() != value && values.contains(value.trim()) {
                found.insert((key.clone(), value.trim().to_owned()));
            }
        }
    }
    found
}

fn without_ending(key: &str) -> Option<&str> {
    key.strip_suffix(".html")
        .or_else(|| key.strip_suffix(".#base64"))
}

/// The keys without endings of all keys with two endings.
fn ending_groups(sequence: &[Step]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (_, bytes) in files(sequence) {
        for key in parse(&bytes).iter().flat_map(keys) {
            if let Some(key) = without_ending(&key).and_then(without_ending) {
                found.insert(key.to_owned());
            }
        }
    }
    found
}

/// What the sequence has of the list "What `generate` mixes" in steps.md.
#[allow(clippy::too_many_lines, clippy::float_cmp)]
fn kinds(sequence: &[Step]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut have = |kind: &str| {
        found.insert(kind.to_owned());
    };
    let mut store: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    let mut pending: Vec<&Fault> = Vec::new();
    let mut clock = 0;
    let mut locks: BTreeMap<String, u64> = BTreeMap::new();
    let mut before: BTreeMap<String, i64> = BTreeMap::new();
    let mut benign: Vec<bool> = Vec::new();
    let mut scanners: BTreeMap<String, usize> = BTreeMap::new();
    let mut agents_in_order: Vec<&str> = Vec::new();
    let mut first = true;

    for step in sequence {
        match &step.action {
            Action::Start(start) => {
                if start.learn_all_paths {
                    have("learn_all_paths");
                }
            }
            Action::Wait(wait) => clock += wait.seconds,
            Action::Delete(delete) => {
                store.remove(delete.path.as_str());
                have("delete");
            }
            Action::Fault(fault) => pending.push(fault),
            Action::Never(_) => have("step never"),
            Action::Ln(_) => have("step ln"),
            Action::LnSum(_) => have("step ln_sum"),
            Action::Read(read) => {
                have("step read");
                have(&format!("read {}", read.kind.name()));
                if parse(&content(&read.content)).is_none() {
                    have("read damaged");
                }
            }
            Action::Put(put) => {
                let bytes = content(&put.content);
                if std::str::from_utf8(&bytes).is_err() && !is_gzip(&bytes) {
                    have("bytes that are no text");
                }
                let Some(file) = parse(&bytes) else {
                    let kind = match put.path.as_str() {
                        path if path.contains("/tuning/") => "decisions",
                        path if path.contains("ScannersDetector/remote") => "scanners",
                        path if path.contains("ScannersDetector") => "monitor",
                        path if path.contains("CentralizedData") => "central",
                        path if path.contains("Trust") => "trust",
                        path if is_state(path) => "state",
                        _ => "window",
                    };
                    have(&format!("damaged {kind}"));
                    store.insert(&put.path, bytes);
                    continue;
                };
                for (key, value, level) in levels(&file) {
                    if (99.0..100.0).contains(&level) || (74.9..75.0).contains(&level) {
                        have("level just below 100");
                    }
                    if (100.0..101.0).contains(&level) || level == 75.0 {
                        have("level just above 100");
                    }
                    if !key.is_ascii() || !value.is_ascii() {
                        have("Unicode");
                    }
                }
                for (key, value, sources) in groups(&file) {
                    if sources.is_empty() {
                        have("value without sources");
                    }
                    if !key.is_ascii() || !value.is_ascii() {
                        have("Unicode");
                    }
                    if key.contains(' ') || value.contains(' ') {
                        have("spaces");
                    }
                }
                for entry in list(&file, "window_logger") {
                    if list(entry, "value").is_empty() {
                        have("key without values");
                    }
                }
                for key in keys(&file) {
                    if key.ends_with(".html") {
                        have("key with .html");
                    }
                    if key.ends_with(".#base64") {
                        have("key with .#base64");
                    }
                    if key.starts_with("url#/.") || key.starts_with("body#/.") {
                        have("never learned path");
                    }
                }
                if put.path.ends_with("/tuning/decisions.data") {
                    let mut some = false;
                    for d in list(&file, "decisions") {
                        let kind = text(&d["eventType"]);
                        if text(&d["decision"]) == "benign" {
                            some = true;
                            have(&format!("decision {kind}"));
                        } else {
                            have("decision that is not benign");
                        }
                    }
                    benign.push(some);
                }
                if put.path.contains("CentralizedData") {
                    match &file {
                        Value::Object(all) if all.is_empty() => have("central {}"),
                        file if file.get("unifiedIndicators").is_some_and(Value::is_null) => {
                            have("central null");
                        }
                        _ => {}
                    }
                }
                store.insert(&put.path, bytes);
            }
            Action::Sync(sync) => {
                let asset = sync.asset.replace("%2F", "/");
                for special in ["%2F", "/", "+", "#", "&"] {
                    if sync.asset.contains(special) {
                        have(&format!("asset with {special}"));
                    }
                }
                let base = format!("{}/{asset}", sync.tenant);
                let folder = format!("{base}/{}/{}/", sync.kind, sync.window);
                let decisions = store
                    .get(format!("{base}/tuning/decisions.data").as_str())
                    .and_then(|bytes| parse(bytes));

                // the state
                if LEARNERS.contains(&sync.kind.as_str()) {
                    have(&format!("type {}", sync.kind));
                    let name = if sync.kind.ends_with("Trust") {
                        "data.data"
                    } else {
                        "confidence.data"
                    };
                    let state = store.get(format!("{base}/{}/remote/{name}", sync.kind).as_str());
                    let agent =
                        store.get(format!("{base}/{}/processed/{name}", sync.kind).as_str());
                    let value = state.and_then(|bytes| parse(bytes));
                    if !before.contains_key(&sync.kind) {
                        match (state, agent.and_then(|bytes| parse(bytes))) {
                            (None, None) => have("no state"),
                            (None, Some(agent)) if sync.kind.ends_with("Confidence") => {
                                if agent.get("version").is_none() {
                                    have("state of the agent");
                                }
                                if list(&agent, "confidence_set")
                                    .iter()
                                    .any(|e| e["value"]["second"].as_i64().unwrap_or(0) != 0)
                                {
                                    have("state with second");
                                }
                                if keys(&agent).iter().any(|k| k.contains("#/.")) {
                                    have("state with never learned keys");
                                }
                            }
                            _ => {}
                        }
                        if let Some(value) = &value
                            && sync.kind.ends_with("Confidence")
                        {
                            let version = value["version"].as_i64().unwrap_or(0);
                            have(&format!("state with version {version}"));
                            if value["last_window"].as_i64().unwrap_or(0) == 0 {
                                have("state without last_window");
                            }
                        }
                        let plain = |(path, bytes): (&&str, &Vec<u8>)| {
                            path.starts_with(&folder) && !is_gzip(bytes)
                        };
                        if state.is_some_and(|bytes| is_gzip(bytes))
                            && store.iter().any(plain)
                            && !store
                                .iter()
                                .any(|(p, b)| p.starts_with(&folder) && is_gzip(b))
                        {
                            have("gzip state, plain window");
                        }
                    }
                    before.entry(sync.kind.clone()).or_insert(i64::MIN);
                } else {
                    match sync.kind.as_str() {
                        "CentralizedData" => {
                            have("type CentralizedData");
                            if first && !store.keys().any(|path| path.contains("/remote/")) {
                                have("central without states");
                            }
                        }
                        "ScannersDetector" => have("type ScannersDetector"),
                        _ => have("unknown type"),
                    }
                }
                first = false;

                // the window
                let lock = format!("{} {}", sync.kind, sync.window);
                match locks.get(&lock) {
                    Some(since) if clock - since < 300 => have("window again while locked"),
                    Some(_) => have("window again after the lock"),
                    None => {}
                }
                let locked = locks.get(&lock).is_some_and(|since| clock - since < 300);
                if !locked {
                    locks.insert(lock, clock);
                }
                match sync.window.as_str() {
                    "remote"
                    | "window_1"
                    | "window_x_1"
                    | "window_9223372036854775807_1"
                    | "abc_1_2" => have(&format!("window {}", sync.window)),
                    _ => {}
                }
                if let Some(now) = number(&sync.window)
                    && let Some(last) = before.insert(sync.kind.clone(), now)
                    && last != i64::MIN
                {
                    match now - last {
                        1 => {
                            have("gap 1");
                            if last % 12 == 11 {
                                have("over midnight");
                            }
                        }
                        gap @ 2..=14 => have(&format!("gap {gap}")),
                        0 | 15.. => {}
                        ..0 => have("late window"),
                    }
                }

                // the files
                let gone = |path: &str| {
                    pending
                        .iter()
                        .any(|f| f.on == On::Get && f.kind == FaultKind::Missing && f.path == path)
                };
                let window: Vec<(&str, &Vec<u8>)> = store
                    .iter()
                    .filter(|(path, _)| {
                        path.starts_with(&folder) && !path.ends_with("/msrv/carry-on.data")
                    })
                    .map(|(path, bytes)| (*path, bytes))
                    .collect();
                if sync.kind != "ScannersDetector" {
                    if window.is_empty() {
                        have("no file");
                    } else {
                        if window.iter().all(|(path, _)| gone(path)) {
                            have("all files gone");
                        } else if window.iter().any(|(path, _)| gone(path)) {
                            have("a file gone after the list");
                        }
                        // the window `remote` has the state too, which is of no agent
                        let agents: BTreeSet<&str> = window
                            .iter()
                            .map(|(path, _)| path.rsplit_once('/').unwrap().0)
                            .filter(|agent| agent.contains("/agent-"))
                            .collect();
                        assert!(agents.len() <= 6 || asset.contains('&'), "too many agents");
                        have(&format!("agents {}", agents.len()));
                        if window.iter().any(|(path, _)| path.ends_with("data.data1")) {
                            have("several parts");
                        }
                        let gzip = window.iter().filter(|(_, bytes)| is_gzip(bytes)).count();
                        if gzip > 0 && gzip < window.len() {
                            have("plain and gzip mixed");
                        }
                        let order: Vec<&&str> = agents_in_order
                            .iter()
                            .filter(|path| path.starts_with(&folder))
                            .collect();
                        if !order.is_sorted() {
                            have("files in another order");
                        }
                    }
                }

                // the sources
                let mut union: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
                for (_, bytes) in &window {
                    for (key, value, sources) in parse(bytes).iter().flat_map(groups) {
                        union.entry((key, value)).or_default().extend(sources);
                    }
                }
                for ((key, value), sources) in &union {
                    let count = sources.len();
                    if [0, 1, 2, 3, 4, 9, 10, 11].contains(&count) {
                        have(&format!("sources {count}"));
                    }
                    if (90..=100).contains(&count) {
                        have("up to 100 sources");
                    }
                    let null = if sync.kind == "Type/Confidence" {
                        "unknown"
                    } else {
                        ""
                    };
                    let total = union.get(&(key.clone(), null.to_owned()));
                    let total = total.map_or(0, BTreeSet::len);
                    if value != null && total > 0 {
                        for near in [0.25, 0.8] {
                            let ratio = count as f64 / total as f64;
                            if ratio == near {
                                have(&format!("ratio {near}"));
                            } else if (ratio - near).abs() <= 0.05 {
                                let side = if ratio < near { "below" } else { "above" };
                                have(&format!("ratio just {side} {near}"));
                            }
                        }
                    }
                }

                // the scanners
                if sync.kind == "Indicators/Confidence" && !locked {
                    for since in scanners.values_mut() {
                        *since += 1;
                        if *since > 5 {
                            have("scanner forgotten");
                        }
                    }
                    let folder = format!("{base}/ScannersDetector/{}/", sync.window);
                    for fault in &pending {
                        let state = format!("{base}/ScannersDetector/remote/state.data");
                        if fault.on == On::Get && fault.kind == FaultKind::Error {
                            if fault.path == state {
                                have("state of the scanners cannot be read");
                            } else if fault.path.starts_with(&folder)
                                && store.contains_key(fault.path.as_str())
                            {
                                have("window of the scanners cannot be read");
                            }
                        }
                    }
                    let monitors = store.iter().filter(|(path, _)| path.starts_with(&folder));
                    for (_, bytes) in monitors {
                        for source in parse(bytes).iter().flat_map(|f| list(f, "monitor")) {
                            let mut same: BTreeMap<BTreeSet<&str>, usize> = BTreeMap::new();
                            for key in list(source, "value") {
                                let set = list(key, "value").iter().map(text).collect();
                                *same.entry(set).or_default() += 1;
                            }
                            if same.values().any(|n| *n >= 3) {
                                have("scanner");
                                let name = text(&source["key"]);
                                scanners.insert(name.to_owned(), 0);
                                if is_benign(decisions.as_ref(), "source", name) {
                                    have("benign scanner");
                                }
                            }
                        }
                    }
                }
                for fault in pending.drain(..) {
                    match fault.on {
                        On::Put => have("failed write"),
                        On::List => have("failed list"),
                        On::Get => {}
                    }
                }
            }
        }
        if let Action::Put(put) = &step.action {
            agents_in_order.retain(|path| *path != put.path);
            agents_in_order.push(&put.path);
        }
    }
    if benign.windows(2).any(|pair| pair == [false, true])
        && benign.windows(2).any(|pair| pair == [true, false])
    {
        have("decisions that come and go");
    }
    for group in space_groups(sequence) {
        have("white space group");
        for (_, bytes) in files(sequence) {
            for (key, values) in parse(&bytes).iter().flat_map(|file| {
                let all = values(file);
                all.into_iter()
                    .filter(|_| file.get("confidence_levels").is_some())
            }) {
                let trimmed = values.iter().position(|v| *v == group.1);
                let spaced = values
                    .iter()
                    .position(|v| *v != group.1 && v.trim() == group.1);
                if let (true, Some(trimmed), Some(spaced)) = (key == group.0, trimmed, spaced) {
                    have(if spaced < trimmed {
                        "state with white space first"
                    } else {
                        "state with white space last"
                    });
                }
            }
        }
    }
    if !ending_groups(sequence).is_empty() {
        have("two endings");
    }
    found
}

fn count(sequences: &[Vec<Step>]) -> BTreeMap<String, usize> {
    let mut all = BTreeMap::new();
    for kind in sequences.iter().flat_map(|sequence| kinds(sequence)) {
        *all.entry(kind).or_default() += 1;
    }
    all
}

fn assert_each(found: &BTreeMap<String, usize>, kinds: &[&str], least: usize) {
    let rare: Vec<_> = kinds
        .iter()
        .map(|kind| (kind, found.get(*kind).copied().unwrap_or(0)))
        .filter(|(_, count)| *count < least)
        .collect();
    assert!(rare.is_empty(), "less than {least} times: {rare:?}");
}

const PLAYABLE_KINDS: &[&str] = &[
    "gap 1",
    "gap 2",
    "gap 3",
    "gap 4",
    "gap 5",
    "gap 6",
    "gap 7",
    "gap 8",
    "gap 9",
    "gap 10",
    "gap 11",
    "gap 12",
    "gap 13",
    "gap 14",
    "late window",
    "over midnight",
    "window again while locked",
    "window remote",
    "window window_1",
    "window window_x_1",
    "window window_9223372036854775807_1",
    "window abc_1_2",
    "agents 1",
    "agents 2",
    "agents 3",
    "agents 4",
    "agents 5",
    "agents 6",
    "several parts",
    "files in another order",
    "plain and gzip mixed",
    "no file",
    "sources 0",
    "sources 1",
    "sources 2",
    "sources 3",
    "sources 4",
    "sources 9",
    "sources 10",
    "sources 11",
    "up to 100 sources",
    "ratio 0.25",
    "ratio just below 0.25",
    "ratio just above 0.25",
    "ratio 0.8",
    "ratio just below 0.8",
    "ratio just above 0.8",
    "level just below 100",
    "level just above 100",
    "value without sources",
    "key without values",
    "decision parameterName",
    "decision parametername",
    "decision source",
    "decision Source",
    "decision that is not benign",
    "decisions that come and go",
    "scanner",
    "scanner forgotten",
    "benign scanner",
    "no state",
    "state of the agent",
    "state with second",
    "state with never learned keys",
    "state with version 0",
    "state with version 1",
    "state without last_window",
    "gzip state, plain window",
    "damaged window",
    "damaged state",
    "damaged trust",
    "damaged monitor",
    "damaged scanners",
    "damaged central",
    "damaged decisions",
    "type Indicators/Confidence",
    "type Type/Confidence",
    "type Indicators/Trust",
    "type Type/Trust",
    "type CentralizedData",
    "central {}",
    "central null",
    "central without states",
    "type ScannersDetector",
    "unknown type",
    "key with .html",
    "key with .#base64",
    "spaces",
    "Unicode",
    "bytes that are no text",
    "never learned path",
];

const OTHER_KINDS: &[&str] = &[
    "asset with /",
    "asset with +",
    "asset with %2F",
    "asset with #",
    "asset with &",
    "window again after the lock",
    "delete",
    "white space group",
    "state with white space first",
    "state with white space last",
    "two endings",
    "learn_all_paths",
    "step read",
    "step never",
    "step ln",
    "step ln_sum",
    "read window",
    "read state",
    "read trust",
    "read monitor",
    "read scanners",
    "read central",
    "read decisions",
    "read damaged",
];

const FAULT_KINDS: &[&str] = &[
    "a file gone after the list",
    "all files gone",
    "state of the scanners cannot be read",
    "window of the scanners cannot be read",
    "failed write",
    "failed list",
];

#[test]
fn the_same_seed_gives_the_same_bytes() {
    let some = bytes(1, 100, false, false);
    assert_eq!(some, bytes(1, 100, false, false));
    assert_ne!(some, bytes(2, 100, false, false));
    assert!(bytes(1, 1000, false, false).starts_with(&some));
    // the same on every architecture
    assert_eq!(fnv(&bytes(1, 20, false, false)), 10_951_536_951_260_066_835);
}

#[test]
fn every_kind_of_step_occurs() {
    let plain = sequences(1, 1000, false, false);
    assert_eq!(plain.len(), 1000);
    assert!(plain.iter().map(|s| syncs(s)).sum::<usize>() >= 10_000);
    let found = count(&plain);
    assert_each(&found, PLAYABLE_KINDS, 20);
    assert_each(&found, OTHER_KINDS, 20);
    assert!(plain.iter().all(|sequence| faults(sequence).is_empty()));

    let with = sequences(1, 1000, true, false);
    assert!(with.iter().all(|sequence| faults(sequence).len() <= 1));
    assert_eq!(with.iter().filter(|s| faults(s).len() == 1).count(), 100);
    assert_each(&count(&with), FAULT_KINDS, 10);

    let playable = sequences(1, 1000, false, true);
    assert_eq!(playable.len(), 1000);
    assert_each(&count(&playable), PLAYABLE_KINDS, 20);
}

#[test]
fn the_files_are_small() {
    let all = bytes(1, 600, false, false);
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut packed, &all).unwrap();
    let packed = packed.finish().unwrap().len();
    // `gzip -9` is a little different; the script measures it
    assert!(packed <= 1_000_000, "{packed} bytes");
}

#[test]
fn every_step_can_be_read_again() {
    for (faults, playable) in [(false, false), (true, false), (false, true)] {
        let all = bytes(3, 200, faults, playable);
        let mut again = Vec::new();
        for sequence in Steps::new(&all[..]) {
            for step in sequence.unwrap() {
                step.write(&mut again).unwrap();
            }
        }
        assert!(!all.is_empty() && all == again);
    }
}

#[test]
fn a_sequence_that_depends_on_order_asks_for_more_runs() {
    for (seed, with_faults) in [(1, false), (1, true), (2, false), (3, true)] {
        let all = sequences(seed, 1000, with_faults, false);
        let mut spaces = 0;
        let mut endings = 0;
        for sequence in &all {
            let id = sequence[0].id;
            let found = (space_groups(sequence).len(), ending_groups(sequence).len());
            if found == (0, 0) {
                let central = has_central(sequence) && !faults(sequence).is_empty();
                assert_eq!(runs(sequence), if central { 64 } else { 8 }, "{id}");
                if let Action::Start(start) = &sequence[0].action {
                    assert!(
                        central || start.learn_all_paths,
                        "{id}: start is not needed"
                    );
                }
                // a part that fails without a fault would make the order of the parts visible
                if has_central(sequence) {
                    for (path, bytes) in files(sequence) {
                        let state = path.contains("/remote/") && !path.contains("Scanners");
                        assert!(!state || parse(&bytes).is_some(), "{id}: damaged state");
                        assert!(!path.contains('#'), "{id}: all parts have one file");
                    }
                }
                continue;
            }
            assert!(found == (1, 0) || found == (0, 1), "{id}: {found:?}");
            spaces += found.0;
            endings += found.1;
            assert_eq!(runs(sequence), 1024, "{id}");
            assert!(syncs(sequence) <= 2 && faults(sequence).is_empty(), "{id}");

            let mut names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut sources: BTreeSet<String> = BTreeSet::new();
            let mut level: f64 = 0.0;
            for (path, bytes) in files(sequence) {
                assert!(!path.contains("tuning"), "{id}: nothing is benign");
                let file = parse(&bytes).unwrap();
                for key in keys(&file) {
                    names.entry(key).or_default();
                }
                for (key, values) in values(&file) {
                    names.entry(key).or_default().extend(values);
                }
                for (_, _, some) in groups(&file) {
                    sources.extend(some);
                }
                for (_, _, some) in levels(&file) {
                    level = level.max(some);
                }
            }
            assert!(names.len() <= 8, "{id}: {} keys", names.len());
            assert!(names.values().all(|v| v.len() <= 8), "{id}");
            // 3 sources of 3, or 10 of 10, raise a level by 25, and fewer raise it by less
            let least = if names.values().any(|v| v.contains("unknown")) {
                10
            } else {
                3
            };
            assert!(sources.len() <= least, "{id}");
            assert!(level + 25.0 * syncs(sequence) as f64 <= 99.0, "{id}");
        }
        assert!(spaces <= 30 && endings <= 30, "{spaces} {endings}");
    }
}

/// A JSON value in which no object has a name twice, also not with other capitals.
struct Once;

impl<'de> serde::de::DeserializeSeed<'de> for Once {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Once {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        while list.next_element_seed(Once)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name.to_lowercase()) {
                return Err(serde::de::Error::custom("a name is there twice"));
            }
            map.next_value_seed(Once)?;
        }
        Ok(())
    }
}

#[test]
fn what_the_list_forbids_does_not_occur() {
    for seed in 1..=5 {
        for (with_faults, playable) in [(false, false), (true, false), (false, true)] {
            for sequence in sequences(seed, 1000, with_faults, playable) {
                check_what_is_forbidden(&sequence);
            }
        }
    }
}

fn check_what_is_forbidden(sequence: &[Step]) {
    let id = sequence[0].id;
    let simple = |text: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    let mut assets = BTreeSet::new();
    let mut reports = 0;
    for step in sequence {
        match &step.action {
            Action::Put(put) => {
                paths.insert(&put.path);
            }
            // the path of a list is a directory
            Action::Fault(fault) if fault.on != On::List => {
                paths.insert(&fault.path);
            }
            Action::Sync(sync) => {
                reports += 1;
                assert_eq!(sync.tenant, "T", "{id}");
                assets.insert(&sync.asset);
                let rest = sync.asset.replace("%2F", "/");
                let allowed = |c: char| c.is_ascii_alphanumeric() || "-._/+#&".contains(c);
                assert!(rest.chars().all(allowed), "{id}: {rest}");
                if sync.window == "window_9223372036854775807_1" {
                    assert_eq!(reports, syncs(sequence), "{id}: not the last sync");
                } else if let Some(number) = number(&sync.window) {
                    assert!(number >= 12, "{id}: {}", sync.window);
                }
            }
            _ => {}
        }
    }
    assert!(assets.len() <= 1, "{id}: {assets:?}");
    for path in &paths {
        assert!(path.len() <= 1024 && path.split('/').count() <= 32, "{id}");
        assert!(
            path.split('/').all(|part| {
                !part.is_empty() && part != "." && part != ".." && part.len() <= 200
            })
        );
        assert!(!path.contains('\0'), "{id}");
        assert!(path.starts_with("T/"), "{id}: {path}");
        if path.contains("/msrv/") {
            assert!(path.ends_with("/msrv/carry-on.data"), "{id}: {path}");
            assert!(path.contains("/Confidence/"), "{id}: {path}");
        }
        for (end, _) in path.match_indices('/') {
            assert!(!paths.contains(&path[..end]), "{id}: {path} below a file");
        }
    }

    for step in sequence {
        let (path, bytes) = match &step.action {
            Action::Put(put) => (put.path.as_str(), content(&put.content)),
            Action::Read(read) => ("", content(&read.content)),
            _ => continue,
        };
        assert!(bytes.len() < 60_000, "{id}");
        let Some(file) = parse(&bytes) else { continue };
        if !is_gzip(&bytes) {
            let text = String::from_utf8_lossy(&bytes);
            let mut from = serde_json::Deserializer::from_str(&text);
            serde::de::DeserializeSeed::deserialize(Once, &mut from)
                .unwrap_or_else(|error| panic!("{id}: {path}: {error}"));
        }
        for source in list(&file, "monitor") {
            for key in list(source, "value") {
                assert!(list(key, "value").iter().all(|i| simple(text(i))), "{id}");
            }
        }
        for window in list(&file, "LastMonitors") {
            for keys in window["Monitor"].as_object().unwrap().values() {
                for indicators in keys.as_object().unwrap().values() {
                    for (name, value) in indicators.as_object().unwrap() {
                        assert!(simple(name) && *value == Value::Bool(true), "{id}");
                    }
                }
            }
        }
        if let Some(last) = file.get("last_window") {
            let last = last.as_i64().unwrap();
            assert!(
                last == 0 || (12..=1_000_000).contains(&last),
                "{id}: {last}"
            );
        }
        for entry in list(&file, "confidence_set") {
            let second = entry["value"]["second"].as_i64().unwrap_or(0);
            assert!(second <= 1 << 53, "{id}");
        }
    }

    // a state with white space first belongs to the last two reports
    let mut left = syncs(sequence);
    for step in sequence {
        match &step.action {
            Action::Sync(_) => left -= 1,
            Action::Put(put) if is_state(&put.path) => {
                for (_, values) in parse(&content(&put.content)).iter().flat_map(values) {
                    for (place, value) in values.iter().enumerate() {
                        let later = values[place..].iter().any(|v| v == value.trim());
                        assert!(value.trim() == value || !later || left <= 2, "{id}");
                    }
                }
            }
            _ => {}
        }
    }
}

#[test]
fn a_playable_sequence_has_only_put_and_sync() {
    for seed in 1..=3 {
        for sequence in sequences(seed, 1000, false, true) {
            for step in &sequence {
                let playable = matches!(step.action, Action::Put(_) | Action::Sync(_));
                assert!(playable, "sequence {} step {}", step.id, step.step);
            }
            assert!(syncs(&sequence) > 0);
        }
    }
    let both = Options {
        seed: 1,
        sequences: 1,
        faults: true,
        playable: true,
    };
    assert!(generate(&both, &mut Vec::new()).is_err());
}

#[test]
fn a_playable_sequence_has_the_asset_a() {
    for sequence in sequences(1, 1000, false, true) {
        for step in &sequence {
            if let Action::Sync(sync) = &step.action {
                assert_eq!(sync.asset, "A", "sequence {}", step.id);
            }
        }
        for (path, _) in files(&sequence) {
            assert!(path.starts_with("T/A/"), "{path}");
        }
    }
}

#[test]
fn learn_all_paths_has_a_never_learned_path_to_learn() {
    for (seed, with_faults) in [(1, false), (1, true), (2, false), (3, false)] {
        let mut all = 0;
        for sequence in sequences(seed, 1000, with_faults, false) {
            let Action::Start(start) = &sequence[0].action else {
                continue;
            };
            if !start.learn_all_paths {
                continue;
            }
            all += 1;
            let reported = files(&sequence).iter().any(|(path, bytes)| {
                let file = parse(bytes);
                let groups = file.iter().flat_map(groups);
                path.contains("/agent-") && groups.into_iter().any(|(key, ..)| never_learned(&key))
            });
            assert!(reported, "seed {seed} sequence {}", sequence[0].id);
        }
        assert!(all >= 20, "seed {seed}: {all}");
    }
}

#[test]
fn what_steps_md_refuses_is_refused() {
    let read = |text: &str| Steps::new(text.as_bytes()).collect::<Result<Vec<_>, _>>();
    let good = [
        "",
        "{\"id\":1,\"step\":0,\"start\":{}}\n{\"id\":1,\"step\":1,\"ln\":[1]}\n",
        "{\"step\":0,\"id\":7,\"start\":{\"runs\":64,\"learn_all_paths\":true}}\n",
        "{\"id\":2,\"step\":0,\"wait\":{\"seconds\":0}}\n{\"id\":1,\"step\":0,\"ln_sum\":[1,3]}\n",
        "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/a+b/x\",\"base64\":\"e30=\"}}\n",
        "{\"id\":1,\"step\":0,\"fault\":{\"on\":\"put\",\"path\":\"T/x\",\"kind\":\"error\"}}\n",
        "{\"id\":1,\"step\":0,\"never\":[]}\n",
    ];
    for text in good {
        assert!(read(text).is_ok(), "{text}");
    }
    let bad = [
        ("a blank line", "\n"),
        ("no LF", "{\"id\":1,\"step\":0,\"ln\":[1]}"),
        ("two values", "{\"id\":1,\"step\":0,\"ln\":[1]} {}\n"),
        ("no JSON", "{\n"),
        ("id 0", "{\"id\":0,\"step\":0,\"ln\":[1]}\n"),
        ("no id", "{\"step\":0,\"ln\":[1]}\n"),
        ("a gap", "{\"id\":1,\"step\":1,\"ln\":[1]}\n"),
        ("no field", "{\"id\":1,\"step\":0}\n"),
        (
            "two fields",
            "{\"id\":1,\"step\":0,\"ln\":[1],\"never\":[]}\n",
        ),
        (
            "another field",
            "{\"id\":1,\"step\":0,\"ln\":[1],\"x\":1}\n",
        ),
        (
            "another field inside",
            "{\"id\":1,\"step\":0,\"wait\":{\"seconds\":1,\"x\":1}}\n",
        ),
        (
            "a late start",
            "{\"id\":1,\"step\":0,\"ln\":[1]}\n{\"id\":1,\"step\":1,\"start\":{}}\n",
        ),
        ("no runs", "{\"id\":1,\"step\":0,\"start\":{\"runs\":0}}\n"),
        (
            "a path",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T//x\",\"text\":\"\"}}\n",
        ),
        (
            "a path",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/../x\",\"text\":\"\"}}\n",
        ),
        (
            "a path",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"/T/x\",\"text\":\"\"}}\n",
        ),
        (
            "a path",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/x/\",\"text\":\"\"}}\n",
        ),
        (
            "a path",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\".unfinished/x\",\"text\":\"\"}}\n",
        ),
        (
            "no content",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/x\"}}\n",
        ),
        (
            "two contents",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/x\",\"text\":\"\",\"base64\":\"\"}}\n",
        ),
        (
            "base64 without padding",
            "{\"id\":1,\"step\":0,\"put\":{\"path\":\"T/x\",\"base64\":\"e30\"}}\n",
        ),
        (
            "a fault",
            "{\"id\":1,\"step\":0,\"fault\":{\"on\":\"put\",\"path\":\"T/x\",\"kind\":\"missing\"}}\n",
        ),
        (
            "a fault",
            "{\"id\":1,\"step\":0,\"fault\":{\"on\":\"head\",\"path\":\"T/x\",\"kind\":\"error\"}}\n",
        ),
        ("time", "{\"id\":1,\"step\":0,\"wait\":{\"seconds\":-1}}\n"),
        (
            "a kind",
            "{\"id\":1,\"step\":0,\"read\":{\"kind\":\"x\",\"text\":\"\"}}\n",
        ),
        ("ln of 0", "{\"id\":1,\"step\":0,\"ln\":[0]}\n"),
        ("ln of 0", "{\"id\":1,\"step\":0,\"ln_sum\":[0,1]}\n"),
        (
            "a sequence in two parts",
            "{\"id\":1,\"step\":0,\"ln\":[1]}\n{\"id\":2,\"step\":0,\"ln\":[1]}\n{\"id\":1,\"step\":0,\"ln\":[1]}\n",
        ),
    ];
    for (name, text) in bad {
        assert!(read(text).is_err(), "{name}: {text}");
    }
}
