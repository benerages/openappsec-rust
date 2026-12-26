//! The recorded sequences of the learning service in Go, played with our levels.
//!
//! Only reports for the two types with levels are played. The state of the scanners is the one that Go
//! has written, and the scanners in it are found by a plain version of the rule.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use common::{Sequence, bytes, canonical, sequences, written};
use oas_learn_core::{
    Budget, CarryOn, Decisions, Encoding, FromFile, INDICATORS, Input, Limits, Log, ReadError,
    ScannerState, StateFile, Suspects, Switches, TYPES, Window, learn, read,
};
use serde_json::{Value, json};

/// The life of a lock in seconds.
const LOCK: u64 = 300;

type Written = Vec<(String, Encoding, Vec<u8>)>;

/// The storage and the locks of one sequence.
#[derive(Default)]
struct Player {
    files: BTreeMap<String, Vec<u8>>,
    /// Tenant, asset, type and window -> when the lock was taken.
    locks: BTreeMap<[String; 4], u64>,
    now: u64,
    learn_all_paths: bool,
}

/// What stops a job. An error of the first sync is not reported.
struct Failed;

impl From<ReadError> for Failed {
    fn from(_: ReadError) -> Self {
        Self
    }
}

fn parse<T: FromFile>(file: &[u8], budget: &mut Budget) -> Result<(T, Encoding), ReadError> {
    read(&mut &*file, budget)
}

/// The sources with at least three keys that have the same indicators in all windows together.
fn scanners(file: Option<&Vec<u8>>) -> Suspects {
    let mut budget = Budget::new(Limits::DEFAULT);
    let state = file.and_then(|file| parse::<ScannerState>(file, &mut budget).ok());
    let mut all: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for window in state.map(|(state, _)| state.windows).unwrap_or_default() {
        let text = |id| window.groups.texts.get(id).unwrap().to_owned();
        for (source, keys) in &window.groups.entries {
            let known = all.entry(text(*source)).or_default();
            for (key, indicators) in keys {
                let known = known.entry(text(*key)).or_default();
                known.extend(indicators.iter().map(|id| text(*id)));
            }
        }
    }
    let is_scanner = |keys: &BTreeMap<String, BTreeSet<String>>| {
        let same = |one| keys.values().filter(|other| *other == one).count();
        keys.values().any(|one| same(one) >= 3)
    };
    all.retain(|_, keys| is_scanner(keys));
    Suspects(all.into_keys().collect())
}

impl Player {
    fn learn(&self, base: &str, kind: &str, window: &str) -> Result<Written, Failed> {
        let folder = format!("{base}/{kind}");
        let state_path = format!("{folder}/remote/confidence.data");
        let processed = self
            .files
            .get(&format!("{folder}/processed/confidence.data"));
        let mut budget = Budget::new(Limits::DEFAULT);

        let state = match self.files.get(&state_path) {
            Some(file) => {
                let (own, _) = parse::<StateFile>(file, &mut budget)?;
                let agent = processed.filter(|_| own.must_rebase());
                let agent = agent.and_then(|file| parse::<StateFile>(file, &mut budget).ok());
                agent.map_or(own, |(agent, _)| agent)
            }
            None => match processed {
                Some(file) => {
                    let (copy, encoding) = parse::<StateFile>(file, &mut budget)?;
                    let copy = written(&copy, encoding);
                    return Ok(vec![(state_path, encoding, copy)]);
                }
                None => StateFile::default(),
            },
        };
        let state = state.state();

        let mut log = Log::default();
        let mut encoding = Encoding::Plain;
        let mut found = false;
        let prefix = format!("{folder}/{window}/");
        let files = self.files.range(prefix.clone()..);
        for (path, file) in files.take_while(|(path, _)| path.starts_with(&prefix)) {
            if path.ends_with("/msrv/carry-on.data") {
                continue;
            }
            let (one, packed) = parse::<Log>(file, &mut budget)?;
            log.merge(one);
            found = true;
            if packed == Encoding::Gzip {
                encoding = packed;
            }
        }
        if !found {
            return Err(Failed);
        }

        let waiting = |window: Window| format!("{folder}/{}/msrv/carry-on.data", window.name());
        let carried = state.carried_in(Window::parse(window));
        let carried = carried.and_then(|window| self.files.get(&waiting(window)));
        let carried = carried.and_then(|file| parse::<CarryOn>(file, &mut budget).ok());
        let carried = carried.map(|(carried, packed)| {
            if packed == Encoding::Gzip {
                encoding = packed;
            }
            carried
        });

        let decisions = self.files.get(&format!("{base}/tuning/decisions.data"));
        let decisions = decisions.and_then(|file| parse::<Decisions>(file, &mut budget).ok());
        let decisions = decisions
            .map(|(decisions, _)| decisions)
            .unwrap_or_default();
        let scanners = scanners(self.files.get(&scanners_path(base)));
        let input = Input {
            window,
            log,
            carried,
            state,
            decisions: &decisions,
            scanners: Some(&scanners),
            params: if kind == "Type/Confidence" {
                &TYPES
            } else {
                &INDICATORS
            },
            switches: &Switches::GO,
            learn_all_paths: self.learn_all_paths,
        };
        let output = learn(input, &mut budget).map_err(|_| Failed)?;
        let mut files = Vec::new();
        if let Some((window, data)) = output.carry_on {
            files.push((waiting(window), encoding, written(&data, encoding)));
        }
        files.push((state_path, encoding, written(&output.state, encoding)));
        Ok(files)
    }

    /// Our answer to a report, without the state of the scanners.
    fn sync(&mut self, sync: &Value) -> Value {
        let part = |name: &str| sync[name].as_str().unwrap().to_owned();
        let id = ["tenant", "asset", "type", "window"].map(part);
        let is_taken = |taken: &u64| self.now < taken + LOCK;
        if self.locks.get(&id).is_some_and(is_taken) {
            return json!({"error": false, "locked": true, "written": []});
        }
        let [tenant, asset, kind, window] = &id;
        let base = format!("{tenant}/{asset}");
        let state = format!("{base}/{kind}/remote/confidence.data");
        let is_first = !self.files.contains_key(&state);
        let result = self.learn(&base, kind, window);
        let error = result.is_err() && !is_first;
        if error {
            self.locks.remove(&id);
        } else {
            self.locks.insert(id, self.now);
        }
        let mut files = Vec::new();
        for (path, encoding, file) in result.unwrap_or_default() {
            let value = json_of(&file);
            let name = match encoding {
                Encoding::Plain => "plain",
                Encoding::Gzip => "gzip",
            };
            files.push(json!([path, name, value]));
            self.files.insert(path, file);
        }
        json!({"error": error, "locked": !error, "written": files})
    }
}

/// The JSON value in one of our files, which can be packed.
fn json_of(file: &[u8]) -> Value {
    if file.starts_with(b"\x1f\x8b") {
        return serde_json::from_reader(flate2::read::GzDecoder::new(file)).unwrap();
    }
    serde_json::from_slice(file).unwrap()
}

fn scanners_path(base: &str) -> String {
    format!("{base}/ScannersDetector/remote/state.data")
}

/// The answer of Go in the form of ours, and the state of the scanners that it has written.
fn answer_of_go(answer: &Value) -> (Value, Option<Value>) {
    let mut files = answer["written"].as_array().unwrap().clone();
    let is_scanners = |file: &Value| {
        let path = file[0].as_str().unwrap();
        path.ends_with("/ScannersDetector/remote/state.data")
    };
    let scanners = files.iter().find(|file| is_scanners(file)).cloned();
    files.retain(|file| !is_scanners(file));
    let error = answer["error"] != "";
    let value = json!({"error": error, "locked": answer["locked"], "written": files});
    (value, scanners.map(|file| file[2].clone()))
}

/// Key and value -> level.
fn levels(state: &Value) -> BTreeMap<(String, String), f64> {
    let text = |value: &Value| value["key"].as_str().unwrap_or_default().to_owned();
    let mut all = BTreeMap::new();
    for key in state["confidence_levels"].as_array().into_iter().flatten() {
        for value in key["value"].as_array().into_iter().flatten() {
            let level = value["value"].as_f64().unwrap_or(0.0);
            all.insert((text(key), text(value)), level);
        }
    }
    all
}

/// In data that waits, a key without values has `null` in Go.
fn empty_list(go: &Value) -> Value {
    let mut go = go.clone();
    for file in go["written"].as_array_mut().unwrap() {
        if file[0].as_str().unwrap().ends_with("/msrv/carry-on.data") {
            for key in file[2]["window_logger"].as_array_mut().unwrap() {
                if key["value"].is_null() {
                    key["value"] = json!([]);
                }
            }
        }
    }
    go
}

/// Our level takes the place of a lower one, for a value that has a partner in the state that was read:
/// the same value with other white space at its ends.
fn trim_order(go: &Value, ours: &Value, before: &Value) -> Value {
    let before = levels(before);
    let has_partner = |(key, value): &(String, String)| {
        let mut others = before.keys().filter(|(k, v)| k == key && v != value);
        others.any(|(_, other)| other.trim() == value.trim())
    };
    let is_state = |file: &&Value| file[0].as_str().unwrap().ends_with("/confidence.data");
    let ours = ours["written"].as_array().unwrap().iter().find(is_state);
    let ours = ours.map(|file| levels(&file[2])).unwrap_or_default();
    let mut go = go.clone();
    for file in go["written"].as_array_mut().unwrap() {
        if !is_state(&&*file) {
            continue;
        }
        for key in file[2]["confidence_levels"].as_array_mut().unwrap() {
            let name = key["key"].as_str().unwrap().to_owned();
            for value in key["value"].as_array_mut().unwrap() {
                let name = (name.clone(), value["key"].as_str().unwrap().to_owned());
                let level = value["value"].as_f64().unwrap();
                if let Some(ours) = ours.get(&name)
                    && *ours > level
                    && has_partner(&name)
                {
                    value["value"] = json!(ours);
                }
            }
        }
    }
    go
}

/// Go stores data that waits after a window whose number does not fit into 64 bits.
fn window_overflow(go: &Value, ours: &Value, window: &str) -> Value {
    let mut go = go.clone();
    let parts: Vec<Option<i128>> = window.split('_').map(|part| part.parse().ok()).collect();
    if let [_, Some(day), Some(number)] = parts[..]
        && i64::try_from(day * 12 + number).is_err()
        && ours["written"].as_array().unwrap().len() == 1
    {
        let files = go["written"].as_array_mut().unwrap();
        files.retain(|file| !file[0].as_str().unwrap().ends_with("/msrv/carry-on.data"));
    }
    go
}

/// What came out of the comparison. Everything counts sequences, if it does not say `steps`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    sequences: usize,
    /// Played to their end, or up to the first report of centralised data.
    played: usize,
    equal: usize,
    order_dependent: usize,
    listed: usize,
    fault: usize,
    other_names: usize,
    /// Left out from their first report of centralised data on. They count as played too if there is a
    /// report with levels before it.
    centralised: usize,
    steps: usize,
    steps_equal: usize,
    /// Go has several answers, and ours is one of them.
    steps_order_dependent: usize,
    steps_empty_list: usize,
    steps_trim_order: usize,
    steps_window_overflow: usize,
}

const PLAIN: fn(char) -> bool = |c| c.is_ascii_alphanumeric() || "-_./".contains(c);

/// Plays one sequence. An error is a difference that nothing explains.
fn play(sequence: &Sequence, counts: &mut Counts) -> Result<(), String> {
    counts.sequences += 1;
    if sequence
        .steps
        .iter()
        .any(|step| step.get("fault").is_some())
    {
        counts.fault += 1;
        return Ok(());
    }
    let mut syncs = sequence.steps.iter().filter_map(|step| step.get("sync"));
    if syncs.any(|sync| !sync["asset"].as_str().unwrap().chars().all(PLAIN)) {
        counts.other_names += 1;
        return Ok(());
    }

    let mut player = Player::default();
    let mut runs: Option<BTreeSet<u64>> = None;
    let (mut steps, mut several, mut listed) = (0, false, false);
    for line in &sequence.steps {
        if let Some(start) = line.get("start") {
            player.learn_all_paths = start["learn_all_paths"] == true;
        } else if let Some(put) = line.get("put") {
            let path = put["path"].as_str().unwrap().to_owned();
            player.files.insert(path, bytes(put));
        } else if let Some(delete) = line.get("delete") {
            player.files.remove(delete["path"].as_str().unwrap());
        } else if let Some(wait) = line.get("wait") {
            player.now += wait["seconds"].as_u64().unwrap();
        }
        let Some(sync) = line.get("sync") else {
            continue;
        };
        let kind = sync["type"].as_str().unwrap();
        if kind == "CentralizedData" {
            counts.centralised += 1;
            break;
        }
        if !matches!(kind, "Indicators/Confidence" | "Type/Confidence") {
            continue;
        }
        steps += 1;
        counts.steps += 1;
        let step = line["step"].as_u64().unwrap();
        let name = format!("sequence {} step {step}", sequence.id);
        let answers = &sequence.answers[&step];

        let base = format!(
            "{}/{}",
            sync["tenant"].as_str().unwrap(),
            sync["asset"].as_str().unwrap()
        );
        let scanners: BTreeMap<String, Option<Value>> = answers
            .iter()
            .map(|answer| answer_of_go(answer).1)
            .map(|state| (state.as_ref().map(canonical).unwrap_or_default(), state))
            .collect();
        assert_eq!(scanners.len(), 1, "{name}: several states of the scanners");
        for state in scanners.into_values().flatten() {
            let file = state.to_string().into_bytes();
            player.files.insert(scanners_path(&base), file);
        }

        // The state that this step reads.
        let state = |folder| {
            player
                .files
                .get(&format!("{base}/{kind}/{folder}/confidence.data"))
        };
        let is_own = |file: &&Vec<u8>| {
            let own = parse::<StateFile>(file, &mut Budget::new(Limits::DEFAULT));
            own.is_ok_and(|(own, _)| !own.must_rebase())
        };
        let before = state("remote").filter(is_own).or(state("processed"));
        let before = before.or(state("remote"));
        let before = before.and_then(|file| {
            let mut budget = Budget::new(Limits::DEFAULT);
            let (state, _) = parse::<StateFile>(file, &mut budget).ok()?;
            Some(json_of(&written(&state, Encoding::Plain)))
        });
        let before = before.unwrap_or(Value::Null);

        let ours = player.sync(sync);
        let window = sync["window"].as_str().unwrap();
        let text = canonical(&ours);
        let mut same = BTreeSet::new();
        let mut entries = BTreeSet::new();
        for answer in answers {
            let (go, _) = answer_of_go(answer);
            let changed = [
                ("equal", go.clone()),
                ("empty-list", empty_list(&go)),
                ("trim-order", trim_order(&go, &ours, &before)),
                ("window-overflow", window_overflow(&go, &ours, window)),
            ];
            let Some((entry, _)) = changed.iter().find(|(_, go)| canonical(go) == text) else {
                continue;
            };
            entries.insert(*entry);
            if let Some(list) = answer.get("in") {
                same.extend(
                    list.as_array()
                        .unwrap()
                        .iter()
                        .map(|run| run.as_u64().unwrap()),
                );
            } else {
                assert_eq!(answers.len(), 1, "{name}: no runs");
            }
        }
        if entries.is_empty() {
            return Err(format!("{name}: {ours} but Go has {answers:?}"));
        }
        if answers.len() > 1 {
            several = true;
            let left = match runs {
                Some(runs) => &runs & &same,
                None => same,
            };
            if left.is_empty() {
                return Err(format!("{name}: no run of Go has all our answers"));
            }
            runs = Some(left);
        }
        // If ours is an answer of Go as it is, nothing has to be listed.
        let entry = if entries.contains("equal") {
            "equal"
        } else {
            assert_eq!(entries.len(), 1, "{name}: several entries");
            listed = true;
            entries.first().unwrap()
        };
        *match (entry, answers.len()) {
            ("equal", 1) => &mut counts.steps_equal,
            ("equal", _) => &mut counts.steps_order_dependent,
            ("empty-list", _) => &mut counts.steps_empty_list,
            ("trim-order", _) => &mut counts.steps_trim_order,
            _ => &mut counts.steps_window_overflow,
        } += 1;
    }
    if steps > 0 {
        counts.played += 1;
        *match (listed, several) {
            (true, _) => &mut counts.listed,
            (false, true) => &mut counts.order_dependent,
            (false, false) => &mut counts.equal,
        } += 1;
    }
    Ok(())
}

fn play_all(name: &str, end: &str) -> Counts {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let file = |part: &str| root.join(format!("{name}.{part}.{end}"));
    let mut counts = Counts::default();
    let mut unexplained = Vec::new();
    for sequence in sequences(&file("steps"), &file("answers")) {
        unexplained.extend(play(&sequence, &mut counts).err());
    }
    let first = unexplained.iter().take(5).collect::<Vec<_>>();
    assert!(unexplained.is_empty(), "{name}: {first:#?}");
    counts
}

#[test]
fn all_golden_sequences_are_equal() {
    let golden = "crates/oas-learnd-eval/tests/golden";
    let operations = Counts {
        sequences: 108,
        played: 98,
        equal: 98,
        fault: 6,
        centralised: 4,
        steps: 309,
        steps_equal: 309,
        ..Counts::default()
    };
    let found = play_all(&format!("{golden}/01-operations"), "jsonl.gz");
    assert_eq!(found, operations);

    let mixed = Counts {
        sequences: 500,
        played: 266,
        equal: 143,
        order_dependent: 12,
        listed: 111,
        other_names: 120,
        centralised: 71,
        steps: 2664,
        steps_equal: 2500,
        steps_order_dependent: 16,
        steps_empty_list: 132,
        steps_trim_order: 2,
        steps_window_overflow: 14,
        ..Counts::default()
    };
    let found = play_all(&format!("{golden}/02-mixed"), "jsonl.gz");
    assert_eq!(found, mixed);

    let faults = Counts {
        sequences: 100,
        fault: 100,
        ..Counts::default()
    };
    let found = play_all(&format!("{golden}/03-faults"), "jsonl.gz");
    assert_eq!(found, faults);

    for (name, steps) in [
        ("01-all-sources", 1),
        ("02-half-of-the-sources", 1),
        ("03-first-sync", 2),
    ] {
        let one = Counts {
            sequences: 1,
            played: 1,
            equal: 1,
            steps,
            steps_equal: steps,
            ..Counts::default()
        };
        let found = play_all(&format!("tools/learnd-oracle/small/{name}"), "jsonl");
        assert_eq!(found, one, "{name}");
    }

    let texts = Counts {
        sequences: 77,
        played: 61,
        equal: 60,
        listed: 1,
        fault: 11,
        centralised: 3,
        steps: 87,
        steps_equal: 86,
        steps_empty_list: 1,
        ..Counts::default()
    };
    let found = play_all("tools/learnd-oracle/texts/07-learning", "jsonl");
    assert_eq!(found, texts);
}
