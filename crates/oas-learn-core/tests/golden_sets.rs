//! The recorded sequences, against what the learning service in Go stores for the trusted sources and
//! for the detection of scanners.
//!
//! The levels are not calculated here. Whether a job for them fails is needed, as that frees its lock.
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
    Budget, Central, Encoding, FromFile, Limits, Log, Monitor, ReadError, ScannerState, StateFile,
    ToFile, Trust, clean_path, read,
};
use serde_json::{Value, json};

const LOCK_SECONDS: u64 = 300;

/// Something that ends a job.
struct Failed;

impl From<ReadError> for Failed {
    fn from(_: ReadError) -> Self {
        Self
    }
}

/// A storage and locks, with the jobs that work on them.
#[derive(Default)]
struct Player {
    files: BTreeMap<String, Vec<u8>>,
    now: u64,
    /// Type, folder of the window -> when the lock was taken.
    locks: BTreeMap<(String, String), u64>,
    /// What the last job has stored, as far as it is compared.
    written: BTreeMap<String, (&'static str, Value)>,
}

fn gzip(some: bool) -> Encoding {
    if some {
        Encoding::Gzip
    } else {
        Encoding::Plain
    }
}

impl Player {
    fn read<T: FromFile>(&self, path: &str) -> Option<Result<(T, Encoding), ReadError>> {
        let mut budget = Budget::new(Limits::DEFAULT);
        let file = self.files.get(path)?;
        Some(read(&mut &**file, &mut budget))
    }

    /// All files of a window, and whether one of them is gzip.
    fn window<T: FromFile>(&self, folder: &str) -> Result<(Vec<T>, bool), Failed> {
        let names = self.files.keys().filter(|name| name.starts_with(folder));
        let mut packed = false;
        let mut files = Vec::new();
        for name in names.filter(|name| !name.ends_with("/msrv/carry-on.data")) {
            let (file, encoding) = self.read(name).unwrap()?;
            packed |= encoding == Encoding::Gzip;
            files.push(file);
        }
        Ok((files, packed))
    }

    fn write<T: ToFile>(&mut self, path: String, value: &T, encoding: Encoding) {
        self.files.insert(path.clone(), written(value, encoding));
        let name = match encoding {
            Encoding::Plain => "plain",
            Encoding::Gzip => "gzip",
        };
        let value = serde_json::from_slice(&written(value, Encoding::Plain)).unwrap();
        self.written.insert(path, (name, value));
    }

    /// Runs a job. Gives whether it has failed, and whether the lock is taken after it.
    fn sync(&mut self, job: &Value) -> (bool, bool) {
        self.written.clear();
        let field = |name: &str| job[name].as_str().unwrap().to_owned();
        let (tenant, asset, kind) = (field("tenant"), field("asset"), field("type"));
        let window = field("window");
        let asset = clean_path(format!("{tenant}/{asset}").as_bytes());
        let asset = String::from_utf8(asset).unwrap();
        let lock = (kind.clone(), format!("{asset}/{window}"));
        let taken = self.locks.get(&lock);
        if taken.is_some_and(|since| self.now - since < LOCK_SECONDS) {
            return (false, true);
        }
        self.locks.insert(lock.clone(), self.now);
        let result = match &*kind {
            "Indicators/Confidence" => {
                self.scanners(&asset, &window);
                self.levels(&format!("{asset}/{kind}"), &window)
            }
            "Type/Confidence" => self.levels(&format!("{asset}/{kind}"), &window),
            "Indicators/Trust" | "Type/Trust" => self.trust(&format!("{asset}/{kind}"), &window),
            "CentralizedData" => self.central(&asset, &window),
            _ => Ok(()),
        };
        if result.is_err() {
            self.locks.remove(&lock);
        }
        (result.is_err(), result.is_ok())
    }

    fn scanner_state(&self, asset: &str) -> (String, ScannerState) {
        let path = format!("{asset}/ScannersDetector/remote/state.data");
        let state = self.read(&path).and_then(Result::ok);
        (path, state.map(|(state, _)| state).unwrap_or_default())
    }

    /// An error here does not end the job.
    fn scanners(&mut self, asset: &str, window: &str) {
        let (path, mut state) = self.scanner_state(asset);
        let folder = format!("{asset}/ScannersDetector/{window}/");
        if let Ok((files, packed)) = self.window::<Monitor>(&folder) {
            let mut all = Monitor::default();
            files.into_iter().for_each(|file| all.merge(file));
            state.push(all);
            self.write(path, &state, gzip(packed));
        }
    }

    /// Checks if the levels can be learned. A new state is only a sign that there is one.
    fn levels(&mut self, folder: &str, window: &str) -> Result<(), Failed> {
        let learned = br#"{"version":1}"#.to_vec();
        let path = format!("{folder}/remote/confidence.data");
        let state = self.read::<StateFile>(&path).transpose()?;
        let files = self.window::<Log>(&format!("{folder}/{window}/"));
        let files = files.and_then(|(files, _)| (!files.is_empty()).then_some(()).ok_or(Failed));
        if state.is_some() {
            files?;
            self.files.insert(path, learned);
            return Ok(());
        }
        // The first time, an error does not end the job, but there is no state after it.
        match self.read::<StateFile>(&format!("{folder}/processed/confidence.data")) {
            Some(Ok(_)) => {
                let copy = self.files[&format!("{folder}/processed/confidence.data")].clone();
                self.files.insert(path, copy);
            }
            None if files.is_ok() => {
                self.files.insert(path, learned);
            }
            _ => {}
        }
        Ok(())
    }

    fn trust(&mut self, folder: &str, window: &str) -> Result<(), Failed> {
        let path = format!("{folder}/remote/data.data");
        let state = self.read::<Trust>(&path).transpose()?;
        let files = self.window::<Trust>(&format!("{folder}/{window}/"));
        let first = state.is_none();
        if first && let Some(agent) = self.read::<Trust>(&format!("{folder}/processed/data.data")) {
            if let Ok((agent, encoding)) = agent {
                self.write(path, &agent, encoding);
            }
            return Ok(());
        }
        let (files, packed) = match files {
            Ok(files) => files,
            Err(_) if first => return Ok(()),
            Err(failed) => return Err(failed),
        };
        let mut state = state.map(|(state, _)| state).unwrap_or_default();
        files.into_iter().for_each(|file| state.merge(file));
        self.write(path, &state, gzip(packed));
        Ok(())
    }

    fn central(&mut self, asset: &str, window: &str) -> Result<(), Failed> {
        let folder = format!("{asset}/CentralizedData/{window}/");
        let (files, packed) = self.window::<Central>(&folder)?;
        if files.is_empty() {
            return Err(Failed);
        }
        let mut all = Central::default();
        files.into_iter().for_each(|file| all.merge(file));

        let (path, mut state) = self.scanner_state(asset);
        state.push(Monitor::default());
        self.write(path, &state, gzip(packed));
        for (part, types) in [("Indicators", false), ("Type", true)] {
            let path = format!("{asset}/{part}/Confidence/remote/confidence.data");
            self.read::<StateFile>(&path).transpose()?;
            self.files.insert(path, br#"{"version":1}"#.to_vec());

            let path = format!("{asset}/{part}/Trust/remote/data.data");
            let state = self.read::<Trust>(&path).transpose()?;
            let mut state = state.map(|(state, _)| state).unwrap_or_default();
            state.merge(all.trust(types));
            self.write(path, &state, gzip(packed));
        }
        Ok(())
    }
}

/// Whether a file that Go has stored is one of this test. The others have levels, or data that waits.
fn is_compared(path: &str) -> bool {
    path.ends_with("/Trust/remote/data.data")
        || path.ends_with("/ScannersDetector/remote/state.data")
}

/// `[]` for each `null` that is the `value` of a key or of a value: the entry `empty-list`.
fn without_null(state: &Value) -> Value {
    let mut state = state.clone();
    for key in state["logger"].as_array_mut().into_iter().flatten() {
        if key["value"].is_null() {
            key["value"] = json!([]);
        }
        for value in key["value"].as_array_mut().unwrap() {
            if value["value"].is_null() {
                value["value"] = json!([]);
            }
        }
    }
    state
}

#[derive(Debug, Default, PartialEq)]
struct Counts {
    // Sequences. The first four are those that are played.
    equal: usize,
    /// Go gives several results for what is compared, and ours is the one of a run.
    order_dependent: usize,
    listed: usize,
    unexplained: usize,
    /// Of those that are played: a step has several answers. If the sequence is not order-dependent,
    /// they differ only in files that are not compared.
    several_answers: usize,
    left_out_fault: usize,
    left_out_asset: usize,
    // Files of the sequences that are played, in the runs of Go that give the same as we do.
    equal_files: usize,
    listed_files: usize,
    other_files: usize,
}

/// How an answer of Go compares with ours: files that are equal, listed and not compared. `None` if it
/// is another one.
fn same(answer: &Value, player: &Player, failed: bool, locked: bool) -> Option<[usize; 3]> {
    if (answer["error"] != "") != failed || answer["locked"] != locked {
        return None;
    }
    let mut counts = [0; 3];
    let mut paths = BTreeSet::new();
    for file in answer["written"].as_array().unwrap() {
        let path = file[0].as_str().unwrap();
        if !is_compared(path) {
            counts[2] += 1;
            continue;
        }
        let (encoding, ours) = player.written.get(path)?;
        let ours = canonical(ours);
        if file[1] != *encoding || !paths.insert(path) {
            return None;
        }
        if canonical(&file[2]) == ours {
            counts[0] += 1;
        } else if path.ends_with("/data.data") && canonical(&without_null(&file[2])) == ours {
            counts[1] += 1;
        } else {
            return None;
        }
    }
    (paths.len() == player.written.len()).then_some(counts)
}

/// What of an answer is compared.
fn compared(answer: &Value) -> String {
    let files = answer["written"].as_array().unwrap().iter();
    let files: Vec<_> = files
        .filter(|file| is_compared(file[0].as_str().unwrap()))
        .collect();
    canonical(&json!([answer["error"] == "", answer["locked"], files]))
}

impl Counts {
    fn play(&mut self, name: &str, sequence: &Sequence) {
        if sequence
            .steps
            .iter()
            .any(|line| line.get("fault").is_some())
        {
            self.left_out_fault += 1;
            return;
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./".contains(c);
        let mut jobs = sequence.steps.iter().filter_map(|line| line.get("sync"));
        if jobs.any(|job| !job["asset"].as_str().unwrap().chars().all(plain)) {
            self.left_out_asset += 1;
            return;
        }

        let mut player = Player::default();
        // The runs of Go that have given our answers so far. All of them if there is `None`.
        let mut runs: Option<BTreeSet<u64>> = None;
        let (mut ordered, mut several, mut files) = (false, false, [0; 3]);
        for line in &sequence.steps {
            let text = |step: &Value| step["path"].as_str().unwrap().to_owned();
            if let Some(put) = line.get("put") {
                player.files.insert(text(put), bytes(put));
            } else if let Some(delete) = line.get("delete") {
                player.files.remove(&text(delete));
            } else if let Some(wait) = line.get("wait") {
                player.now += wait["seconds"].as_u64().unwrap();
            }
            let Some(job) = line.get("sync") else {
                continue;
            };
            let (failed, locked) = player.sync(job);
            let answers = &sequence.answers[&line["step"].as_u64().unwrap()];
            several |= answers.len() > 1;
            let different: BTreeSet<_> = answers.iter().map(compared).collect();
            ordered |= different.len() > 1;

            let mut good = BTreeSet::new();
            let mut all = false;
            let mut found = None;
            for answer in answers {
                let Some(counts) = same(answer, &player, failed, locked) else {
                    continue;
                };
                found = found.or(Some(counts));
                match answer.get("in") {
                    None => all = true,
                    Some(list) => {
                        good.extend(list.as_array().unwrap().iter().filter_map(Value::as_u64))
                    }
                }
            }
            if !all {
                runs = Some(match runs {
                    None => good,
                    Some(runs) => &runs & &good,
                });
            }
            let Some(counts) = found.filter(|_| runs.as_ref().is_none_or(|runs| !runs.is_empty()))
            else {
                println!(
                    "{name} {} step {}: no run of Go is equal",
                    sequence.id, line["step"]
                );
                self.unexplained += 1;
                return;
            };
            files
                .iter_mut()
                .zip(counts)
                .for_each(|(all, more)| *all += more);
        }
        self.several_answers += usize::from(several);
        let [equal, listed, other] = files;
        self.equal_files += equal;
        self.listed_files += listed;
        self.other_files += other;
        *(match (listed, ordered) {
            (1.., _) => &mut self.listed,
            (_, true) => &mut self.order_dependent,
            _ => &mut self.equal,
        }) += 1;
    }
}

#[test]
fn the_golden_sets_are_equal() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let golden = "crates/oas-learnd-eval/tests/golden";
    let oracle = "tools/learnd-oracle";
    let count = |folder: &str, name: &str, end: &str| {
        let steps = root.join(format!("{folder}/{name}.steps.{end}"));
        let answers = root.join(format!("{folder}/{name}.answers.{end}"));
        let mut counts = Counts::default();
        for sequence in sequences(&steps, &answers) {
            counts.play(name, &sequence);
        }
        println!("{name}: {counts:?}");
        counts
    };
    let expected = Counts {
        equal: 102,
        left_out_fault: 6,
        equal_files: 321,
        other_files: 540,
        ..Counts::default()
    };
    assert_eq!(count(golden, "01-operations", "jsonl.gz"), expected);
    let expected = Counts {
        equal: 366,
        listed: 14,
        several_answers: 12,
        left_out_asset: 120,
        equal_files: 4_339,
        listed_files: 39,
        other_files: 5_109,
        ..Counts::default()
    };
    assert_eq!(count(golden, "02-mixed", "jsonl.gz"), expected);
    let expected = Counts {
        left_out_fault: 100,
        ..Counts::default()
    };
    assert_eq!(count(golden, "03-faults", "jsonl.gz"), expected);

    let small = format!("{oracle}/small");
    for (name, files) in [
        ("01-all-sources", 1),
        ("02-half-of-the-sources", 1),
        ("03-first-sync", 2),
    ] {
        let expected = Counts {
            equal: 1,
            equal_files: files,
            other_files: files,
            ..Counts::default()
        };
        assert_eq!(count(&small, name, "jsonl"), expected);
    }
    let texts = format!("{oracle}/texts");
    let expected = Counts {
        equal: 66,
        left_out_fault: 11,
        equal_files: 91,
        other_files: 123,
        ..Counts::default()
    };
    assert_eq!(count(&texts, "07-learning", "jsonl"), expected);
    let expected = Counts {
        equal: 2,
        left_out_asset: 8,
        equal_files: 2,
        ..Counts::default()
    };
    assert_eq!(count(&texts, "09-names", "jsonl"), expected);
}
