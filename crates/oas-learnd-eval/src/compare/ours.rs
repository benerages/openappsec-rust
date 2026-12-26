//! The answers of our code to the steps of a sequence.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use oas_learn_core::{
    Budget, CarryOn, Central, Decisions, Encoding, FromFile, Limits, Monitor, ScannerState,
    StateFile, Switches, ToFile, Trust, ln, never_learned, read, write,
};
use oas_learnd::sync::{self, Done, Kind, SyncError, SyncId, SyncSettings};
use serde_json::Value;

use super::go_names::GoNames;
use super::memory::Memory;
use crate::generate::{Action, Answer, ReadKind, Step, Sync, Written};
use crate::tree::value_of;

/// The life of a lock, in seconds.
const LOCK: u64 = 300;
/// The most logarithms in one checksum.
const LOGARITHMS: u64 = 1_000_000_000;

/// Learns from one window.
pub trait Job {
    /// # Errors
    ///
    /// What stopped the job.
    fn run(
        &self,
        id: &SyncId,
        storage: &Memory,
        settings: &SyncSettings,
        stop: &AtomicBool,
    ) -> Result<Done, SyncError>;
}

/// The job of `oas-learnd`.
struct Learn;

impl Job for Learn {
    fn run(
        &self,
        id: &SyncId,
        storage: &Memory,
        settings: &SyncSettings,
        stop: &AtomicBool,
    ) -> Result<Done, SyncError> {
        sync::run(id, storage, settings, stop)
    }
}

/// Runs a sequence once with our code.
pub struct OurCode {
    job: Box<dyn Job>,
}

impl Default for OurCode {
    fn default() -> Self {
        Self::with(Learn)
    }
}

fn kind(name: &str) -> Kind {
    match name {
        "Indicators/Confidence" => Kind::IndicatorConfidence,
        "Type/Confidence" => Kind::TypeConfidence,
        "Indicators/Trust" => Kind::IndicatorTrust,
        "Type/Trust" => Kind::TypeTrust,
        "ScannersDetector" => Kind::Scanners,
        "CentralizedData" => Kind::Central,
        _ => Kind::Unknown,
    }
}

/// The file with the state, for one of the four learners.
pub fn state_path(tenant: &str, asset: &str, kind: &str) -> Option<String> {
    let name = match kind {
        "Indicators/Confidence" | "Type/Confidence" => "confidence.data",
        "Indicators/Trust" | "Type/Trust" => "data.data",
        _ => return None,
    };
    let asset = decoded(asset);
    Some(format!("{tenant}/{asset}/{kind}/remote/{name}"))
}

/// Decodes the percent escapes once. Any other `%` stays.
pub fn decoded(asset: &str) -> String {
    let bytes = asset.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut place: usize = 0;
    while let Some(byte) = bytes.get(place) {
        let digits = bytes
            .get(place.saturating_add(1)..place.saturating_add(3))
            .filter(|digits| *byte == b'%' && digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(digits.unwrap_or(*byte));
        place = place.saturating_add(if digits.is_some() { 3 } else { 1 });
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether no job has the lock, by a clock that only the step `wait` moves.
struct Locks {
    now: u64,
    taken: HashMap<(String, String, String, String), u64>,
}

impl OurCode {
    /// Uses another job, for tests.
    pub fn with(job: impl Job + 'static) -> Self {
        Self { job: Box::new(job) }
    }

    /// The number of each step that has an answer, and the answer.
    #[must_use]
    pub fn run(&self, sequence: &[Step]) -> Vec<(u64, Answer)> {
        self.run_with(sequence, &Memory::default())
    }

    /// The same, but the files of the asset have the names that Go gives them.
    pub(super) fn run_with_names_of_go(
        &self,
        sequence: &[Step],
        tenant: &str,
        asset: &str,
    ) -> Vec<(u64, Answer)> {
        let names = GoNames::new(tenant, asset, &decoded(asset));
        self.run_with(sequence, &Memory::with_names(names))
    }

    fn run_with(&self, sequence: &[Step], storage: &Memory) -> Vec<(u64, Answer)> {
        let mut locks = Locks {
            now: 0,
            taken: HashMap::new(),
        };
        let mut learn_all_paths = false;
        let mut answers = Vec::new();
        for step in sequence {
            let answer = match &step.action {
                Action::Start(start) => {
                    learn_all_paths = start.learn_all_paths;
                    continue;
                }
                Action::Put(put) => {
                    storage.put_file(&put.path, put.content.as_bytes());
                    continue;
                }
                Action::Delete(delete) => {
                    storage.delete(&delete.path);
                    continue;
                }
                Action::Fault(fault) => {
                    storage.add_fault(fault.clone());
                    continue;
                }
                Action::Wait(wait) => {
                    locks.now = locks.now.saturating_add(wait.seconds);
                    continue;
                }
                Action::Sync(sync) => self.report(sync, storage, &mut locks, learn_all_paths),
                Action::Read(file) => read_step(file.kind, file.content.as_bytes()),
                Action::Never(keys) => {
                    let value = keys.iter().map(|key| Value::Bool(never_learned(key)));
                    of_value(value.collect())
                }
                Action::Ln(numbers) => {
                    let value = numbers
                        .iter()
                        .map(|n| Value::String(hexadecimal(ln_bits(*n))));
                    of_value(value.collect())
                }
                Action::LnSum([first, last]) => logarithm_sum(*first, *last),
            };
            answers.push((step.step, answer));
        }
        answers
    }

    fn report(
        &self,
        sync: &Sync,
        storage: &Memory,
        locks: &mut Locks,
        learn_all_paths: bool,
    ) -> Answer {
        let lock = (
            sync.tenant.clone(),
            sync.asset.clone(),
            sync.kind.clone(),
            sync.window.clone(),
        );
        let since = locks.taken.get(&lock);
        if since.is_some_and(|since| locks.now.saturating_sub(*since) < LOCK) {
            storage.clear_faults(); // they are for this report
            return written(String::new(), true, Vec::new());
        }
        let id = SyncId {
            tenant: sync.tenant.clone(),
            asset: sync.asset.clone(),
            kind: kind(&sync.kind),
            window: sync.window.clone(),
        };
        let settings = SyncSettings {
            switches: Switches::GO,
            limits: Limits::DEFAULT,
            learn_all_paths,
            lock: Duration::from_secs(LOCK),
            job_time: Duration::from_secs(120),
        };
        storage.take_written();
        let result = self
            .job
            .run(&id, storage, &settings, &AtomicBool::new(false));
        storage.clear_faults();
        // the caller of a first report gets no error, and its lock stays
        let state = state_path(&sync.tenant, &sync.asset, &sync.kind);
        let first = state.is_some_and(|path| storage.has_missed(&path));
        let error = match result {
            Err(error) if !first => error.to_string(),
            _ => String::new(),
        };
        let locked = error.is_empty();
        if locked {
            locks.taken.insert(lock, locks.now);
        } else {
            locks.taken.remove(&lock);
        }
        let files = storage.take_written().into_iter().map(|(path, content)| {
            let (encoding, value) = value_of(&content);
            let path = String::from_utf8_lossy(&path).into_owned();
            Written(path, encoding.to_owned(), value)
        });
        written(error, locked, files.collect())
    }
}

fn written(error: String, locked: bool, files: Vec<Written>) -> Answer {
    Answer {
        error: Some(error),
        locked: Some(locked),
        written: Some(files),
        ..Answer::default()
    }
}

fn of_value(value: Value) -> Answer {
    Answer {
        value: Some(value),
        ..Answer::default()
    }
}

fn hexadecimal(bits: u64) -> String {
    format!("{bits:016x}")
}

#[allow(clippy::cast_precision_loss)] // as in Go: the nearest number
fn ln_bits(number: u64) -> u64 {
    ln(number as f64).to_bits()
}

/// The checksum that learning.md defines.
fn logarithm_sum(first: u64, last: u64) -> Answer {
    if last.saturating_sub(first) >= LOGARITHMS {
        return Answer {
            error: Some("too many numbers".to_owned()),
            ..Answer::default()
        };
    }
    let mut sum: u64 = 0xcbf2_9ce4_8422_2325;
    for number in first..=last {
        for byte in ln_bits(number).to_le_bytes() {
            sum = (sum ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    of_value(Value::String(hexadecimal(sum)))
}

fn read_step(kind: ReadKind, content: &[u8]) -> Answer {
    match kind {
        ReadKind::Window => read_as::<CarryOn>(content),
        ReadKind::State => read_as::<StateFile>(content),
        ReadKind::Trust => read_as::<Trust>(content),
        ReadKind::Monitor => read_as::<Monitor>(content),
        ReadKind::Scanners => read_as::<ScannerState>(content),
        ReadKind::Central => read_as::<Central>(content),
        ReadKind::Decisions => read_as::<Decisions>(content),
    }
}

/// Reads a file and writes what was understood.
fn read_as<T: FromFile + ToFile>(mut content: &[u8]) -> Answer {
    let failed = |error: String| Answer {
        error: Some(error),
        ..Answer::default()
    };
    let mut budget = Budget::new(Limits::DEFAULT);
    let (file, encoding) = match read::<T>(&mut content, &mut budget) {
        Ok(file) => file,
        Err(error) => return failed(error.to_string()),
    };
    let mut again = Vec::new();
    let result: io::Result<()> = write(&file, Encoding::Plain, &mut again);
    if let Err(error) = result {
        return failed(error.kind().to_string());
    }
    let encoding = match encoding {
        Encoding::Plain => "plain",
        Encoding::Gzip => "gzip",
    };
    Answer {
        error: Some(String::new()),
        encoding: Some(encoding.to_owned()),
        value: Some(value_of(&again).1),
        ..Answer::default()
    }
}
