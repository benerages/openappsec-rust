//! Learns from short sequences of windows.
//!
//! The state and the data that waits are written and read between the windows. The same input gives the
//! same bytes twice, also with the files in another order and with exactly the memory that is needed.
//! The levels and the set follow the rules of docs/learnd/behaviour/learning.md.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use oas_learn_core::{
    Budget, CarryOn, Decided, Decision, Decisions, Encoding, FromFile, Groups, INDICATORS, Input,
    LevelsEntry, LimitKind, Limits, Log, Output, SetEntry, State, StateFile, Suspects, Switches,
    TYPES, ToFile, Window, learn, read, write,
};

const KEYS: [&str; 10] = [
    "url_param#q",
    "body#a#b",
    "url#/a",
    "url#/a.html",
    "url#/a.html.#base64",
    "url#/a.#base64",
    "url#/.env",
    "body#/.env.html",
    "k",
    "",
];
const VALUES: [&str; 8] = [
    "",
    "unknown",
    "x",
    " x",
    "x\t",
    " ",
    "y",
    "long_random_text",
];

#[derive(Arbitrary, Clone, Debug)]
struct Entry {
    key: u8,
    value: u8,
    /// One bit for each source.
    sources: u16,
}

type File = Vec<Entry>;

#[derive(Arbitrary, Debug)]
struct Step {
    distance: i8,
    unknown: bool,
    files: Vec<File>,
}

#[derive(Arbitrary, Debug)]
struct Start {
    version: i8,
    set: Vec<(u8, Vec<u8>)>,
    levels: Vec<(u8, Vec<(u8, i16)>)>,
    last: Option<i64>,
    waiting: File,
    /// Key, value, source, and how many windows ago.
    older: Vec<(u8, u8, u8, i8)>,
}

#[derive(Arbitrary, Debug)]
struct Case {
    types: bool,
    learn_all_paths: bool,
    first: i64,
    start: Start,
    scanners: u16,
    /// Of a source or of a key, and whether the decision is `benign`.
    decisions: Vec<(bool, u8, bool)>,
    steps: Vec<Step>,
}

fn name(names: &[&'static str], number: u8) -> &'static str {
    names[usize::from(number) % names.len()]
}

fn sources(bits: u16) -> impl Iterator<Item = String> {
    (0..16)
        .filter(move |n| bits >> n & 1 == 1)
        .map(|n| n.to_string())
}

fn groups(file: &[Entry]) -> Groups {
    let mut groups = Groups::default();
    for entry in file {
        let mut id = |text: &str| groups.texts.add(text).unwrap();
        let key = id(name(&KEYS, entry.key));
        // Some keys have no values.
        let value = (entry.value < 0xf0).then(|| id(name(&VALUES, entry.value)));
        let sources: Vec<_> = sources(entry.sources).map(|source| id(&source)).collect();
        let values = groups.entries.entry(key).or_default();
        if let Some(value) = value {
            let known = values.entry(value).or_default();
            known.extend(sources);
            known.sort_unstable();
            known.dedup();
        }
    }
    groups
}

fn written<T: ToFile>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, Encoding::Plain, &mut out).expect("everything can be written");
    out
}

fn again<T: FromFile>(file: &[u8]) -> T {
    let mut budget = Budget::new(Limits::DEFAULT);
    let result = read(&mut &*file, &mut budget);
    let (value, _) = result.expect("everything that was written can be read");
    value
}

fn start_state(start: &Start) -> Vec<u8> {
    let mut state = StateFile {
        version: start.version.into(),
        last_window: start.last.unwrap_or(0),
        ..StateFile::default()
    };
    let texts = &mut state.texts;
    let set = start.set.iter().map(|(key, values)| SetEntry {
        key: texts.add(name(&KEYS, *key)).unwrap(),
        values: Some(
            values
                .iter()
                .map(|value| texts.add(name(&VALUES, *value)).unwrap())
                .collect(),
        ),
        second: 1,
    });
    state.set = Some(set.collect());
    let levels = start.levels.iter().map(|(key, levels)| {
        let key = texts.add(name(&KEYS, *key)).unwrap();
        let levels = levels.iter().map(|(value, level)| {
            let value = texts.add(name(&VALUES, *value)).unwrap();
            (value, f64::from(*level) / 8.0)
        });
        LevelsEntry {
            key,
            values: Some(levels.collect()),
        }
    });
    state.levels = Some(levels.collect());
    written(&state)
}

fn start_waiting(start: &Start, first: i64) -> Vec<u8> {
    let mut groups = groups(&start.waiting);
    let mut older: BTreeMap<_, BTreeMap<_, BTreeMap<_, _>>> = BTreeMap::new();
    for (key, value, source, distance) in &start.older {
        let mut id = |text: &str| groups.texts.add(text).unwrap();
        let (key, value) = (id(name(&KEYS, *key)), id(name(&VALUES, *value)));
        let source = id(&(source % 16).to_string());
        let window = first.saturating_sub(i64::from(*distance));
        let values = older.entry(key).or_default();
        values.entry(value).or_default().insert(source, window);
    }
    written(&CarryOn {
        log: Log { groups },
        older,
    })
}

/// Key and value -> level.
fn levels(state: &State) -> BTreeMap<(&str, &str), f64> {
    let text = |id| state.texts.get(id).unwrap();
    let levels = state.levels.iter();
    levels
        .flat_map(|(key, values)| {
            let values = values.iter();
            values.map(move |(value, level)| ((text(*key), text(*value)), *level))
        })
        .collect()
}

fn learned(state: &State) -> BTreeSet<(&str, &str)> {
    let text = |id| state.texts.get(id).unwrap();
    let set = state.set.iter();
    set.flat_map(|(key, values)| values.iter().map(move |value| (text(*key), text(*value))))
        .collect()
}

/// Neither an ending, nor white space, nor a path that is never learned.
fn is_plain((key, value): (&str, &str)) -> bool {
    !key.contains(".env")
        && !key.ends_with(".html")
        && !key.ends_with(".#base64")
        && !value.is_empty()
        && value.trim() == value
}

fn files_of(output: &Output) -> (Vec<u8>, Option<(Window, Vec<u8>)>) {
    let waiting = output.carry_on.as_ref();
    let waiting = waiting.map(|(window, data)| (*window, written(data)));
    (written(&output.state), waiting)
}

fuzz_target!(|case: Case| {
    let decisions = case.decisions.iter().map(|(is_source, number, benign)| {
        let (event_type, title) = if *is_source {
            ("source", (number % 16).to_string())
        } else {
            let key = name(&KEYS, *number);
            let title = key.split_once('#').map_or(key, |(_, title)| title);
            ("parameterName", title.to_owned())
        };
        Decision {
            decided: if *benign {
                Decided::Benign
            } else {
                Decided::Other
            },
            event_type: event_type.to_owned(),
            title,
        }
    });
    let decisions = Decisions(decisions.collect());
    let scanners = Suspects(sources(case.scanners).collect());
    let params = if case.types { &TYPES } else { &INDICATORS };

    let mut now = case.first;
    let mut state = start_state(&case.start);
    let mut waiting: BTreeMap<Window, Vec<u8>> = BTreeMap::new();
    let first = again::<StateFile>(&state).state();
    if let Some(window) = first.carried_in(Some(Window::from_number(now))) {
        waiting.insert(window, start_waiting(&case.start, now));
    }

    for step in case.steps.iter().take(8) {
        now = now.saturating_add(step.distance.into());
        let window = Window::from_number(now);
        assert_eq!(Window::parse(&window.name()), Some(window));
        let name = if step.unknown {
            "remote".to_owned()
        } else {
            window.name()
        };
        let before = again::<StateFile>(&state).state();
        let run = |files: &mut dyn Iterator<Item = &File>, name: &str, memory_bytes: u64| {
            let mut log = Log::default();
            for file in files {
                let groups = groups(file);
                log.merge(Log { groups });
            }
            let carried = before.carried_in(Window::parse(name));
            let carried = carried.and_then(|window| waiting.get(&window));
            let mut budget = Budget::new(Limits {
                memory_bytes,
                ..Limits::DEFAULT
            });
            let input = Input {
                window: name,
                log,
                carried: carried.map(|file| again(file)),
                state: before.clone(),
                decisions: &decisions,
                scanners: Some(&scanners),
                params,
                switches: &Switches::GO,
                learn_all_paths: case.learn_all_paths,
            };
            (learn(input, &mut budget), budget.used())
        };

        let (output, used) = run(&mut step.files.iter(), &name, u64::MAX);
        let output = output.ok().unwrap();
        let files = files_of(&output);
        let (other, _) = run(&mut step.files.iter().rev(), &name, u64::MAX);
        assert!(files_of(&other.ok().unwrap()) == files);
        let (exact, _) = run(&mut step.files.iter(), &name, used);
        assert!(files_of(&exact.ok().unwrap()) == files);
        if used > 0 {
            let (less, _) = run(&mut step.files.iter(), &name, used - 1);
            assert_eq!(less.err(), Some(LimitKind::Memory));
        }

        let (old, new) = (levels(&before), levels(&output.state));
        if old.values().all(|level| *level >= 0.0) {
            assert!(new.values().all(|level| *level >= 0.0));
        }
        let set = learned(&output.state);
        for name in learned(&before) {
            assert!(!is_plain(name) || set.contains(&name));
        }

        let (quiet, _) = run(&mut [].iter(), "remote", u64::MAX);
        let quiet = quiet.ok().unwrap();
        let quiet = levels(&quiet.state);
        for (name, level) in &old {
            assert!(!is_plain(*name) || quiet.get(name) == Some(level));
        }

        state = files.0;
        if let Some((window, file)) = files.1 {
            waiting.insert(window, file);
        }
    }
});
