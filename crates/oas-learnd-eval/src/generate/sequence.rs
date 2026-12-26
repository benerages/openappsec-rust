//! One sequence of steps.
//!
//! What a sequence is about depends on its number, so that each rare kind occurs often enough and no
//! two of them get into each other's way:
//!
//! | Divided by | Rest | Sequence |
//! |---|---|---|
//! | 36 | 5 | a group of values that differ only in white space |
//! | 36 | 25 | a group of keys with two endings |
//! | 10 | 4 | a fault, if they are asked for |
//! | 5 | 3 | a damaged file |
//! | 25 | 2 | a window whose number does not fit into 64 bits, at the end |
//! | 40 | 7 | 100 sources |
//!
//! The first two cannot be played, as they need many runs. All else is random. Sequences to play have
//! the asset `A`.

use oas_learn_core::never_learned;

use super::files::{self, CentralSeen, Empty, NO_TEXT, Older, Seen, StateText};
use super::{
    Action, Content, Delete, Fault, FaultKind, On, Options, Put, Read, ReadKind, Start, Step, Sync,
    Wait,
};
use crate::random::Random;

const INDICATORS: &str = "Indicators/Confidence";
const TYPES: &str = "Type/Confidence";
const TRUSTED_INDICATORS: &str = "Indicators/Trust";
const TRUSTED_TYPES: &str = "Type/Trust";
const CENTRAL: &str = "CentralizedData";
const LEARNERS: [&str; 4] = [INDICATORS, TYPES, TRUSTED_INDICATORS, TRUSTED_TYPES];

const TOO_LARGE: &str = "window_9223372036854775807_1";

const KEYS: [&str; 13] = [
    "url_param#q",
    "url_param#id",
    "header#x-a",
    "body#k",
    "cookie#s",
    "url#/a",
    "url#/a.html",
    "url#/b",
    "url#/b.#base64",
    "url_param#first name",
    "url_param#gr\u{fc}n",
    "url_param#k\u{f8ff}",
    "body",
];
/// Paths that are never learned, and two that look like them.
const NEVER: [&str; 10] = [
    "url#/.env",
    "body#/.env",
    "url#/.git/config",
    "url#/.ssh/id_rsa",
    "url#/.env.#base64",
    "url#/.env.html",
    "url#/.aws/credentials",
    "url#/.environment",
    "url#/%2eenv",
    "url#/a/../.git/config",
];
const INDICATOR_NAMES: [&str; 8] = [
    "x",
    "y",
    "probing",
    "os_cmd",
    " pad",
    "a b",
    "\u{e9}t\u{e9}",
    "v\u{f8ff}",
];
const TYPE_NAMES: [&str; 6] = [
    "long_random_text",
    "email_address",
    "html_input",
    "url",
    "free text",
    "\u{e9}t\u{e9}",
];
const LEVELS: [&str; 15] = [
    "0",
    "12.5",
    "25",
    "30",
    "50",
    "74.99999999999999",
    "75",
    "80",
    "99.99999999999999",
    "100",
    "100.00000000000001",
    "112.5",
    "-20",
    "-1680",
    "1e-7",
];
/// Sources of the key and of the value: enough of them, too few, and ratios next to 0.25 and 0.8.
const COUNTS_OF_3: [(usize, usize); 29] = [
    (3, 3),
    (3, 3),
    (3, 3),
    (3, 3),
    (3, 3),
    (3, 3),
    (3, 3),
    (4, 4),
    (3, 2),
    (3, 1),
    (3, 0),
    (4, 1),
    (4, 3),
    (5, 1),
    (5, 4),
    (6, 3),
    (7, 2),
    (9, 9),
    (9, 7),
    (10, 8),
    (10, 10),
    (11, 9),
    (11, 3),
    (1, 1),
    (1, 1),
    (2, 2),
    (2, 1),
    (0, 1),
    (0, 2),
];
const COUNTS_OF_10: [(usize, usize); 21] = [
    (10, 10),
    (10, 10),
    (10, 10),
    (10, 10),
    (10, 10),
    (11, 11),
    (11, 11),
    (10, 9),
    (10, 8),
    (11, 9),
    (11, 3),
    (12, 3),
    (13, 3),
    (12, 0),
    (9, 9),
    (9, 7),
    (4, 4),
    (3, 3),
    (2, 1),
    (1, 1),
    (0, 2),
];
const NO_TEXTS: [&[u8]; 4] = [b"\xff", b"\xed\xa0\x80", b"\xe2\x82", b"\xf0\x9f\x98"];
const SPECIAL_ASSETS: [&str; 6] = ["a/b", "a+b", "a%2Fb", "a#b", "a&b", "shop/a+b"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failing {
    OneFileGone,
    AllFilesGone,
    ScannerState,
    ScannerWindow,
    Write,
    List,
    Other,
}

/// The steps of the sequence with this number.
pub fn sequence(options: &Options, id: u64) -> Vec<Step> {
    let mut maker = Maker::new(options, id);
    if !options.playable && id % 36 == 5 {
        maker.white_space(id / 36);
    } else if !options.playable && id % 36 == 25 {
        maker.endings();
    } else {
        maker.ordinary(options.faults);
    }
    maker.steps
}

struct Maker {
    random: Random,
    id: u64,
    playable: bool,
    steps: Vec<Step>,
    /// The asset as the agent sends it, and the first two parts of the names of files.
    asset: &'static str,
    base: String,
    /// The number of the last window.
    now: i64,
    keys: Vec<&'static str>,
    /// How many of 100 files are packed.
    gzip: u64,
    no_text: &'static [u8],
    empty: Empty,
    /// The beginning of the name of a source.
    source: &'static str,
    /// A source that looks like a scanner, if there is one.
    scanner: Option<String>,
    /// Which agents have an instance in their names.
    instance: usize,
}

fn has_levels(kind: &str) -> bool {
    kind == INDICATORS || kind == TYPES
}

fn name_of(number: i64) -> String {
    format!("window_{}_{}", number / 12, number % 12)
}

fn signed(number: u64) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

impl Maker {
    fn new(options: &Options, id: u64) -> Self {
        let mut random = Random::new(options.seed, id);
        let day = match random.below(3) {
            0 => random.between(1, 3),
            1 => random.between(100, 999),
            _ => random.between(20_000, 80_000),
        };
        let now = signed(day.saturating_mul(12).saturating_add(random.below(12)));
        let gzip = random.pick(&[0, 0, 0, 0, 0, 0, 0, 30, 30, 100]);
        let empty = random.pick(&[Empty::List, Empty::List, Empty::Null, Empty::Missing]);
        let no_text = random.pick(&NO_TEXTS);
        let instance = random.size(0, 7);
        let source = random.pick(&["", "", "", "", "192.0.2.", "2001:db8::", "s ", "\u{fc}"]);
        Self {
            random,
            id,
            playable: options.playable,
            steps: Vec::new(),
            asset: "A",
            base: "T/A".to_owned(),
            now,
            keys: Vec::new(),
            gzip,
            no_text,
            empty,
            source,
            scanner: None,
            instance,
        }
    }

    // --- steps ---

    fn add(&mut self, action: Action) {
        self.steps.push(Step {
            id: self.id,
            step: u64::try_from(self.steps.len()).unwrap_or(u64::MAX),
            action,
        });
    }

    fn start(&mut self, runs: Option<u32>, learn_all_paths: bool) {
        if runs.is_some() || learn_all_paths {
            self.add(Action::Start(Start {
                runs,
                learn_all_paths,
            }));
        }
    }

    fn content(&mut self, file: &str, packed: bool) -> Content {
        let bytes = files::bytes(file, self.no_text);
        if packed {
            return Content::Bytes(files::gzip(&bytes));
        }
        match String::from_utf8(bytes) {
            Ok(text) => Content::Text(text),
            Err(error) => Content::Bytes(error.into_bytes()),
        }
    }

    fn put_as(&mut self, path: String, file: &str, packed: bool) {
        let content = self.content(file, packed);
        self.add(Action::Put(Put { path, content }));
    }

    fn put(&mut self, path: String, file: &str) {
        let packed = self.random.chance(self.gzip);
        self.put_as(path, file, packed);
    }

    fn sync(&mut self, kind: &str, window: &str) {
        self.add(Action::Sync(Sync {
            tenant: "T".to_owned(),
            asset: self.asset.to_owned(),
            kind: kind.to_owned(),
            window: window.to_owned(),
        }));
    }

    fn fault(&mut self, on: On, path: String, kind: FaultKind) {
        self.add(Action::Fault(Fault { on, path, kind }));
    }

    // --- names ---

    fn state_path(&self, kind: &str, folder: &str) -> String {
        let name = if has_levels(kind) {
            "confidence.data"
        } else {
            "data.data"
        };
        format!("{}/{kind}/{folder}/{name}", self.base)
    }

    fn scanner_state_path(&self) -> String {
        format!("{}/ScannersDetector/remote/state.data", self.base)
    }

    fn waiting_path(&self, kind: &str, window: i64) -> String {
        let window = name_of(window);
        format!("{}/{kind}/{window}/msrv/carry-on.data", self.base)
    }

    fn decisions_path(&self) -> String {
        format!("{}/tuning/decisions.data", self.base)
    }

    fn sources(&self, first: usize, count: usize) -> Vec<String> {
        let names = (0..count).map(|place| {
            let number = first.saturating_add(place).saturating_add(1);
            format!("{}{number}", self.source)
        });
        names.collect()
    }

    fn choose_keys(&mut self) {
        let mut keys = KEYS.to_vec();
        // sent as bytes that are no text, so the whole file is in base64
        if !self.random.chance(20) {
            keys.retain(|key| !key.contains(NO_TEXT));
        }
        self.random.shuffle(&mut keys);
        keys.truncate(self.random.pick(&[1, 1, 2, 2, 3]));
        if let Some(whole) = keys.iter().find_map(|key| match *key {
            "url#/a.html" => Some("url#/a"),
            "url#/b.#base64" => Some("url#/b"),
            _ => None,
        }) && !keys.contains(&whole)
        {
            keys.push(whole);
        }
        if self.random.chance(12) {
            keys.push(self.random.pick(&NEVER));
        }
        self.keys = keys;
    }

    fn value_names(&mut self, kind: &str, count: usize) -> Vec<&'static str> {
        let mut names = if kind == INDICATORS || kind == TRUSTED_INDICATORS {
            INDICATOR_NAMES.to_vec()
        } else {
            TYPE_NAMES.to_vec()
        };
        if self.random.chance(85) {
            names.truncate(2);
        }
        names.retain(|name| !name.contains(NO_TEXT) || self.id.is_multiple_of(8));
        self.random.shuffle(&mut names);
        names.truncate(count);
        names
    }

    // --- content ---

    /// What was seen in a window: each key with its values and sources, over all agents.
    fn seen(&mut self, kind: &str, large: bool) -> Vec<Seen> {
        let mut all = Vec::new();
        let first = self.random.pick(&[0, 0, 0, 0, 0, 1, 2, 5]);
        for key in self.keys.clone() {
            let mut entry = Seen {
                key: key.to_owned(),
                values: Vec::new(),
            };
            if self.random.chance(4) {
                all.push(entry); // a key without values
                continue;
            }
            if self.random.chance(15) {
                continue;
            }
            let count = self.random.pick(&[1, 1, 1, 2, 2, 3]);
            let names = self.value_names(kind, count);
            let mut total = 0;
            for name in names {
                let (of_key, of_value) = if large {
                    (100, self.random.pick(&[100, 100, 25, 79, 80]))
                } else if kind == TYPES {
                    self.random.pick(&COUNTS_OF_10)
                } else {
                    self.random.pick(&COUNTS_OF_3)
                };
                if entry.values.is_empty() {
                    total = of_key;
                }
                let sources = self.sources(first, of_value);
                entry.values.push((name.to_owned(), sources));
            }
            let null = if kind == TYPES { "unknown" } else { "" };
            if total > 0 && self.random.chance(95) {
                let sources = self.sources(first, total);
                entry.values.insert(0, (null.to_owned(), sources));
            }
            if self.random.chance(5) {
                entry.values.truncate(1); // exactly one value
            }
            self.random.shuffle(&mut entry.values);
            all.push(entry);
        }
        all
    }

    /// Gives each source of each value to one agent, or to two.
    fn divide(&mut self, seen: &[Seen], agents: usize) -> Vec<Vec<Seen>> {
        let mut files = vec![Vec::new(); agents];
        for entry in seen {
            for (number, file) in files.iter_mut().enumerate() {
                let mut part = Seen {
                    key: entry.key.clone(),
                    values: Vec::new(),
                };
                for (value, sources) in &entry.values {
                    let mut mine = Vec::new();
                    for (place, source) in sources.iter().enumerate() {
                        let owner = place.checked_rem(agents).unwrap_or(0);
                        if owner == number || self.random.chance(5) {
                            mine.push(source.clone());
                        }
                    }
                    if !mine.is_empty() || (sources.is_empty() && number == 0) {
                        part.values.push((value.clone(), mine));
                    }
                }
                if !part.values.is_empty() || (entry.values.is_empty() && number == 0) {
                    file.push(part);
                }
            }
        }
        files
    }

    fn central_seen(&mut self, large: bool) -> Vec<CentralSeen> {
        let mut all = Vec::new();
        for key in self.keys.clone() {
            if self.random.chance(15) {
                continue;
            }
            let (total, some) = if large {
                (100, 100)
            } else if self.random.chance(40) {
                self.random.pick(&COUNTS_OF_10)
            } else {
                self.random.pick(&COUNTS_OF_3)
            };
            let mut entry = CentralSeen {
                key: key.to_owned(),
                total: self.sources(0, total),
                ..CentralSeen::default()
            };
            let count = self.random.size(0, 2);
            for name in self.value_names(INDICATORS, count) {
                let sources = self.sources(0, some);
                entry.indicators.push((name.to_owned(), sources));
            }
            let count = self.random.size(0, 2);
            for name in self.value_names(TYPES, count) {
                let count = self.random.pick(&[some, some, 1, 0]);
                entry.types.push((name.to_owned(), self.sources(0, count)));
            }
            all.push(entry);
        }
        all
    }

    fn central_file(&mut self, large: bool) -> String {
        match self.random.below(100) {
            0..=3 if !large => "{}".to_owned(),
            4..=7 if !large => "{\"unifiedIndicators\":null}".to_owned(),
            _ => {
                let seen = self.central_seen(large);
                let count = self.random.pick(&[0, 0, 1, 2, 3]);
                let first = self.random.size(0, 2);
                files::central(&self.sources(first, count), &seen)
            }
        }
    }

    fn monitor_file(&mut self, scanner: bool) -> String {
        let mut sources = Vec::new();
        if scanner && let Some(name) = self.scanner.clone() {
            let found = self.random.pick(&["x", "probing", "os_cmd"]).to_owned();
            let keys = ["url_param#q", "url_param#id", "body#k", "header#x-a"];
            let count = self.random.size(3, 4);
            let keys = keys.iter().take(count);
            let values = keys.map(|key| ((*key).to_owned(), vec![found.clone()]));
            sources.push(Seen {
                key: name,
                values: values.collect(),
            });
        }
        // the usual source has different indicators for each key, or few keys
        if sources.is_empty() || self.random.chance(30) {
            let mut values = vec![("url_param#q".to_owned(), vec!["x".to_owned()])];
            if self.random.chance(50) {
                let both = vec!["x".to_owned(), "y".to_owned()];
                values.push(("url_param#id".to_owned(), both));
            }
            let key = format!("{}20", self.source);
            sources.push(Seen { key, values });
        }
        files::monitor(&sources)
    }

    fn scanner_state(&mut self) -> String {
        let count = self.random.size(0, 5);
        let mut windows = Vec::new();
        for _ in 0..count {
            let name = format!("{}{}", self.source, self.random.size(1, 4));
            let keys = self.random.size(0, 3);
            let keys = ["url_param#q", "url_param#id", "body#k"].iter().take(keys);
            let values = keys.map(|key| ((*key).to_owned(), vec!["x".to_owned()]));
            windows.push(vec![Seen {
                key: name,
                values: values.collect(),
            }]);
        }
        files::scanners(&windows)
    }

    fn state(&mut self, kind: &str, agent: bool) -> StateText {
        let mut state = StateText::default();
        let mut keys = self.keys.clone();
        if agent && self.random.chance(40) {
            let never = self.random.pick(&NEVER);
            if !keys.contains(&never) {
                keys.push(never);
            }
        }
        for key in keys {
            let count = self.random.size(1, 3);
            let mut levels = Vec::new();
            let mut learned = Vec::new();
            for value in self.value_names(kind, count) {
                let level = self.random.pick(&LEVELS);
                if level.starts_with("10") || self.random.chance(10) {
                    learned.push(value.to_owned());
                }
                levels.push((value.to_owned(), level));
            }
            if !learned.is_empty() {
                let second = if agent {
                    self.random.pick(&[7, 48_036, 1_767_322_800])
                } else {
                    0
                };
                state.set.push((key.to_owned(), learned, second));
            }
            state.levels.push((key.to_owned(), levels));
        }
        state
    }

    fn state_file(&mut self, kind: &str, agent: bool) -> String {
        if has_levels(kind) {
            files::state(&self.state(kind, agent))
        } else {
            files::trust(&self.seen(kind, false), self.empty)
        }
    }

    fn decisions_file(&mut self, benign: bool) -> String {
        let mut all = Vec::new();
        let count = self.random.size(1, 2);
        for _ in 0..count {
            let kinds = ["parameterName", "parametername", "source", "Source"];
            let kind = self.random.pick(&kinds);
            let title = if kind.eq_ignore_ascii_case("source") {
                match &self.scanner {
                    Some(name) => name.clone(),
                    None => format!("{}{}", self.source, self.random.size(1, 3)),
                }
            } else {
                let key = self.random.pick(&self.keys);
                key.split_once('#').map_or(key, |(_, name)| name).to_owned()
            };
            let decision = if benign {
                "benign"
            } else {
                self.random.pick(&["malicious", "dismiss", "Benign"])
            };
            all.push((decision, kind, title));
        }
        if !benign && self.random.chance(30) {
            all.clear();
        }
        files::decisions(&all)
    }

    // --- parts of a sequence ---

    /// The files of a window. Gives their names.
    fn window_files(
        &mut self,
        kind: &str,
        window: &str,
        agents: usize,
        large: bool,
    ) -> Vec<String> {
        let folder = format!("{}/{kind}/{window}", self.base);
        let mut names: Vec<String> = Vec::new();
        for number in 1..=agents {
            // the same agent has the same name in all windows
            let instance = if number % 4 == self.instance {
                "/i1"
            } else {
                ""
            };
            names.push(format!("{folder}/agent-{number}{instance}"));
        }
        self.random.shuffle(&mut names);
        let mut paths = Vec::new();
        if kind == CENTRAL {
            for name in names {
                let path = format!("{name}/data.data");
                let file = self.central_file(large);
                self.put(path.clone(), &file);
                paths.push(path);
            }
            return paths;
        }
        let seen = self.seen(kind, large);
        let parts = self.divide(&seen, agents);
        for (name, seen) in names.into_iter().zip(parts) {
            if !has_levels(kind) {
                let path = format!("{name}/data.data");
                self.put(path.clone(), &files::trust(&seen, self.empty));
                paths.push(path);
                continue;
            }
            let (first, second) = seen.split_at(seen.len().div_ceil(2));
            let more = !second.is_empty() && self.random.chance(40);
            let first = if more { first } else { &seen[..] };
            let path = format!("{name}/data.data0");
            self.put(path.clone(), &files::window(first, &[], self.empty));
            paths.push(path);
            if more {
                let path = format!("{name}/data.data1");
                self.put(path.clone(), &files::window(second, &[], self.empty));
                paths.push(path);
            }
        }
        paths
    }

    /// Data that waits, put there as if a job had written it.
    fn waiting(&mut self, kind: &str, window: i64, last: i64) {
        let mut seen = self.seen(kind, false);
        let mut older: Vec<Older> = Vec::new();
        for entry in &mut seen {
            for (value, sources) in &mut entry.values {
                sources.truncate(2);
                for source in sources.iter() {
                    if self.random.chance(30) {
                        let back = signed(self.random.pick(&[1, 5, 12, 13, 14]));
                        let number = last.saturating_sub(back).max(12);
                        let source = source.clone();
                        older.push((entry.key.clone(), value.clone(), source, number));
                    }
                }
            }
            entry.values.retain(|(_, sources)| !sources.is_empty());
        }
        let path = self.waiting_path(kind, window);
        let file = files::window(&seen, &older, self.empty);
        self.put(path, &file);
    }

    /// The files that are there before the first window, which is the one after `now`.
    fn first_state(&mut self, kind: &str) {
        let choice = self.random.below(100);
        let packed = self.random.chance(25);
        if !has_levels(kind) {
            if choice < 40 {
                let folder = self.random.pick(&["remote", "processed"]);
                let file = self.state_file(kind, false);
                self.put_as(self.state_path(kind, folder), &file, packed);
            }
            return;
        }
        match choice {
            0..30 => {}
            30..52 => {
                let file = self.state_file(kind, true);
                self.put_as(self.state_path(kind, "processed"), &file, packed);
            }
            52..68 => {
                let mut state = self.state(kind, false);
                state.version = self.random.pick(&[None, Some(0)]);
                if self.random.chance(30) {
                    state.last_window = Some(self.now);
                }
                self.put_as(
                    self.state_path(kind, "remote"),
                    &files::state(&state),
                    packed,
                );
                if self.random.chance(60) {
                    let file = self.state_file(kind, true);
                    self.put(self.state_path(kind, "processed"), &file);
                }
            }
            _ => {
                let mut state = self.state(kind, false);
                state.version = Some(self.random.pick(&[1, 1, 1, 1, 1, 1, 1, 1, 2]));
                let back = signed(self.random.pick(&[0, 0, 0, 1, 4, 11, 12, 13]));
                let last = self.now.saturating_sub(back).max(12);
                let known = self.random.chance(55);
                state.last_window = known.then_some(last);
                self.put_as(
                    self.state_path(kind, "remote"),
                    &files::state(&state),
                    packed,
                );
                if self.random.chance(35) {
                    let next = if known { last } else { self.now };
                    self.waiting(kind, next.saturating_add(1), next);
                }
            }
        }
    }

    /// Steps that have nothing to do with the storage.
    fn other_steps(&mut self) {
        match self.random.below(10) {
            0 => {
                let mut keys = NEVER.to_vec();
                keys.extend(KEYS.iter().filter(|key| !key.contains(NO_TEXT)));
                keys.extend([
                    "body#/.env.#base64.#base64",
                    "url#/..;/.env",
                    "url#/.ENV",
                    "url#/%252eenv",
                    "url#/.\u{212a}ube/config",
                    "url#/user/project.git/config",
                    "url#/%2essh/100%",
                    "url#/.git\\config",
                ]);
                self.random.shuffle(&mut keys);
                let count = self.random.size(1, 8);
                let keys = keys.iter().take(count).map(|key| (*key).to_owned());
                self.add(Action::Never(keys.collect()));
            }
            1 => {
                let count = self.random.size(1, 6);
                let numbers = (0..count).map(|_| match self.random.below(3) {
                    0 => self.random.between(1, 100),
                    1 => self.random.between(1, 100_000),
                    _ => self.random.between(1, 1 << 53),
                });
                let numbers = numbers.collect();
                self.add(Action::Ln(numbers));
            }
            2 => {
                let first = self.random.between(1, 100_000);
                let last = first.saturating_add(self.random.below(1000));
                self.add(Action::LnSum([first, last]));
            }
            _ => self.read_step(),
        }
    }

    fn read_step(&mut self) {
        let kinds = [
            Some(ReadKind::Window),
            Some(ReadKind::State),
            Some(ReadKind::Trust),
            Some(ReadKind::Monitor),
            Some(ReadKind::Scanners),
            Some(ReadKind::Central),
            Some(ReadKind::Decisions),
        ];
        let kind = self.random.pick(&kinds).unwrap_or(ReadKind::Window);
        let file = self.file_of(kind);
        let packed = self.random.chance(30);
        let content = self.content(&file, packed);
        let content = match content {
            content if self.random.chance(60) => content,
            content => self.damaged(content.as_bytes()),
        };
        self.add(Action::Read(Read { kind, content }));
    }

    fn file_of(&mut self, kind: ReadKind) -> String {
        match kind {
            ReadKind::Window => files::window(&self.seen(INDICATORS, false), &[], self.empty),
            ReadKind::State => self.state_file(INDICATORS, true),
            ReadKind::Trust => self.state_file(TRUSTED_TYPES, true),
            ReadKind::Monitor => self.monitor_file(true),
            ReadKind::Scanners => self.scanner_state(),
            ReadKind::Central => self.central_file(false),
            ReadKind::Decisions => {
                let benign = self.random.chance(50);
                self.decisions_file(benign)
            }
        }
    }

    /// The bytes of a file that no service can read.
    fn damaged(&mut self, good: &[u8]) -> Content {
        let bytes = match self.random.below(6) {
            0 => Vec::new(),
            1 => {
                // without the end. At least the last byte of the JSON is missing
                let left = good.len().saturating_sub(self.random.size(9, 30));
                let left = if good.starts_with(b"\x1f\x8b") {
                    left.min(self.random.size(1, 9))
                } else {
                    left.max(1)
                };
                good.get(..left).unwrap_or_default().to_vec()
            }
            2 => [good, &b"0123456789"[..]].concat(),
            3 => b"[]".to_vec(),
            4 => {
                // a checksum that does not match
                let mut packed = files::gzip(good);
                let place = packed.len().saturating_sub(8);
                if let Some(byte) = packed.get_mut(place) {
                    *byte ^= 1;
                }
                packed
            }
            _ => {
                // a known field with another kind of value
                let fields = [
                    "window_logger",
                    "confidence_set",
                    "logger",
                    "monitor",
                    "LastMonitors",
                    "unifiedIndicators",
                    "decisions",
                ];
                let fields = fields.map(|field| format!("\"{field}\":7"));
                format!("{{{}}}", fields.join(",")).into_bytes()
            }
        };
        match String::from_utf8(bytes) {
            Ok(text) => Content::Text(text),
            Err(error) => Content::Bytes(error.into_bytes()),
        }
    }

    // --- whole sequences ---

    fn ordinary(&mut self, faults: bool) {
        let id = self.id;
        let failing = (faults && id % 10 == 4).then_some(match (id / 10) % 7 {
            0 => Failing::OneFileGone,
            1 => Failing::AllFilesGone,
            2 => Failing::ScannerState,
            3 => Failing::ScannerWindow,
            4 => Failing::Write,
            5 => Failing::List,
            _ => Failing::Other,
        });
        let damaged = (id % 5 == 3).then_some(match (id / 5) % 7 {
            0 => ReadKind::Window,
            1 => ReadKind::State,
            2 => ReadKind::Trust,
            3 => ReadKind::Monitor,
            4 => ReadKind::Scanners,
            5 => ReadKind::Central,
            _ => ReadKind::Decisions,
        });
        let too_large = id % 25 == 2;
        let kinds = self.choose_types(failing, damaged, too_large);
        let central = kinds == [CENTRAL];

        let special = !self.playable && failing.is_none() && damaged.is_none() && !too_large;
        if special && self.random.chance(38) {
            self.asset = self.random.pick(&SPECIAL_ASSETS);
            if central && self.asset.contains('#') {
                // for Go all four states would be one file, and the last part would win
                self.asset = "a/b";
            }
            self.base = format!("T/{}", self.asset.replace("%2F", "/"));
        }
        self.choose_keys();
        if self.random.chance(35) {
            let number = self.random.size(1, 3);
            self.scanner = Some(format!("{}{number}", self.source));
        }
        let learn_all_paths = !self.playable && self.random.chance(6);
        if learn_all_paths && !self.keys.iter().any(|key| never_learned(key)) {
            // without such a path, the setting would change nothing
            let mut never = NEVER.to_vec();
            never.retain(|key| never_learned(key));
            self.keys.push(self.random.pick(&never));
        }
        let runs = (central && failing.is_some()).then_some(64);
        self.start(runs, learn_all_paths);
        self.beginning(&kinds, central);
        self.rounds(&kinds, failing, damaged);
        if too_large {
            self.too_large(&kinds);
        }
    }

    fn choose_types(
        &mut self,
        failing: Option<Failing>,
        damaged: Option<ReadKind>,
        too_large: bool,
    ) -> Vec<&'static str> {
        let one = match (failing, damaged) {
            (Some(Failing::ScannerState | Failing::ScannerWindow), _)
            | (_, Some(ReadKind::Monitor | ReadKind::Scanners)) => INDICATORS,
            // with centralised data, these show the order of its parts
            (Some(Failing::Write | Failing::Other), _) => {
                let kinds = [CENTRAL, CENTRAL, INDICATORS, TYPES, TRUSTED_INDICATORS];
                self.random.pick(&kinds)
            }
            (_, Some(ReadKind::Window | ReadKind::State)) => {
                self.random.pick(&[INDICATORS, INDICATORS, TYPES])
            }
            (_, Some(ReadKind::Trust)) => self.random.pick(&[TRUSTED_INDICATORS, TRUSTED_TYPES]),
            (_, Some(ReadKind::Central)) => CENTRAL,
            (_, Some(ReadKind::Decisions)) => self.random.pick(&[INDICATORS, TYPES, CENTRAL]),
            _ if too_large => self.random.pick(&[INDICATORS, INDICATORS, TYPES]),
            _ => match self.random.below(100) {
                0..38 => INDICATORS,
                38..58 => TYPES,
                58..65 => TRUSTED_INDICATORS,
                65..72 => TRUSTED_TYPES,
                72..92 => CENTRAL,
                _ => return LEARNERS.to_vec(),
            },
        };
        vec![one]
    }

    fn beginning(&mut self, kinds: &[&'static str], central: bool) {
        if central {
            if self.random.chance(35) {
                return;
            }
            for kind in LEARNERS {
                if self.random.chance(60) {
                    self.first_state(kind);
                }
            }
        } else {
            for kind in kinds {
                self.first_state(kind);
            }
        }
        if (central || kinds.contains(&INDICATORS)) && self.random.chance(25) {
            let file = self.scanner_state();
            self.put(self.scanner_state_path(), &file);
        }
    }

    fn rounds(
        &mut self,
        kinds: &[&'static str],
        failing: Option<Failing>,
        damaged: Option<ReadKind>,
    ) {
        let rounds = if kinds.len() > 1 {
            self.random.size(3, 4)
        } else {
            self.random.size(9, 13)
        };
        let fails = self.random.size(0, rounds.saturating_sub(1));
        let breaks = self.random.size(0, 2);
        let grows = self.random.size(0, 2);
        let scans = self.random.size(0, 2);
        let decides = self
            .random
            .chance(if self.scanner.is_some() { 50 } else { 30 });
        let mut benign = false;
        for round in 0..rounds {
            let scanned = round == scans && self.scanner.is_some();
            if decides && (self.random.chance(40) || (scanned && !benign)) {
                benign = !benign;
                let file = self.decisions_file(benign);
                self.put(self.decisions_path(), &file);
            }
            if !self.playable && self.random.chance(6) {
                self.other_steps();
            }
            if self.random.chance(2) {
                let kind = self
                    .random
                    .pick(&["ScannersDetector", "Tokenizer", "indicators/Trust"]);
                let window = name_of(self.now);
                self.sync(kind, &window);
            } else if self.random.chance(1) {
                let window = name_of(self.now);
                self.sync("ScannersDetector", &window);
            }
            let broken = damaged.filter(|_| round == breaks);
            let fault = failing.filter(|_| round == fails);
            let large = round == grows && self.id % 40 == 7;
            if let Some(kind) = broken {
                self.broken_round(kinds, kind);
            } else if let Some(fault) = fault {
                self.failing_round(kinds, fault);
            } else {
                self.round(kinds, round == 0 || large, large, round == scans);
            }
        }
    }

    fn agents(&mut self) -> usize {
        self.random
            .pick(&[1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 3, 3, 4, 5, 6])
    }

    fn monitor(&mut self, kinds: &[&'static str], window: &str, scanner: bool) {
        if kinds.contains(&INDICATORS) && (scanner || self.random.chance(25)) {
            let path = format!("{}/ScannersDetector/{window}/agent-1/data.data", self.base);
            let file = self.monitor_file(scanner);
            self.put(path, &file);
        }
    }

    /// One window, reported for each type.
    fn round(&mut self, kinds: &[&'static str], ahead: bool, large: bool, scanner: bool) {
        let choice = if ahead { 0 } else { self.random.below(100) };
        let last = name_of(self.now);
        let window = match choice {
            0..56 => {
                self.now = self.now.saturating_add(1);
                name_of(self.now)
            }
            56..77 => {
                let gap = signed(self.random.between(2, 14));
                self.now = self.now.saturating_add(gap);
                name_of(self.now)
            }
            77..84 => {
                let back = signed(self.random.pick(&[1, 1, 1, 2, 3, 5, 12, 13, 14, 15]));
                name_of(self.now.saturating_sub(back).max(12))
            }
            84..89 => {
                // the same again, while the lock is taken
                for kind in kinds {
                    self.sync(kind, &last);
                }
                return;
            }
            89..94 if !self.playable => {
                let seconds = self.random.pick(&[299, 300, 300, 300, 1000]);
                self.add(Action::Wait(Wait { seconds }));
                last
            }
            _ => {
                let names = ["remote", "window_1", "window_x_1", "abc_1_2"];
                self.random.pick(&names).to_owned()
            }
        };
        self.monitor(kinds, &window, scanner);
        for kind in kinds {
            if !ahead && self.random.chance(5) {
                self.sync(kind, &window); // no file at all, unless an earlier step has put one
                continue;
            }
            let agents = self.agents();
            let paths = self.window_files(kind, &window, agents, large);
            if !self.playable
                && self.random.chance(4)
                && let Some(path) = paths.into_iter().next()
            {
                self.add(Action::Delete(Delete { path })); // it has expired
            }
            self.sync(kind, &window);
        }
    }

    /// A window with one damaged file, and the next one with a good file in its place.
    fn broken_round(&mut self, kinds: &[&'static str], damaged: ReadKind) {
        self.now = self.now.saturating_add(1);
        let window = name_of(self.now);
        let kind = kinds.first().copied().unwrap_or(INDICATORS);
        let agents = self.random.size(1, 2);
        let mut paths = self.window_files(kind, &window, agents, false);
        let own = paths.pop().unwrap_or_default();
        let first = self.random.chance(50);
        let path = match damaged {
            ReadKind::Window if first => self.waiting_path(kind, self.now),
            ReadKind::Trust if first => own,
            ReadKind::Window | ReadKind::Central => own,
            ReadKind::State | ReadKind::Trust => {
                let folder = self.random.pick(&["remote", "remote", "processed"]);
                self.state_path(kind, folder)
            }
            ReadKind::Monitor => {
                format!("{}/ScannersDetector/{window}/agent-1/data.data", self.base)
            }
            ReadKind::Scanners => self.scanner_state_path(),
            ReadKind::Decisions => self.decisions_path(),
        };
        let good = match damaged {
            ReadKind::State => self.state_file(kind, false),
            ReadKind::Window => files::window(&self.seen(kind, false), &[], self.empty),
            other => self.file_of(other),
        };
        let content = self.damaged(good.as_bytes());
        self.add(Action::Put(Put {
            path: path.clone(),
            content,
        }));
        self.sync(kind, &window);
        self.put(path, &good);
        self.sync(kind, &window);
    }

    fn failing_round(&mut self, kinds: &[&'static str], failing: Failing) {
        self.now = self.now.saturating_add(1);
        let window = name_of(self.now);
        let kind = self.random.pick(kinds);
        let agents = match failing {
            Failing::OneFileGone => self.random.size(2, 4),
            Failing::AllFilesGone => 1,
            _ => self.agents(),
        };
        if failing == Failing::ScannerWindow {
            let path = format!("{}/ScannersDetector/{window}/agent-1/data.data", self.base);
            let file = self.monitor_file(true);
            self.put(path.clone(), &file);
            self.window_files(kind, &window, agents, false);
            self.fault(On::Get, path, FaultKind::Error);
            self.sync(kind, &window);
            return;
        }
        if failing == Failing::AllFilesGone {
            // one file only, also for a type that can have several parts
            let seen = self.seen(kind, false);
            let file = match kind {
                CENTRAL => self.central_file(false),
                kind if has_levels(kind) => files::window(&seen, &[], self.empty),
                _ => files::trust(&seen, self.empty),
            };
            let path = format!("{}/{kind}/{window}/agent-1/data.data", self.base);
            self.put(path.clone(), &file);
            self.fault(On::Get, path, FaultKind::Missing);
            self.sync(kind, &window);
            return;
        }
        self.monitor(kinds, &window, false);
        let paths = self.window_files(kind, &window, agents, false);
        let one = paths.into_iter().next().unwrap_or_default();
        // the learner that has the state, also for centralised data
        let learner = if kind == CENTRAL {
            self.random.pick(&LEARNERS)
        } else {
            kind
        };
        let scanners = kind == CENTRAL || kind == INDICATORS;
        let (on, path, how) = match failing {
            Failing::OneFileGone | Failing::AllFilesGone => (On::Get, one, FaultKind::Missing),
            Failing::ScannerState | Failing::ScannerWindow => {
                (On::Get, self.scanner_state_path(), FaultKind::Error)
            }
            Failing::Write => {
                let path = match self.random.below(4) {
                    0 if scanners => self.scanner_state_path(),
                    1 if has_levels(learner) => {
                        self.waiting_path(learner, self.now.saturating_add(1))
                    }
                    _ => self.state_path(learner, "remote"),
                };
                (On::Put, path, FaultKind::Error)
            }
            Failing::List => {
                let how = self
                    .random
                    .pick(&[Some(FaultKind::Missing), Some(FaultKind::Error)]);
                let kind = if kind == INDICATORS && self.random.chance(30) {
                    "ScannersDetector"
                } else {
                    kind
                };
                let path = format!("{}/{kind}/{window}/", self.base);
                (On::List, path, how.unwrap_or(FaultKind::Error))
            }
            Failing::Other => {
                let path = match self.random.below(6) {
                    0 | 1 => self.state_path(learner, "remote"),
                    2 => self.state_path(learner, "processed"),
                    3 if has_levels(learner) => self.waiting_path(learner, self.now),
                    4 => self.decisions_path(),
                    5 if scanners => self.scanner_state_path(),
                    _ => one,
                };
                (On::Get, path, FaultKind::Error)
            }
        };
        self.fault(on, path, how);
        self.sync(kind, &window);
    }

    /// The last report is for a window whose number does not fit into 64 bits, mostly with a state that
    /// does not name its last window.
    fn too_large(&mut self, kinds: &[&'static str]) {
        let kind = kinds.first().copied().unwrap_or(INDICATORS);
        if has_levels(kind) && self.random.chance(80) {
            let mut state = self.state(kind, false);
            state.version = Some(1);
            self.put(self.state_path(kind, "remote"), &files::state(&state));
        }
        let agents = self.random.size(1, 2);
        self.window_files(kind, TOO_LARGE, agents, false);
        self.sync(kind, TOO_LARGE);
    }

    // --- sequences that depend on an order ---

    /// A value with all sources of the key, or some of them.
    fn few_sources(&mut self, all: usize) -> Vec<String> {
        let count = self.random.pick(&[all, all, all.saturating_sub(1), 1]);
        self.sources(0, count)
    }

    /// Two values that differ only in white space, listed in one order or in both.
    fn white_space(&mut self, number: u64) {
        const BOTH: [(&str, &str); 5] = [
            (" a", "a"),
            ("a ", "a"),
            ("\ta", "a"),
            ("a\u{a0}", "a"),
            ("\u{3000}a", "a"),
        ];
        let levels = ["0", "12.5", "25", "30", "40"];
        let kind = self.random.pick(&[INDICATORS, INDICATORS, TYPES]);
        let (spaced, plain) = self.random.pick(&BOTH);
        let key = self.random.pick(&["url_param#q", "body#k"]);
        self.start(Some(1024), false);
        let twice = number.is_multiple_of(2);
        let mut spaced_first = (number / 2).is_multiple_of(2);
        for round in 0..2 {
            if round == 0 || twice {
                let first = self.random.pick(&levels);
                let second = self.random.pick(&levels);
                let mut values = vec![(spaced.to_owned(), first), (plain.to_owned(), second)];
                if !spaced_first {
                    values.reverse();
                }
                spaced_first = !spaced_first;
                if self.random.chance(50) {
                    values.push(("x".to_owned(), self.random.pick(&levels)));
                }
                let state = StateText {
                    version: Some(1),
                    levels: vec![(key.to_owned(), values)],
                    last_window: Some(self.now),
                    ..StateText::default()
                };
                self.put(self.state_path(kind, "remote"), &files::state(&state));
            }
            self.now = self.now.saturating_add(1);
            let names = [spaced, plain];
            self.order_window(kind, &[key], &names);
        }
    }

    /// Three keys, of which the last one has two endings.
    fn endings(&mut self) {
        let levels = ["0", "12.5", "25", "30", "40"];
        let kind = self.random.pick(&[INDICATORS, INDICATORS, TYPES]);
        let [first, second] = self.random.pick(&[
            [".html", ".#base64"],
            [".#base64", ".html"],
            [".html", ".html"],
        ]);
        let one = format!("url#/a{first}");
        let two = format!("{one}{second}");
        let keys = ["url#/a", &one, &two];
        self.start(Some(1024), false);
        let mut state = StateText {
            version: Some(1),
            last_window: Some(self.now),
            ..StateText::default()
        };
        for key in keys {
            let level = if key == "url#/a" {
                self.random.pick(&["25", "30", "40"])
            } else {
                self.random.pick(&levels)
            };
            let values = vec![("x".to_owned(), level)];
            if key == "url#/a" || self.random.chance(60) {
                state.levels.push((key.to_owned(), values));
            }
        }
        self.random.shuffle(&mut state.levels);
        self.put(self.state_path(kind, "remote"), &files::state(&state));
        for _ in 0..2 {
            self.now = self.now.saturating_add(1);
            self.order_window(kind, &keys, &["x", "y"]);
        }
    }

    /// A window with just enough sources, so that no level can reach 100 in two windows.
    fn order_window(&mut self, kind: &str, keys: &[&str], names: &[&str]) {
        let window = name_of(self.now);
        let (all, null) = if kind == TYPES {
            (10, "unknown")
        } else {
            (3, "")
        };
        let mut seen = Vec::new();
        for key in keys {
            let mut values = vec![(null.to_owned(), self.sources(0, all))];
            for name in names {
                if self.random.chance(70) {
                    values.push(((*name).to_owned(), self.few_sources(all)));
                }
            }
            self.random.shuffle(&mut values);
            seen.push(Seen {
                key: (*key).to_owned(),
                values,
            });
        }
        let path = format!("{}/{kind}/{window}/agent-1/data.data0", self.base);
        self.put(path, &files::window(&seen, &[], self.empty));
        self.sync(kind, &window);
    }
}
