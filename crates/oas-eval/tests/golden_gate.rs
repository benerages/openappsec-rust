//! The active words and the matches of the request lists. The answers are from the C++ agent.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;
use std::thread;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_decode::{Budget, Limits, Outcome};
use oas_engine::{Gate, List, Match, MatchSink, Signatures, find};
use oas_eval::golden::read_lines;
use serde_json::Value;

const VALUES: usize = 20_000;
/// Values with the entry `gate-repeated-word`.
const REPEATED: usize = 273;

const LISTS: [(&str, List); 3] = [
    ("specific", List::Specific),
    ("words", List::Words),
    ("patterns", List::Pattern),
];

const FORMS: [&str; 3] = ["_napost_napre", "_napost", "_napre"];

fn is_listed(id: &str) -> bool {
    let text = include_str!("../../../docs/differences/signatures.md");
    text.lines()
        .any(|line| line.strip_prefix("## ") == Some(id))
}

/// Name and text of each match.
#[derive(Default)]
struct Matches(Vec<(String, Vec<u8>)>);

impl MatchSink for Matches {
    fn matched(&mut self, m: &Match<'_>) {
        self.0.push((m.name.to_owned(), m.value.to_vec()));
    }
}

/// The matches of a list in an answer. C++ also lists groups without a name.
fn matches_of(answer: &Value) -> Vec<(String, Vec<u8>)> {
    let pairs: Vec<(String, String)> = serde_json::from_value(answer.clone()).unwrap();
    let pairs = pairs.into_iter().filter(|(name, _)| !name.is_empty());
    let mut matches: Vec<_> = pairs
        .map(|(name, text)| (name, STANDARD.decode(text).unwrap()))
        .collect();
    matches.sort_unstable();
    matches
}

/// The rules of the gate in a second, simple way, straight from the model.
struct Plain<'m> {
    /// Each key, and whether it is a literal.
    keys: BTreeMap<&'m str, bool>,
    /// The lengths of the keys.
    lengths: BTreeSet<usize>,
    /// The actions of each word: `set` or `and_condition`, and the name.
    actions: BTreeMap<&'m str, BTreeSet<(&'m str, &'m str)>>,
}

impl<'m> Plain<'m> {
    fn new(model: &'m Value) -> Self {
        let mut actions = BTreeMap::new();
        let mut literals = BTreeSet::new();
        for (word, list) in model["preconditions"].as_object().unwrap() {
            let mut names = BTreeSet::new();
            for action in list.as_array().unwrap() {
                let text = |at: usize| action[at].as_str().unwrap();
                if text(0) != "regex" {
                    names.insert((text(0), text(1)));
                } else if text(2) == "_noregex" {
                    literals.insert(word.as_str());
                }
            }
            actions.insert(word.as_str(), names);
        }
        let keys = model["precondition_keys"].as_array().unwrap().iter();
        let keys = keys.map(|key| key.as_str().unwrap());
        let is_literal = |key: &str| {
            let mut forms = FORMS.iter().map(|form| format!("{key}{form}"));
            forms.any(|form| literals.contains(form.as_str()))
        };
        let keys: BTreeMap<_, _> = keys
            .filter(|key| !key.is_empty())
            .map(|key| (key, is_literal(key)))
            .collect();
        Self {
            lengths: keys.keys().map(|key| key.len()).collect(),
            keys,
            actions,
        }
    }

    /// The places of all keys in a value.
    fn occurrences(&self, value: &[u8]) -> BTreeMap<&'m str, Vec<usize>> {
        let value = value.to_ascii_lowercase();
        let mut found: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for length in &self.lengths {
            for (start, text) in value.windows(*length).enumerate() {
                let text = str::from_utf8(text).unwrap_or_default();
                if let Some((key, _)) = self.keys.get_key_value(text) {
                    found.entry(key).or_default().push(start);
                }
            }
        }
        found
    }

    /// The active words without suffix. The neighbours of the words in `loose` are ignored.
    fn active(&self, value: &[u8], loose: &BTreeSet<&str>) -> Vec<String> {
        let is_word = |at: Option<usize>| {
            let byte = at.and_then(|at| value.get(at));
            byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        };
        let mut added = BTreeSet::from([String::new()]);
        for (key, places) in self.occurrences(value) {
            let literal = self.keys[key];
            for (start, number) in places.into_iter().zip(1..) {
                let first = if key.len() == 1 { 1 } else { 3 };
                let ignores = !literal && (number >= first || loose.contains(key));
                let before = !ignores && is_word(start.checked_sub(1));
                let after = !ignores && is_word(Some(start + key.len()));
                added.insert(key.to_owned());
                if !before {
                    added.insert(format!("{key}_napre"));
                }
                if !after {
                    added.insert(format!("{key}_napost"));
                }
                if !before && !after {
                    added.insert(format!("{key}_napost_napre"));
                }
            }
        }
        added.retain(|word| {
            let word = word.as_str();
            self.actions.contains_key(word) || self.keys.contains_key(word)
        });
        let mut active = added.clone();
        active.extend(added.iter().flat_map(|word| self.names(word, "set")));
        let mut groups: BTreeMap<String, usize> = BTreeMap::new();
        for group in active
            .iter()
            .flat_map(|word| self.names(word, "and_condition"))
        {
            *groups.entry(group).or_default() += 1;
        }
        for (group, count) in groups {
            let needed: usize = group.split_once('_').unwrap().0.parse().unwrap();
            if count >= needed {
                active.insert(group);
            }
        }
        let base = |word: String| {
            let base = FORMS.iter().find_map(|form| word.strip_suffix(form));
            base.map(str::to_owned).unwrap_or(word)
        };
        let mut active: Vec<_> = active.into_iter().map(base).collect();
        active.sort_unstable();
        active
    }

    /// The names in the actions of one kind of a word.
    fn names(&self, word: &str, kind: &str) -> Vec<String> {
        let actions = self.actions.get(word).into_iter().flatten();
        let names = actions.filter(|(other, _)| *other == kind);
        names.map(|(_, name)| (*name).to_owned()).collect()
    }
}

fn count(words: &[String], word: &str) -> usize {
    words.iter().filter(|other| *other == word).count()
}

/// Whether the words are those of C++ as they are. If not, the entry must explain all of them.
fn check_words(plain: &Plain<'_>, value: &[u8], ours: &[String], cpp: &[String]) -> bool {
    let context = value.escape_ascii();
    assert_eq!(plain.active(value, &BTreeSet::new()), ours, "{context}");
    if ours == cpp {
        return true;
    }
    let occurrences = plain.occurrences(value);
    let more = occurrences.keys().copied();
    let more: BTreeSet<&str> = more
        .filter(|key| count(cpp, key) > count(ours, key))
        .collect();
    assert!(!more.is_empty(), "{context}");
    for key in &more {
        assert!(key.len() >= 2, "{context}: {key}");
        assert!(occurrences[key].len() <= 2, "{context}: {key}");
        assert!(!plain.keys[key], "{context}: {key}");
    }
    for word in ours {
        assert!(count(cpp, word) >= count(ours, word), "{context}: {word}");
    }
    assert_eq!(plain.active(value, &more), cpp, "{context}");
    false
}

#[test]
fn the_gate_and_the_matches_are_those_of_cpp() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let model: Value = serde_json::from_reader(GzDecoder::new(File::open(path).unwrap())).unwrap();
    let signatures = Signatures::from_json(&model).unwrap();
    let cases: Vec<Value> = read_lines("gate.cases");
    let answers: Vec<Value> = read_lines("gate.oracle");
    assert_eq!((cases.len(), answers.len()), (VALUES, VALUES));

    let mut gate = Gate::default();
    let mut words = Vec::new();
    let mut found = [0_usize; 3];
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!(case["id"], answer["id"]);
        let result = &answer["result"];
        let value = STANDARD.decode(case["value"].as_str().unwrap()).unwrap();
        let mut budget = Budget::new(Limits::default());
        gate.fill(&signatures, &value, &mut budget).unwrap();
        for ((name, list), found) in LISTS.into_iter().zip(&mut found) {
            let mut ours = Matches::default();
            let outcome = find(
                &signatures,
                list,
                Some(&gate),
                &value,
                &mut budget,
                &mut ours,
            );
            assert_eq!(outcome, Outcome::Complete);
            ours.0.sort_unstable();
            assert_eq!(
                ours.0,
                matches_of(&result[name]),
                "{name}: {}",
                value.escape_ascii()
            );
            *found += ours.0.len();
        }
        let ours = gate.active(&signatures);
        let ours: Vec<String> = ours.into_iter().map(str::to_owned).collect();
        let cpp: Vec<String> = serde_json::from_value(result["active"].clone()).unwrap();
        words.push((value, ours, cpp));
    }
    assert!(found.iter().all(|found| *found >= 1000), "{found:?}");

    let plain = Plain::new(&model["waap_signatures"]);
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let equal: usize = thread::scope(|scope| {
        let parts = words.chunks(VALUES.div_ceil(threads));
        let parts: Vec<_> = parts
            .map(|part| {
                let plain = &plain;
                scope.spawn(move || {
                    let equal = part
                        .iter()
                        .filter(|(value, ours, cpp)| check_words(plain, value, ours, cpp));
                    equal.count()
                })
            })
            .collect();
        parts.into_iter().map(|part| part.join().unwrap()).sum()
    });
    assert!(is_listed("gate-repeated-word"));
    assert_eq!(VALUES - equal, REPEATED);
}
