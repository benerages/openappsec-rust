//! Decides which patterns run.
//!
//! One run over the value finds all words, whatever their case and also inside each other. What an
//! occurrence activates depends on the bytes next to it and on how often the word was there before.

use std::ops::Range;

use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::DFA;
use aho_corasick::{Anchored, MatchKind};
use oas_decode::{Budget, LimitKind};

use crate::signatures::load::{Words, base_word};
use crate::signatures::{List, PatternId};
use crate::{LoadError, Signatures};

/// The last occurrence of a word that counts. The bytes next to it are ignored.
const LAST: u32 = 3;
/// The same for a word of one byte.
const LAST_OF_ONE_BYTE: u32 = 1;

/// The words as a table for the search.
pub(crate) struct Tables {
    automaton: DFA,
    start: StateID,
    /// For each word: the words that become active too.
    sets: Lists<usize>,
    /// For each word: places in [`Words::groups`].
    groups: Lists<usize>,
    /// For each word: the patterns that run.
    patterns: Lists<PatternId>,
}

impl Tables {
    pub(crate) fn new(words: &Words) -> Result<Self, LoadError> {
        let error = |reason: String| LoadError::Json(format!("precondition_keys: {reason}"));
        let automaton = DFA::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .build(words.keys.iter().map(|key| &key.text))
            .map_err(|reason| error(reason.to_string()))?;
        let start = automaton
            .start_state(Anchored::No)
            .map_err(|reason| error(reason.to_string()))?;
        Ok(Self {
            automaton,
            start,
            sets: Lists::new(words.words.iter().map(|word| &word.sets)),
            groups: Lists::new(words.words.iter().map(|word| &word.groups)),
            patterns: Lists::new(words.words.iter().map(|word| &word.patterns)),
        })
    }
}

/// Many short lists in one piece of memory.
struct Lists<T> {
    items: Vec<T>,
    ranges: Vec<Range<usize>>,
}

impl<T: Copy> Lists<T> {
    fn new<'a>(lists: impl Iterator<Item = &'a Vec<T>>) -> Self
    where
        T: 'a,
    {
        let (mut items, mut ranges) = (Vec::new(), Vec::new());
        for list in lists {
            let start = items.len();
            items.extend(list);
            ranges.push(start..items.len());
        }
        Self { items, ranges }
    }

    fn get(&self, number: usize) -> &[T] {
        let range = self.ranges.get(number).cloned();
        range
            .and_then(|range| self.items.get(range))
            .unwrap_or_default()
    }
}

/// Whether the last value was searched to its end.
#[derive(Clone, Copy, Debug, Default)]
enum State {
    /// There was no value yet.
    #[default]
    New,
    Filled,
    Stopped(LimitKind),
}

/// The active patterns of one value. The memory is used again for the next one.
#[derive(Debug, Default)]
pub struct Gate {
    state: State,
    /// The number of this value. A mark or a counter with another number counts as empty, so
    /// nothing has to be cleared.
    epoch: u32,
    /// For each key.
    occurrences: Vec<Counter>,
    /// For each group.
    members: Vec<Counter>,
    /// For each word: when it was active.
    active_marks: Vec<u32>,
    /// For each word: when it was found, so that its sets are active too.
    found_marks: Vec<u32>,
    /// The numbers of the active words.
    active: Vec<usize>,
    /// The patterns that run, in the order of the lists.
    patterns: Vec<PatternId>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Counter {
    epoch: u32,
    count: u32,
}

impl Counter {
    /// Counts one more and gets the new number.
    fn add(&mut self, epoch: u32) -> u32 {
        if self.epoch != epoch {
            *self = Self { epoch, count: 0 };
        }
        self.count = self.count.saturating_add(1);
        self.count
    }
}

impl Gate {
    /// Finds the active words of a value. After a limit no word is active, and a search with this
    /// gate is `Incomplete`.
    pub fn fill(
        &mut self,
        sigs: &Signatures,
        value: &[u8],
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        self.active.clear();
        self.patterns.clear();
        if let Err(limit) = budget.work(value.len()) {
            self.state = State::Stopped(limit);
            return Err(limit);
        }
        self.next_epoch(&sigs.words);
        if let Some(empty) = sigs.words.empty {
            self.found(&sigs.gate, empty);
        }
        self.search(sigs, value);
        self.fill_groups(sigs);
        for word in &self.active {
            self.patterns.extend(sigs.gate.patterns.get(*word));
        }
        self.patterns.sort_unstable();
        self.state = State::Filled;
        Ok(())
    }

    /// The active words without the suffix of their form, sorted by bytes. A word can be there
    /// several times.
    pub fn active<'s>(&self, sigs: &'s Signatures) -> Vec<&'s str> {
        let words = self.active.iter();
        let words = words.filter_map(|number| sigs.words.words.get(*number));
        let mut names: Vec<_> = words.map(|word| base_word(&word.name)).collect();
        names.sort_unstable();
        names
    }

    /// The patterns of a list that run, in its order. An error if no value was searched to its end.
    pub(super) fn patterns(&self, list: List) -> Result<&[PatternId], LimitKind> {
        match self.state {
            State::New => return Err(LimitKind::Work),
            State::Stopped(limit) => return Err(limit),
            State::Filled => {}
        }
        let start = self.patterns.partition_point(|id| id.list < list);
        let end = self.patterns.partition_point(|id| id.list <= list);
        Ok(self.patterns.get(start..end).unwrap_or_default())
    }

    /// Forgets the value before. The tables get the size that these words need.
    fn next_epoch(&mut self, words: &Words) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            // The numbers start again, so old ones must not look like new ones.
            self.occurrences.clear();
            self.members.clear();
            self.active_marks.clear();
            self.found_marks.clear();
            self.epoch = 1;
        }
        self.occurrences
            .resize(words.keys.len(), Counter::default());
        self.members.resize(words.groups.len(), Counter::default());
        self.active_marks.resize(words.words.len(), 0);
        self.found_marks.resize(words.words.len(), 0);
    }

    fn search(&mut self, sigs: &Signatures, value: &[u8]) {
        let automaton = &sigs.gate.automaton;
        let mut state = sigs.gate.start;
        for (last, byte) in value.iter().enumerate() {
            state = automaton.next_state(Anchored::No, state, *byte);
            if automaton.is_special(state) && automaton.is_match(state) {
                for number in 0..automaton.match_len(state) {
                    let key = automaton.match_pattern(state, number).as_usize();
                    self.occurrence(sigs, value, key, last);
                }
            }
        }
    }

    /// Handles a key whose last byte is at `last`.
    fn occurrence(&mut self, sigs: &Signatures, value: &[u8], number: usize, last: usize) {
        let key = sigs.words.keys.get(number);
        let counter = self.occurrences.get_mut(number);
        let (Some(key), Some(counter)) = (key, counter) else {
            return;
        };
        let mut match_all = false;
        if !key.literal {
            let last = if key.text.len() == 1 {
                LAST_OF_ONE_BYTE
            } else {
                LAST
            };
            let count = counter.add(self.epoch);
            if count > last {
                return;
            }
            match_all = count == last;
        }
        let is_word = |at: Option<usize>| {
            let byte = at.and_then(|at| value.get(at));
            byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        };
        let before = !match_all && is_word(last.checked_sub(key.text.len()));
        let after = !match_all && is_word(last.checked_add(1));
        let forms = [
            (key.base, true),
            (key.napre, !before),
            (key.napost, !after),
            (key.napost_napre, !before && !after),
        ];
        for (word, applies) in forms {
            if let Some(word) = word.filter(|_| applies) {
                self.found(&sigs.gate, word);
            }
        }
    }

    /// Makes a word and its sets active. Those of the sets stay as they are.
    fn found(&mut self, tables: &Tables, word: usize) {
        if mark(&mut self.found_marks, word, self.epoch) {
            self.activate(word);
            for set in tables.sets.get(word) {
                self.activate(*set);
            }
        }
    }

    fn activate(&mut self, word: usize) {
        if mark(&mut self.active_marks, word, self.epoch) {
            self.active.push(word);
        }
    }

    /// Makes the groups with enough active words active. They do not count for other groups.
    fn fill_groups(&mut self, sigs: &Signatures) {
        let words = self.active.len();
        for place in 0..words {
            let Some(word) = self.active.get(place).copied() else {
                return;
            };
            for number in sigs.gate.groups.get(word) {
                let group = sigs.words.groups.get(*number);
                let counter = self.members.get_mut(*number);
                let (Some(group), Some(counter)) = (group, counter) else {
                    continue;
                };
                let count = counter.add(self.epoch);
                if usize::try_from(count) == Ok(group.needed) {
                    self.activate(group.word);
                }
            }
        }
    }
}

/// Whether the mark is new for this value.
fn mark(marks: &mut [u32], number: usize, epoch: u32) -> bool {
    marks
        .get_mut(number)
        .is_some_and(|mark| std::mem::replace(mark, epoch) != epoch)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::Path;

    use flate2::read::GzDecoder;
    use oas_decode::Limits;

    use super::*;

    #[test]
    fn numbers_of_values_that_start_again_change_nothing() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
        let model = GzDecoder::new(File::open(path).unwrap());
        let sigs = Signatures::from_json(&serde_json::from_reader(model).unwrap()).unwrap();
        let fill = |gate: &mut Gate| {
            let mut budget = Budget::new(Limits::default());
            gate.fill(&sigs, b"aexb aexb \r\n=", &mut budget).unwrap();
            gate.active(&sigs)
        };
        let mut gate = Gate::default();
        let expected = fill(&mut gate);
        assert!(expected.contains(&"3_\r,\n,="));
        assert_eq!(gate.epoch, 1);
        gate.epoch = u32::MAX;
        assert_eq!(fill(&mut gate), expected);
        assert_eq!(gate.epoch, 1);
    }
}
