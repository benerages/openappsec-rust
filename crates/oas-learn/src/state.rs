//! The state of one asset.

#[cfg(test)]
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash, RandomState};

use oas_engine::{Effects, HistoryKey, Reputation, ReputationView, StateEvent};

use crate::fp::FalsePositives;
use crate::reputation::Clients;

/// Lives in memory.
#[derive(Clone, Debug, Default)]
pub struct AssetState {
    clients: Clients,
    false_positives: FalsePositives,
}

impl AssetState {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries were visited so far.
    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        [self.clients.visits(), self.false_positives.visits()]
            .iter()
            .sum()
    }
}

impl Reputation for AssetState {
    fn view(&self, source: &[u8], user_agent: &[u8]) -> ReputationView {
        self.clients.view(source, user_agent)
    }

    fn fp_scores(&self, uri: &[u8], name: &[u8]) -> (f64, f64) {
        self.false_positives.scores(uri, name)
    }

    fn seen(&self, key: &HistoryKey<'_>) -> bool {
        self.false_positives.seen(key)
    }
}

/// Applies the events of a verdict, in their order.
pub fn commit(state: &mut AssetState, effects: &Effects) {
    for event in &effects.events {
        match event {
            StateEvent::Clean { source, user_agent }
            | StateEvent::Attack {
                source, user_agent, ..
            }
            | StateEvent::Observed { source, user_agent } => {
                state.clients.apply(source, user_agent, event);
            }
            StateEvent::Classified {
                class,
                uri,
                name,
                source,
                user_agent,
                count,
            } => {
                let false_positives = &mut state.false_positives;
                false_positives.remember(*class, (uri, name), (source, user_agent));
                if *count {
                    false_positives.count(*class, uri, name);
                }
            }
            // It is only returned.
            StateEvent::LearnScore { .. } => {}
        }
    }
}

/// The entry `bounded-state`.
const MAX_ENTRIES: usize = 100_000;

/// Whether an entry was there at the last cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Age {
    New,
    /// The next cleanup removes it.
    Marked,
}

/// Stands for a text or a pair of texts. Texts from requests can be long, so none is kept.
///
/// These are two hashes with secret random keys. No sender knows the keys, and with 128 bits
/// two texts do not get the same digest by chance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Digest([u64; 2]);

/// A map with a fixed number of entries. The one that was made first makes room for a new one. An
/// entry has a fixed size too, because the map does not keep the text.
///
/// The key of two texts is a tuple. `Hash` adds the length of each, so they are not joined.
///
/// A cleanup only counts a number up. Entries that it removes are not found any more. Their memory
/// is given back bit by bit, so that no step visits all entries.
#[derive(Clone, Debug)]
pub(crate) struct Bounded<V> {
    entries: HashMap<Digest, Slot<V>>,
    /// One for each half of a digest.
    hashers: [RandomState; 2],
    /// Every entry, in the order in which they were made. If a removed one was made again, its old
    /// place is still here.
    order: VecDeque<Place>,
    cleanups: u64,
    made: u64,
    #[cfg(test)]
    visits: Cell<usize>,
}

#[derive(Clone, Debug)]
struct Slot<V> {
    /// The number of this entry. No other one has it.
    made: u64,
    /// The number of cleanups before it was made.
    cleanups: u64,
    value: V,
}

#[derive(Clone, Debug)]
struct Place {
    key: Digest,
    made: u64,
    cleanups: u64,
}

impl<V> Default for Bounded<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            hashers: [RandomState::new(), RandomState::new()],
            order: VecDeque::new(),
            cleanups: 0,
            made: 0,
            #[cfg(test)]
            visits: Cell::new(0),
        }
    }
}

impl<V> Bounded<V> {
    fn key(&self, text: impl Hash) -> Digest {
        Digest(self.hashers.each_ref().map(|hasher| hasher.hash_one(&text)))
    }

    pub(crate) fn get(&self, text: impl Hash) -> Option<(&V, Age)> {
        self.visit();
        let slot = self.entries.get(&self.key(text))?;
        Some((&slot.value, self.age(slot.cleanups)?))
    }

    /// Changes the entry or makes a new one. Returns the entry that made room for it.
    pub(crate) fn put(&mut self, text: impl Hash, value: V) -> Option<(V, Age)> {
        self.visit();
        let key = self.key(text);
        let now = self.cleanups;
        if let Some(slot) = self.entries.get_mut(&key)
            && now.saturating_sub(slot.cleanups) < 2
        {
            slot.value = value;
            return None;
        }
        // Two for each new one, so that the removed ones become fewer.
        let mut gone = self.make_room();
        gone = gone.or(self.make_room());
        self.made = self.made.saturating_add(1);
        let (made, cleanups) = (self.made, self.cleanups);
        self.order.push_back(Place {
            key,
            made,
            cleanups,
        });
        let slot = Slot {
            made,
            cleanups,
            value,
        };
        self.entries.insert(key, slot);
        gone
    }

    /// Removes the marked entries and marks the others.
    pub(crate) fn clean_up(&mut self) {
        self.cleanups = self.cleanups.saturating_add(1);
    }

    /// `None`: a cleanup removed it.
    fn age(&self, cleanups: u64) -> Option<Age> {
        match self.cleanups.saturating_sub(cleanups) {
            0 => Some(Age::New),
            1 => Some(Age::Marked),
            _ => None,
        }
    }

    /// Drops the first place if a cleanup removed its entry, or if the map is full. The removed
    /// ones are always the first. Returns an entry that was not removed before.
    fn make_room(&mut self) -> Option<(V, Age)> {
        let is_full = self.order.len() >= MAX_ENTRIES;
        let cleanups = self.cleanups;
        let place = self
            .order
            .pop_front_if(|place| is_full || cleanups.saturating_sub(place.cleanups) >= 2)?;
        self.visit();
        // The entry can be a newer one with the same key.
        if self.entries.get(&place.key)?.made != place.made {
            return None;
        }
        let slot = self.entries.remove(&place.key)?;
        Some((slot.value, self.age(slot.cleanups)?))
    }

    fn visit(&self) {
        #[cfg(test)]
        self.visits.set(self.visits.get().saturating_add(1));
    }

    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        self.visits.get()
    }

    /// Entries and places, also those that a cleanup removed.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        (self.entries.len(), self.order.len())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use std::hash::Hasher;
    use std::rc::Rc;

    use oas_engine::Class;

    use super::*;

    fn events(number: usize) -> Effects {
        let key = number.to_be_bytes().to_vec();
        let classified = |class| StateEvent::Classified {
            class,
            uri: key.clone(),
            name: key.clone(),
            source: key.clone(),
            user_agent: key.clone(),
            count: true,
        };
        Effects {
            events: vec![
                StateEvent::Clean {
                    source: key.clone(),
                    user_agent: key.clone(),
                },
                classified(Class::TruePositive),
                classified(Class::FalsePositive),
            ],
        }
    }

    /// With full maps, 150 computations of all scores and a cleanup.
    #[test]
    fn no_event_visits_all_entries() {
        let mut state = AssetState::new();
        for number in 0..MAX_ENTRIES {
            commit(&mut state, &events(number));
        }
        // The counter starts at 1000.
        for _ in 0..98_000 {
            commit(
                &mut state,
                &Effects {
                    events: events(0).events[..1].to_vec(),
                },
            );
        }
        let mut most = 0;
        for number in 0..3000 {
            let before = state.visits();
            commit(&mut state, &events(MAX_ENTRIES + number % 2000));
            let key = number.to_be_bytes();
            state.view(&key, &key);
            state.fp_scores(&key, &key);
            most = most.max(state.visits() - before);
        }
        assert!(state.view(b"", b"").count > 200_000);
        assert!(most <= 40, "{most}");
    }

    /// Growing needs a hash of every key, and texts can be long.
    #[test]
    fn a_map_that_grows_reads_no_text_again() {
        struct Counted<'a>(usize, &'a Cell<usize>);
        impl Hash for Counted<'_> {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.1.set(self.1.get() + 1);
                self.0.hash(state);
            }
        }
        let hashed = Cell::new(0);
        let mut map = Bounded::default();
        // More than fit, so that places are used again too.
        for number in 0..3 * MAX_ENTRIES {
            map.put(Counted(number, &hashed), ());
        }
        // Once for each half of the digest.
        assert_eq!(hashed.get(), 2 * 3 * MAX_ENTRIES);
    }

    #[test]
    fn a_map_keeps_no_text() {
        let text: Rc<[u8]> = vec![b'a'; 1000].into();
        let mut map = Bounded::default();
        assert_eq!(map.put(Rc::clone(&text), 1), None);
        assert_eq!(Rc::strong_count(&text), 1);
        assert_eq!(map.get(Rc::clone(&text)), Some((&1, Age::New)));
    }

    #[test]
    fn removed_entries_give_their_memory_back() {
        let mut map = Bounded::default();
        for number in 0..1000 {
            assert_eq!(map.put(number, number), None);
        }
        map.clean_up();
        assert_eq!(map.get(7), Some((&7, Age::Marked)));
        map.clean_up();
        assert_eq!(map.get(7), None);
        assert_eq!(map.sizes(), (1000, 1000));
        // The new entry stays when its old place is dropped.
        assert_eq!(map.put(999, 1), None);
        for number in 2000..3000 {
            assert_eq!(map.put(number, number), None);
        }
        assert_eq!(map.sizes(), (1001, 1001));
        assert_eq!(map.get(999), Some((&1, Age::New)));
    }

    #[test]
    fn a_full_map_stays_full() {
        let mut map = Bounded::default();
        for number in 0..MAX_ENTRIES {
            assert_eq!(map.put(number, ()), None);
        }
        map.clean_up();
        assert_eq!(map.put(MAX_ENTRIES, ()), Some(((), Age::Marked)));
        assert_eq!(map.sizes(), (MAX_ENTRIES, MAX_ENTRIES));
        assert_eq!(map.get(0_usize), None);
        assert_eq!(map.get(1_usize), Some((&(), Age::Marked)));
    }
}
