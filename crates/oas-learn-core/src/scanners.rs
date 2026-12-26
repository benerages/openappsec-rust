//! Sources that look like scanners.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Groups, TextId};

/// So many windows are kept.
const WINDOWS: usize = 5;

/// So many keys with the same indicators make a scanner.
const EQUAL_KEYS: u32 = 3;

/// What the sources sent in a window: source -> key -> indicators.
#[derive(Clone, Default)]
pub struct Monitor {
    pub groups: Groups,
}

impl Monitor {
    /// Adds the file of another agent.
    pub fn merge(&mut self, other: Self) {
        self.groups.merge(other.groups);
    }
}

/// The last windows, at most 5. The oldest one is the first.
#[derive(Clone, Default)]
pub struct ScannerState {
    pub windows: Vec<Monitor>,
}

/// The sources that look like scanners.
#[derive(Clone, Default)]
pub struct Suspects(pub BTreeSet<String>);

impl ScannerState {
    /// Adds a window, also an empty one. The oldest ones go until there are 5.
    pub fn push(&mut self, window: Monitor) {
        self.windows.push(window);
        let old = self.windows.len().saturating_sub(WINDOWS);
        self.windows.drain(..old);
    }

    /// The sources with at least three keys that have the same indicators in all windows together.
    ///
    /// The windows stay as they are, and their sources are joined one after the other.
    #[must_use]
    pub fn suspects(&self) -> Suspects {
        let numbers = Numbers::new(&self.windows);
        let mut sources = Vec::new();
        for (place, window) in (0..).zip(&self.windows) {
            let entries = window.groups.entries.iter();
            sources.extend(entries.map(|(id, keys)| (numbers.get(place, *id), place, *id, keys)));
        }
        sources.sort_unstable_by_key(|(number, ..)| *number);

        let mut suspects = BTreeSet::new();
        for parts in sources.chunk_by(|(a, ..), (b, ..)| a == b) {
            let keys = parts.iter().map(|(_, place, _, keys)| (*place, *keys));
            if !is_scanner(&numbers, keys) {
                continue;
            }
            let name = parts.first().and_then(|(_, place, id, _)| {
                let window = self.windows.get(usize::try_from(*place).ok()?)?;
                window.groups.texts.get(*id)
            });
            suspects.extend(name.map(str::to_owned));
        }
        Suspects(suspects)
    }
}

/// Whether three keys of a source have the same indicators. The parts are its keys in each window.
fn is_scanner<'a>(
    numbers: &Numbers,
    parts: impl Iterator<Item = (u32, &'a BTreeMap<TextId, Vec<TextId>>)>,
) -> bool {
    let mut keys = Vec::new();
    for (place, part) in parts {
        let part = part.iter();
        keys.extend(part.map(|(key, indicators)| (numbers.get(place, *key), place, indicators)));
    }
    keys.sort_unstable_by_key(|(number, ..)| *number);

    let mut seen: BTreeMap<Vec<u32>, u32> = BTreeMap::new();
    let mut set = Vec::new();
    for parts in keys.chunk_by(|(a, ..), (b, ..)| a == b) {
        set.clear();
        for (_, place, indicators) in parts {
            set.extend(indicators.iter().map(|id| numbers.get(*place, *id)));
        }
        set.sort_unstable();
        set.dedup();
        let Some(count) = seen.get_mut(&set) else {
            seen.insert(set.clone(), 1);
            continue;
        };
        *count = count.saturating_add(1);
        if *count >= EQUAL_KEYS {
            return true;
        }
    }
    false
}

/// One number for each text, whichever window it is in.
///
/// Each window has its own [`TextId`]s. Here a long text is compared once for each window that has it,
/// and not at each place where it occurs. No text is copied.
struct Numbers(Vec<(u32, TextId, u32)>);

impl Numbers {
    fn new(windows: &[Monitor]) -> Self {
        let mut texts = Vec::new();
        for (place, window) in (0_u32..).zip(windows) {
            let mut ids = BTreeSet::new();
            for (source, keys) in &window.groups.entries {
                ids.insert(*source);
                for (key, indicators) in keys {
                    ids.insert(*key);
                    ids.extend(indicators);
                }
            }
            let known = &window.groups.texts;
            texts.extend(ids.into_iter().map(|id| (known.get(id), place, id)));
        }
        texts.sort_unstable();
        let mut numbers = Vec::with_capacity(texts.len());
        for (number, same) in (0..).zip(texts.chunk_by(|(a, ..), (b, ..)| a == b)) {
            numbers.extend(same.iter().map(|(_, place, id)| (*place, *id, number)));
        }
        numbers.sort_unstable();
        Self(numbers)
    }

    /// The number of a text that is used in the window at this place.
    fn get(&self, place: u32, id: TextId) -> u32 {
        let found = self
            .0
            .binary_search_by_key(&(place, id), |(place, id, _)| (*place, *id));
        let entry = found.ok().and_then(|at| self.0.get(at));
        // All texts of the windows have a number.
        entry.map_or(u32::MAX, |(.., number)| *number)
    }
}
