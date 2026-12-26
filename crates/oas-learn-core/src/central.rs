//! Files with the data for levels and trust in one.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::mem;

use crate::text::Translation;
use crate::{Groups, Log, Params, TYPES, TextId, Texts, Trust};

/// The type that the levels of the types leave out.
const LONG_RANDOM_TEXT: &str = "long_random_text";

#[derive(Clone, Default)]
pub struct Central {
    pub texts: Texts,
    /// The trusted sources, sorted by number.
    pub trusted: Vec<TextId>,
    pub entries: BTreeMap<TextId, CentralEntry>,
}

/// What was seen for one key. The lists of sources are sorted by number.
#[derive(Clone, Default)]
pub struct CentralEntry {
    pub total: Vec<TextId>,
    pub indicators: BTreeMap<TextId, Vec<TextId>>,
    pub types: BTreeMap<TextId, Vec<TextId>>,
}

impl Central {
    /// Adds the file of another agent.
    pub fn merge(&mut self, other: Self) {
        if self.trusted.is_empty() && self.entries.is_empty() {
            *self = other;
            return;
        }
        let new = self.texts.translate(&other.texts);
        add(&new, &mut self.trusted, other.trusted);
        for (key, entry) in other.entries {
            let Some(key) = new.get(key) else { continue };
            let known = self.entries.entry(key).or_default();
            add(&new, &mut known.total, entry.total);
            add_values(&new, &mut known.indicators, entry.indicators);
            add_values(&new, &mut known.types, entry.types);
        }
    }

    /// The part for the levels: that of the types if `params` has their null value, else that of the
    /// indicators.
    ///
    /// All sources of a key become its null value, if there are any. It has the texts and at most the
    /// lists of this file once more.
    #[must_use]
    pub fn log(&self, params: &Params) -> Log {
        let types = params.null_value == TYPES.null_value;
        let mut texts = self.texts.clone();
        let null = texts.add(params.null_value);
        let left_out = texts.find(LONG_RANDOM_TEXT).filter(|_| types);
        let mut entries = BTreeMap::new();
        for (key, entry) in &self.entries {
            let total = null.filter(|_| !entry.total.is_empty());
            let mut values = BTreeMap::new();
            for (value, sources) in entry.values(types) {
                if Some(*value) != left_out && Some(*value) != total {
                    values.insert(*value, sources.clone());
                }
            }
            if let Some(null) = total {
                values.insert(null, entry.total.clone());
            }
            entries.insert(*key, values);
        }
        Log {
            groups: Groups { texts, entries },
        }
    }

    /// The part from trusted sources, for the types or the indicators.
    ///
    /// Only keys with a trusted source in their total count. It has only the texts that it needs.
    #[must_use]
    pub fn trust(&self, types: bool) -> Trust {
        let mut trust = Trust::default();
        let Groups { texts, entries } = &mut trust.groups;
        // The new numbers have the order of the old ones, so lists stay sorted.
        let mut trusted = Vec::with_capacity(self.trusted.len());
        for id in &self.trusted {
            let new = self.texts.get(*id).and_then(|text| texts.add(text));
            trusted.extend(new.map(|new| (*id, new)));
        }
        let find = |id: &TextId| {
            let place = trusted.binary_search_by_key(id, |(old, _)| *old).ok()?;
            trusted.get(place).map(|(_, new)| *new)
        };
        let mut known = BTreeMap::new();
        for (key, entry) in &self.entries {
            if !entry.total.iter().any(|id| find(id).is_some()) {
                continue;
            }
            let mut values = BTreeMap::new();
            for (value, sources) in entry.values(types) {
                let sources: Vec<_> = sources.iter().filter_map(find).collect();
                if sources.is_empty() {
                    continue;
                }
                if let Some(value) = moved(&self.texts, texts, &mut known, *value) {
                    values.insert(value, sources);
                }
            }
            if values.is_empty() {
                continue;
            }
            if let Some(key) = moved(&self.texts, texts, &mut known, *key) {
                entries.insert(key, values);
            }
        }
        trust
    }
}

impl CentralEntry {
    fn values(&self, types: bool) -> &BTreeMap<TextId, Vec<TextId>> {
        if types { &self.types } else { &self.indicators }
    }
}

/// The number in `to` of a text of `from`. A text is copied once, `known` has those that were.
fn moved(
    from: &Texts,
    to: &mut Texts,
    known: &mut BTreeMap<TextId, TextId>,
    id: TextId,
) -> Option<TextId> {
    match known.entry(id) {
        Entry::Occupied(place) => Some(*place.get()),
        Entry::Vacant(place) => Some(*place.insert(to.add(from.get(id)?)?)),
    }
}

/// Adds the values of a key.
fn add_values(
    new: &Translation,
    all: &mut BTreeMap<TextId, Vec<TextId>>,
    more: BTreeMap<TextId, Vec<TextId>>,
) {
    for (value, sources) in more {
        if let Some(value) = new.get(value) {
            add(new, all.entry(value).or_default(), sources);
        }
    }
}

/// Adds a list of sources to a list that is sorted by number.
fn add(new: &Translation, all: &mut Vec<TextId>, mut more: Vec<TextId>) {
    new.list(&mut more);
    if more.len() > all.len() {
        mem::swap(all, &mut more);
    }
    more.retain(|id| all.binary_search(id).is_err());
    insert(all, &more);
}

/// Puts sorted numbers into a sorted list that has none of them.
///
/// What is behind the first new number moves once, as whole blocks. Few numbers for a long list are
/// little work, also if many files come.
fn insert(all: &mut Vec<TextId>, more: &[TextId]) {
    let mut end = all.len();
    all.extend_from_slice(more);
    // From the back: `left` numbers still have to go into the first `end` ones.
    for (left, id) in more.iter().enumerate().rev() {
        let known = all.get(..end).unwrap_or_default();
        let start = known.partition_point(|known| known < id);
        all.copy_within(start..end, start.saturating_add(left).saturating_add(1));
        if let Some(place) = all.get_mut(start.saturating_add(left)) {
            *place = *id;
        }
        end = start;
    }
}
