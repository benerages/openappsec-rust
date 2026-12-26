//! Reading a state, and what is done to it at the end of a window.

use std::collections::BTreeMap;
use std::mem;

use super::keys::{Changes, Part};
use super::{place, push};
use crate::{Budget, LimitKind, State, StateFile, TextId, Texts, Window, trim_space};

impl StateFile {
    /// Whether the state of the agent goes before this one.
    #[must_use]
    pub fn must_rebase(&self) -> bool {
        self.version == 0
    }

    /// The state in this file. Entries with the same key are joined, and of a value that is there twice
    /// the last level counts. A value gets the level of the same value with white space at its ends if
    /// that one is higher.
    #[must_use]
    pub fn state(self) -> State {
        let texts = self.texts;
        let mut set: BTreeMap<TextId, Vec<TextId>> = BTreeMap::new();
        for entry in self.set.into_iter().flatten() {
            let values = entry.values.unwrap_or_default();
            let known = set.entry(entry.key).or_default();
            if known.is_empty() {
                *known = values;
            } else {
                known.extend(values);
            }
        }
        // Sorted once at the end, so that many entries of one key are no more work than one.
        for values in set.values_mut() {
            values.sort_unstable();
            values.dedup();
        }

        let mut levels: BTreeMap<TextId, BTreeMap<TextId, f64>> = BTreeMap::new();
        for entry in self.levels.into_iter().flatten() {
            let known = levels.entry(entry.key).or_default();
            for (value, level) in entry.values.into_iter().flatten() {
                known.insert(value, level);
            }
        }
        for levels in levels.values_mut() {
            let mut higher = Vec::new();
            for (value, level) in &*levels {
                if let Some(trimmed) = without_space(&texts, *value)
                    && levels.contains_key(&trimmed)
                {
                    higher.push((trimmed, *level));
                }
            }
            for (value, level) in higher {
                if let Some(known) = levels.get_mut(&value)
                    && *known < level
                {
                    *known = level;
                }
            }
        }
        State {
            texts,
            set,
            levels,
            last_window: Some(self.last_window)
                .filter(|number| *number != 0)
                .map(Window::from_number),
        }
    }
}

/// The number of a value without the white space at its ends. `None` if it has none there, or if the
/// value without it is not stored.
fn without_space(texts: &Texts, value: TextId) -> Option<TextId> {
    let text = texts.get(value)?;
    if !has_space(text) {
        return None;
    }
    texts.find(trim_space(text))
}

/// Looks only at the first and the last character.
fn has_space(text: &str) -> bool {
    text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace)
}

/// Makes the new state after all keys of the window: keys without anything are left out, and levels are
/// taken over from keys without an ending and from values without white space.
pub(super) fn finish(
    state: &mut State,
    changes: &mut Changes,
    budget: &mut Budget,
) -> Result<(), LimitKind> {
    state.set.retain(|_, values| !values.is_empty());
    if let Some(empty) = state.texts.find("") {
        // A key can have an empty list from here on. The next window leaves it out.
        for values in state.set.values_mut() {
            values.retain(|value| *value != empty);
        }
    }
    state.levels.retain(|_, levels| !levels.is_empty());
    endings(state, changes, budget)?;
    spaces(state, changes, budget)
}

/// The key without its last ending.
fn without_ending(key: &str) -> Option<&str> {
    key.strip_suffix(".html")
        .or_else(|| key.strip_suffix(".#base64"))
}

/// A key with an ending takes over the levels of the key without it.
fn endings(state: &mut State, changes: &mut Changes, budget: &mut Budget) -> Result<(), LimitKind> {
    let State { texts, levels, .. } = state;
    let mut keys = Vec::new();
    for key in levels.keys() {
        let text = texts.get(*key).unwrap_or_default();
        if let Some(short) = without_ending(text).and_then(|short| texts.find(short))
            && levels.contains_key(&short)
        {
            push(&mut keys, (text, *key, short), budget)?;
        }
    }
    // A text comes before the same one with an ending, which so gets the levels of both.
    keys.sort_unstable_by_key(|(text, _, _)| *text);
    for (_, key, short) in keys {
        // Both are different keys. The levels of the shorter one go back to their place below.
        let from = levels.get_mut(&short).map(mem::take).unwrap_or_default();
        let result = take_over(levels, key, &from, changes, budget);
        if let Some(place) = levels.get_mut(&short) {
            *place = from;
        }
        result?;
    }
    Ok(())
}

fn take_over(
    levels: &mut BTreeMap<TextId, BTreeMap<TextId, f64>>,
    key: TextId,
    from: &BTreeMap<TextId, f64>,
    changes: &mut Changes,
    budget: &mut Budget,
) -> Result<(), LimitKind> {
    let Some(known) = levels.get_mut(&key) else {
        return Ok(());
    };
    for (value, level) in from {
        let is_new = !known.contains_key(value);
        let own = place(known, *value, budget)?;
        if is_new || *own < *level {
            let change = (*own, *level);
            *own = *level;
            changes.note((key, *value), Part::Endings, change, budget)?;
        }
    }
    Ok(())
}

/// A value with white space at its ends takes over a higher level of the value without it.
fn spaces(state: &mut State, changes: &mut Changes, budget: &mut Budget) -> Result<(), LimitKind> {
    // Each text is only trimmed once, also if many keys have it.
    let mut trimmed: BTreeMap<TextId, Option<TextId>> = BTreeMap::new();
    let mut higher = Vec::new();
    for (key, levels) in &mut state.levels {
        higher.clear();
        for (value, level) in &*levels {
            if !state.texts.get(*value).is_some_and(has_space) {
                continue;
            }
            let short = match trimmed.get(value) {
                Some(known) => *known,
                None => {
                    let short = without_space(&state.texts, *value);
                    *place(&mut trimmed, *value, budget)? = short;
                    short
                }
            };
            let other = short.and_then(|short| levels.get(&short));
            if let Some(other) = other.copied().filter(|other| other > level) {
                push(&mut higher, (*value, other), budget)?;
            }
        }
        for (value, other) in &higher {
            if let Some(level) = levels.get_mut(value) {
                let change = (*level, *other);
                *level = *other;
                changes.note((*key, *value), Part::Spaces, change, budget)?;
            }
        }
    }
    Ok(())
}
