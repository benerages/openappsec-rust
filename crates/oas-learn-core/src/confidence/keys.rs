//! What a window does to the levels and the set of each of its keys.

use std::collections::BTreeMap;

use super::weights::Weights;
use super::{place, push, step};
use crate::read::cost;
use crate::{Budget, LimitKind, Params, State, TextId, Texts};

/// From this level on, a value belongs to the set of its key.
const LEARNED: f64 = 100.0;

/// What is left of the level of a value that was not seen.
const UNSEEN: f64 = 0.8;

/// The parts of [`super::learn`] that change levels, in their order. Each of them changes a level at
/// most once.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Part {
    Window,
    Endings,
    Spaces,
}

struct Change {
    key: TextId,
    value: TextId,
    part: Part,
    /// The level before this change, 0 if there was none.
    before: f64,
}

/// Every change of a level, for the numbers in the log.
#[derive(Default)]
pub(super) struct Changes(Vec<Change>);

impl Changes {
    /// Notes a level that gets a new number.
    pub fn note(
        &mut self,
        (key, value): (TextId, TextId),
        part: Part,
        (before, after): (f64, f64),
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        if before == after {
            return Ok(());
        }
        let change = Change {
            key,
            value,
            part,
            before,
        };
        push(&mut self.0, change, budget)
    }

    /// How many levels are higher and how many are lower than before the first change.
    pub fn count(mut self, state: &State) -> (u64, u64) {
        self.0
            .sort_unstable_by_key(|one| (one.key, one.value, one.part));
        self.0.dedup_by_key(|one| (one.key, one.value));
        let (mut raised, mut lowered) = (0_u64, 0_u64);
        for change in &self.0 {
            let levels = state.levels.get(&change.key);
            let Some(after) = levels.and_then(|levels| levels.get(&change.value)) else {
                continue;
            };
            if *after > change.before {
                raised = raised.saturating_add(1);
            } else if *after < change.before {
                lowered = lowered.saturating_add(1);
            }
        }
        (raised, lowered)
    }
}

/// Goes through the keys of a window.
pub(super) struct Keys<'a> {
    /// The texts of the window. The state has its own.
    texts: &'a Texts,
    weights: &'a Weights,
    params: &'a Params,
    null: Option<TextId>,
    state: &'a mut State,
    /// The values of the key in the window, with the numbers of the state.
    seen: Vec<TextId>,
    pub changes: Changes,
    pub learned: u64,
}

impl<'a> Keys<'a> {
    pub fn new(
        texts: &'a Texts,
        weights: &'a Weights,
        params: &'a Params,
        state: &'a mut State,
    ) -> Self {
        Self {
            texts,
            weights,
            params,
            null: texts.find(params.null_value),
            state,
            seen: Vec::new(),
            changes: Changes::default(),
            learned: 0,
        }
    }

    /// Learns from one key. Says whether its data waits, and then `values` has only what waits.
    pub fn learn(
        &mut self,
        key: TextId,
        values: &mut BTreeMap<TextId, Vec<TextId>>,
        benign: bool,
        budget: &mut Budget,
    ) -> Result<bool, LimitKind> {
        let least = u64::from(self.params.min_sources);
        let leave_out = |sources: &mut Vec<TextId>| !benign && self.weights.leave_out(sources);
        if values.len() == 1 {
            let mut sources = values.values_mut();
            let enough = sources.any(|sources| {
                leave_out(sources);
                self.weights.count(sources) >= least
            });
            if enough && !benign {
                self.lower_unseen(key, values, budget)?;
            }
            return Ok(false);
        }

        let (mut total, mut any_left_out) = (0, false);
        if let Some(sources) = self.null.and_then(|null| values.get_mut(&null)) {
            any_left_out = leave_out(sources);
            total = self.weights.count(sources);
        }
        if total < least {
            if any_left_out {
                if total == 0 {
                    return Ok(false);
                }
                for sources in values.values_mut() {
                    leave_out(sources);
                }
            }
            values.retain(|_, sources| !sources.is_empty());
            return Ok(true);
        }

        for sources in values.values_mut() {
            leave_out(sources);
        }
        self.change_seen(key, values, total, benign, budget)?;
        if !benign {
            self.lower_unseen(key, values, budget)?;
        }
        Ok(false)
    }

    /// Changes the level of each value of the window but the null value.
    fn change_seen(
        &mut self,
        key: TextId,
        values: &BTreeMap<TextId, Vec<TextId>>,
        total: u64,
        benign: bool,
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        let State {
            texts, levels, set, ..
        } = &mut *self.state;
        let mut stored = |id: TextId, budget: &mut Budget| {
            let text = self.texts.get(id).unwrap_or_default();
            texts.add_counted(text, &mut |bytes| budget.take(bytes))
        };
        let key = stored(key, budget)?;
        let levels = place(levels, key, budget)?;
        let mut learned = Vec::new();
        for (value, sources) in values {
            if Some(*value) == self.null {
                continue;
            }
            let value = stored(*value, budget)?;
            let count = self.weights.count(sources);
            let mut step = step(count, total, benign, self.params);
            if benign {
                step *= 2.0;
            }
            let level = place(levels, value, budget)?;
            let before = *level;
            *level = not_negative(not_negative(before) + step);
            let change = (before, *level);
            self.changes
                .note((key, value), Part::Window, change, budget)?;
            if *level >= LEARNED {
                push(&mut learned, value, budget)?;
            }
        }
        if learned.is_empty() {
            return Ok(());
        }
        let known = place(set, key, budget)?;
        learned.retain(|value| known.binary_search(value).is_err());
        if learned.is_empty() {
            return Ok(());
        }
        let len = known.len().saturating_add(learned.len());
        budget.take(cost::heap(len.saturating_mul(size_of::<TextId>())))?;
        known.reserve_exact(learned.len());
        known.extend_from_slice(&learned);
        known.sort_unstable();
        // The empty value is not written.
        learned.retain(|value| texts.get(*value) != Some(""));
        let new = u64::try_from(learned.len()).unwrap_or(u64::MAX);
        self.learned = self.learned.saturating_add(new);
        Ok(())
    }

    /// Lowers the levels of the values that are not in the window.
    fn lower_unseen(
        &mut self,
        key: TextId,
        values: &BTreeMap<TextId, Vec<TextId>>,
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        let known = &self.state.texts;
        let find = |id: TextId| known.find(self.texts.get(id)?);
        let Some(key) = find(key) else {
            return Ok(());
        };
        let Some(levels) = self.state.levels.get_mut(&key) else {
            return Ok(());
        };
        self.seen.clear();
        for value in values.keys() {
            if let Some(value) = find(*value) {
                push(&mut self.seen, value, budget)?;
            }
        }
        self.seen.sort_unstable();
        for (value, level) in levels {
            if self.seen.binary_search(value).is_err() {
                let before = *level;
                *level *= UNSEEN;
                let change = (before, *level);
                self.changes
                    .note((key, *value), Part::Window, change, budget)?;
            }
        }
        Ok(())
    }
}

/// The level, or 0 if it is lower.
fn not_negative(level: f64) -> f64 {
    if level > 0.0 { level } else { 0.0 }
}
