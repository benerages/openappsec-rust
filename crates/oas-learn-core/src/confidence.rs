//! The levels of the values, and the values that are learned.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::read::cost;
use crate::{
    Budget, Groups, LimitKind, Suspects, Switches, TextId, Texts, Window, ln, never_learned,
};

mod carry;
mod keys;
mod state;
mod weights;

use keys::Keys;
use weights::{Titles, Weights};

/// What the agents saw in a window: key -> value -> sources.
#[derive(Clone, Default)]
pub struct Log {
    pub groups: Groups,
}

impl Log {
    /// Adds the file of another agent.
    pub fn merge(&mut self, other: Self) {
        self.groups.merge(other.groups);
    }
}

/// Data that waits for the next window, because it had too few sources.
#[derive(Clone, Default)]
pub struct CarryOn {
    pub log: Log,
    /// Key -> value -> source -> number of the last window with it, with the texts of `log`. What is
    /// not in there is from the window that has written the file.
    pub older: BTreeMap<TextId, BTreeMap<TextId, BTreeMap<TextId, i64>>>,
}

/// A state as it is in a file, with its order. A copy of the state of an agent keeps all of it. A list
/// is `None` if the file has `null` or no such field, and is written as `null` then.
#[derive(Clone, Default)]
pub struct StateFile {
    pub texts: Texts,
    pub version: i64,
    pub set: Option<Vec<SetEntry>>,
    pub levels: Option<Vec<LevelsEntry>>,
    /// 0 if there is none.
    pub last_window: i64,
}

#[derive(Clone)]
pub struct SetEntry {
    pub key: TextId,
    pub values: Option<Vec<TextId>>,
    pub second: i64,
}

#[derive(Clone)]
pub struct LevelsEntry {
    pub key: TextId,
    pub values: Option<Vec<(TextId, f64)>>,
}

/// What was learned about an asset.
#[derive(Clone)]
pub struct State {
    pub texts: Texts,
    /// Key -> learned values, sorted by number.
    pub set: BTreeMap<TextId, Vec<TextId>>,
    /// Key -> value -> level.
    pub levels: BTreeMap<TextId, BTreeMap<TextId, f64>>,
    pub last_window: Option<Window>,
}

impl State {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            texts: Texts::default(),
            set: BTreeMap::new(),
            levels: BTreeMap::new(),
            last_window: None,
        }
    }

    /// The window whose file with waiting data the window `now` uses.
    #[must_use]
    pub fn carried_in(&self, now: Option<Window>) -> Option<Window> {
        let now = now?;
        match self.last_window {
            Some(last) if last.number() != 0 => {
                if last.too_old(now) || now.too_old(last) {
                    return None;
                }
                last.next()
            }
            _ => Some(now),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Params {
    /// With fewer sources a key waits for the next window.
    pub min_sources: u32,
    /// So many windows with the smallest share raise a level to 100.
    pub min_intervals: i32,
    /// The value that lists all sources of a key.
    pub null_value: &'static str,
    /// Whether sources that look like scanners are left out.
    pub scanners: bool,
}

pub const INDICATORS: Params = Params {
    min_sources: 3,
    min_intervals: 5,
    null_value: "",
    scanners: true,
};

pub const TYPES: Params = Params {
    min_sources: 10,
    min_intervals: 5,
    null_value: "unknown",
    scanners: false,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decided {
    Benign,
    /// Any other text.
    Other,
}

/// What somebody decided about a parameter or a source.
#[derive(Clone)]
pub struct Decision {
    pub decided: Decided,
    pub event_type: String,
    pub title: String,
}

#[derive(Clone, Default)]
pub struct Decisions(pub Vec<Decision>);

pub struct Input<'a> {
    /// The name of the window, as the agent sent it.
    pub window: &'a str,
    pub log: Log,
    pub carried: Option<CarryOn>,
    pub state: State,
    pub decisions: &'a Decisions,
    pub scanners: Option<&'a Suspects>,
    pub params: &'a Params,
    pub switches: &'a Switches,
    pub learn_all_paths: bool,
}

pub struct Output {
    pub state: State,
    /// What waits, and the window that will use it.
    pub carry_on: Option<(Window, CarryOn)>,
    pub report: Report,
}

/// Numbers for the log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Keys in the log, with those that waited and without those that are never learned.
    pub keys: u64,
    /// Levels that are higher than before. A level that was not there counts as 0.
    pub raised: u64,
    /// Levels that are lower than before. A level that was removed does not count.
    pub lowered: u64,
    /// Values that are new in the set of their key, without the empty value, which is not written.
    pub learned: u64,
    /// Keys in the data that waits.
    pub waiting: u64,
}

/// How much a window changes a level, before it is doubled for a benign parameter. `count` and
/// `total` have their weights already.
///
/// The numbers of `params` have to be those of [`INDICATORS`] or [`TYPES`], or at least 2 sources and
/// 1 window.
#[must_use]
pub fn step(count: u64, total: u64, benign: bool, params: &Params) -> f64 {
    /// With this share of the sources, the least windows are enough.
    const SHARE: f64 = 0.8;
    let whole = (100.0 / f64::from(params.min_intervals)).ceil();
    if count == 0 {
        return -whole;
    }
    let mut ratio = count as f64 / total as f64;
    let mut count = count;
    if benign {
        ratio = ratio.max(0.25);
        count = count.max(2);
    }
    (whole * (ratio / SHARE)) * (ln(count as f64) / ln(f64::from(params.min_sources)))
}

/// Learns from one window.
///
/// What it keeps next to its input is counted in the budget before it is used. Its work is bounded by
/// what the budget has counted.
///
/// # Errors
///
/// The limit that the job is over.
pub fn learn(input: Input<'_>, budget: &mut Budget) -> Result<Output, LimitKind> {
    let Input {
        window,
        mut log,
        carried,
        mut state,
        decisions,
        scanners,
        params,
        // The default is the only behaviour yet.
        switches: _,
        learn_all_paths,
    } = input;
    let now = Window::parse(window);
    // Without a last window its number is 0, and 0 is not kept.
    let last = state.last_window.map_or(0, Window::number);
    let last = Window::from_number(last);
    let older = match (now, carried) {
        (Some(now), Some(carried)) => carry::join(&mut log, carried, now, last, budget)?,
        _ => carry::Older::new(),
    };

    let titles = Titles::new(decisions, budget)?;
    let removed = |texts: &Texts, key: TextId| {
        let key = texts.get(key).unwrap_or_default();
        !learn_all_paths && never_learned(key) && !titles.has_key(key)
    };
    let Groups { texts, mut entries } = log.groups;
    entries.retain(|key, _| !removed(&texts, *key));
    state.levels.retain(|key, _| !removed(&state.texts, *key));
    state.set.retain(|key, _| !removed(&state.texts, *key));

    let mut report = Report {
        keys: size(&entries),
        ..Report::default()
    };
    let scanners = scanners.filter(|_| params.scanners);
    let weights = Weights::new(&texts, decisions, scanners, params, budget)?;
    let mut keys = Keys::new(&texts, &weights, params, &mut state);
    let mut waiting = BTreeMap::new();
    while let Some((key, mut values)) = entries.pop_first() {
        let benign = titles.has_key(texts.get(key).unwrap_or_default());
        if keys.learn(key, &mut values, benign, budget)? {
            *place(&mut waiting, key, budget)? = values;
        }
    }
    report.learned = keys.learned;
    let mut changes = keys.changes;
    state::finish(&mut state, &mut changes, budget)?;
    (report.raised, report.lowered) = changes.count(&state);

    let mut carry_on = None;
    if let Some(now) = now {
        let new = last.max(now);
        state.last_window = Some(new).filter(|new| new.number() != 0);
        let replaces = !waiting.is_empty() || now <= last;
        if let Some(next) = new.next()
            && replaces
            && !now.too_old(new)
        {
            report.waiting = size(&waiting);
            let older = carry::older(&waiting, &older, now, new, budget)?;
            let groups = Groups {
                texts,
                entries: waiting,
            };
            let log = Log { groups };
            carry_on = Some((next, CarryOn { log, older }));
        }
    }
    Ok(Output {
        state,
        carry_on,
        report,
    })
}

fn size<K, V>(map: &BTreeMap<K, V>) -> u64 {
    u64::try_from(map.len()).unwrap_or(u64::MAX)
}

/// The value of a key. A new one is empty, and is counted before it is there.
fn place<'a, K: Ord, V: Default>(
    map: &'a mut BTreeMap<K, V>,
    key: K,
    budget: &mut Budget,
) -> Result<&'a mut V, LimitKind> {
    if map.is_empty() {
        budget.take(cost::node::<K, V>())?;
    }
    match map.entry(key) {
        Entry::Occupied(place) => Ok(place.into_mut()),
        Entry::Vacant(place) => {
            budget.take(cost::entry::<K, V>())?;
            Ok(place.insert(V::default()))
        }
    }
}

/// Adds an element, which is counted before.
fn push<T>(list: &mut Vec<T>, element: T, budget: &mut Budget) -> Result<(), LimitKind> {
    cost::grow(list, &mut |bytes| budget.take(bytes))?;
    list.push(element);
    Ok(())
}
