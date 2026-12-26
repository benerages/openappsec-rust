//! The levels of the values, and the values that are learned.

use std::collections::BTreeMap;

use crate::{Budget, Groups, LimitKind, Suspects, Switches, TextId, Texts, Window};

/// What the agents saw in a window: key -> value -> sources.
#[derive(Clone, Default)]
pub struct Log {
    pub groups: Groups,
}

impl Log {
    // Stub: learnd 06
    /// Adds the file of another agent.
    pub fn merge(&mut self, _other: Self) {}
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

impl StateFile {
    // Stub: learnd 06
    /// Whether the state of the agent goes before this one.
    #[must_use]
    pub fn must_rebase(&self) -> bool {
        false
    }

    // Stub: learnd 06
    #[must_use]
    pub fn state(self) -> State {
        State::empty()
    }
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

    // Stub: learnd 06
    /// The window whose file with waiting data the window `now` uses.
    #[must_use]
    pub fn carried_in(&self, _now: Option<Window>) -> Option<Window> {
        None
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
    pub keys: u64,
    pub raised: u64,
    pub lowered: u64,
    pub learned: u64,
    pub waiting: u64,
}

// Stub: learnd 06
/// How much a window changes a level, before it is doubled for a benign parameter. `count` and
/// `total` have their weights already.
#[must_use]
pub fn step(_count: u64, _total: u64, _benign: bool, _params: &Params) -> f64 {
    f64::NAN
}

// Stub: learnd 06
/// Learns from one window.
///
/// # Errors
///
/// The limit that the job is over.
pub fn learn(input: Input<'_>, _budget: &mut Budget) -> Result<Output, LimitKind> {
    Ok(Output {
        state: input.state,
        carry_on: None,
        report: Report::default(),
    })
}
