//! How a sender behaved before, and what that says about a finding.

/// What was counted for one sender.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Entry {
    pub legit: u32,
    pub attacks: f64,
    pub missed: u32,
    pub to_remove: bool,
}

/// The values of the state that a verdict depends on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ReputationView {
    pub source: Entry,
    pub user_agent: Entry,
    pub both: Entry,
    pub mean: f64,
    pub variance: f64,
    pub count: u64,
    pub avg_count: f64,
}

/// The view of a new state.
impl Default for ReputationView {
    fn default() -> Self {
        Self {
            source: Entry::default(),
            user_agent: Entry::default(),
            both: Entry::default(),
            mean: 40.0,
            variance: 100.0,
            count: 1000,
            avg_count: 20.0,
        }
    }
}

/// Read only, returns copies.
pub trait Reputation {
    /// Entries that the next step removes are already left out.
    fn view(&self, source: &[u8], user_agent: &[u8]) -> ReputationView;
    /// For the URI and for the name. Unknown: 10.
    fn fp_scores(&self, uri: &[u8], name: &[u8]) -> (f64, f64);
    fn seen(&self, key: &HistoryKey<'_>) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HistoryKey<'a> {
    /// URI and name.
    UriParam(&'a [u8], &'a [u8]),
    /// Source and user agent.
    Client(&'a [u8], &'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Unknown,
    FalsePositive,
    TruePositive,
}

/// A change of the state. It holds no finished values, so that it can be applied to a newer state.
#[derive(Clone, Debug, PartialEq)]
pub enum StateEvent {
    Clean {
        source: Vec<u8>,
        user_agent: Vec<u8>,
    },
    Attack {
        source: Vec<u8>,
        user_agent: Vec<u8>,
        strength: f64,
        punish: bool,
    },
    Observed {
        source: Vec<u8>,
        user_agent: Vec<u8>,
    },
    Classified {
        class: Class,
        uri: Vec<u8>,
        name: Vec<u8>,
        source: Vec<u8>,
        user_agent: Vec<u8>,
        count: bool,
    },
    LearnScore {
        class: Class,
        headers_pool: bool,
        keywords: Vec<Vec<u8>>,
        pairs: Vec<Vec<u8>>,
        html: bool,
        reputation: f64,
    },
}

/// How bad a sender is: compared with others, and on its own.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Standing {
    pub relative: f64,
    pub absolute: f64,
}

/// The only place with this arithmetic: `evaluate` uses it on a copy, `commit` on the state.
pub fn step(_view: &mut ReputationView, _event: &StateEvent) -> Standing {
    // Stub: task 19
    Standing {
        relative: 10.0,
        absolute: 100.0,
    }
}
