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
///
/// `view` is the state after a cleanup that is due. Events that are not about a client change
/// nothing here.
pub fn step(view: &mut ReputationView, event: &StateEvent) -> Standing {
    match event {
        StateEvent::Clean { .. } => {
            for entry in entries(view) {
                entry.legit = entry.legit.saturating_add(1);
            }
            update(view)
        }
        StateEvent::Attack {
            strength, punish, ..
        } => {
            if *punish {
                let more = round(*strength, 5) * 8.0;
                for entry in entries(view) {
                    entry.missed = entry.missed.saturating_add(1);
                    entry.attacks += more;
                }
            }
            // Both change the mean, and only the second result counts.
            update(view);
            update(view)
        }
        StateEvent::Observed { .. } => update(view),
        StateEvent::Classified { .. } | StateEvent::LearnScore { .. } => {
            let absolute = absolute(view);
            standing(view, absolute)
        }
    }
}

fn entries(view: &mut ReputationView) -> [&mut Entry; 3] {
    [&mut view.source, &mut view.user_agent, &mut view.both]
}

/// Adds the client to the mean and compares it with the others.
fn update(view: &mut ReputationView) -> Standing {
    let absolute = absolute(view);
    if absolute > 1.0 {
        let count = view.count as f64;
        let before = view.mean;
        view.mean = (before * count + absolute) / (count + 1.0);
        let (distance, moved) = (absolute - before, view.mean - before);
        view.variance =
            (view.variance * count + distance * distance) / (count + 1.0) - moved * moved;
        view.count = view.count.saturating_add(1);
    }
    standing(view, absolute)
}

fn standing(view: &ReputationView, absolute: f64) -> Standing {
    let middle = (view.mean + 100.0) / 2.0;
    let width = (libm::sqrt(view.variance) / 0.15 + 5.0) / 2.0;
    let share = 0.5 + 0.5 * libm::erf((absolute - middle) / width / 2.0);
    Standing {
        relative: 10.0 * round(share, 3),
        absolute,
    }
}

/// The mean of the three entries.
fn absolute(view: &ReputationView) -> f64 {
    let of = |entry: &Entry| reputation(entry, view.avg_count);
    (of(&view.source) + of(&view.user_agent) + of(&view.both)) / 3.0
}

fn reputation(entry: &Entry, avg_count: f64) -> f64 {
    let missed = 100.0 - share(5.0, f64::from(entry.missed));
    let missing = (40.0 - avg_count.trunc()).max(1.0);
    let suspicious = share(f64::from(entry.legit) + missing + 20.0, entry.attacks * 4.0);
    let legit = (100.0 - suspicious) * 4.0 / 5.0 + 20.0;
    // 67 stands for a part of the C++ agent that always has this value.
    let constant = ((67.0 + missed) / 2.0).trunc();
    constant * legit * missed / 100.0 / 100.0
}

/// How much of both is `positive`, in whole percent. It is `cd` in `verdict.md`.
fn share(count: f64, positive: f64) -> f64 {
    ((positive + 1.0) * 100.0 / (positive + count + 1.0)).trunc()
}

/// Half away from zero.
fn round(value: f64, digits: i32) -> f64 {
    let factor = 10_f64.powi(digits);
    (value * factor).round() / factor
}
