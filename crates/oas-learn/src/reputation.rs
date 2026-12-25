//! What was counted for each sender.

use oas_engine::{Entry, ReputationView, StateEvent, step};

use crate::state::{Age, Bounded};

/// The cleanup is looked at once before each event. The entry `one-cleanup-per-count`: it is not
/// repeated while the count stays the same.
const CLEANUP_EVERY: u64 = 200_000;

#[derive(Clone, Debug)]
pub(crate) struct Clients {
    sources: Bounded<Entry>,
    user_agents: Bounded<Entry>,
    /// Source and user agent.
    both: Bounded<Entry>,
    /// The clean requests in `both`, for entries without and with a mark.
    new: Total,
    marked: Total,
    mean: f64,
    variance: f64,
    count: u64,
    /// `count` at the last cleanup.
    cleaned_at: Option<u64>,
    avg_count: f64,
}

/// Sums up `legit`, so that nothing has to visit all entries.
#[derive(Clone, Copy, Debug, Default)]
struct Total {
    legit: u64,
    entries: u64,
}

impl Default for Clients {
    fn default() -> Self {
        let new = ReputationView::default();
        Self {
            sources: Bounded::default(),
            user_agents: Bounded::default(),
            both: Bounded::default(),
            new: Total::default(),
            marked: Total::default(),
            mean: new.mean,
            variance: new.variance,
            count: new.count,
            cleaned_at: None,
            avg_count: new.avg_count,
        }
    }
}

impl Clients {
    /// The state after a cleanup that is due.
    pub(crate) fn view(&self, source: &[u8], user_agent: &[u8]) -> ReputationView {
        let is_due = self.is_cleanup_due();
        let entry = |found: Option<(&Entry, Age)>| match found {
            Some((entry, Age::New)) => Entry {
                to_remove: is_due,
                ..*entry
            },
            Some((entry, Age::Marked)) if !is_due => Entry {
                to_remove: true,
                ..*entry
            },
            _ => Entry::default(),
        };
        ReputationView {
            source: entry(self.sources.get(source)),
            user_agent: entry(self.user_agents.get(user_agent)),
            both: entry(self.both.get((source, user_agent))),
            mean: self.mean,
            variance: self.variance,
            count: self.count,
            avg_count: if is_due {
                self.mean_of_legit()
            } else {
                self.avg_count
            },
        }
    }

    /// Applies an event of this client.
    pub(crate) fn apply(&mut self, source: &[u8], user_agent: &[u8], event: &StateEvent) {
        let mut view = self.view(source, user_agent);
        if self.is_cleanup_due() {
            self.clean_up();
        }
        step(&mut view, event);
        self.mean = view.mean;
        self.variance = view.variance;
        self.count = view.count;
        self.avg_count = view.avg_count;
        self.sources.put(source, view.source);
        self.user_agents.put(user_agent, view.user_agent);

        let before = self
            .both
            .get((source, user_agent))
            .map(|(entry, age)| (*entry, age));
        let age = before.map_or(Age::New, |(_, age)| age);
        let gone = self.both.put((source, user_agent), view.both);
        for (entry, age) in [before, gone].into_iter().flatten() {
            self.total(age).remove(&entry);
        }
        self.total(age).add(&view.both);
    }

    fn is_cleanup_due(&self) -> bool {
        self.count.is_multiple_of(CLEANUP_EVERY) && self.cleaned_at != Some(self.count)
    }

    fn clean_up(&mut self) {
        self.cleaned_at = Some(self.count);
        self.sources.clean_up();
        self.user_agents.clean_up();
        self.both.clean_up();
        self.marked = std::mem::take(&mut self.new);
    }

    fn total(&mut self, age: Age) -> &mut Total {
        match age {
            Age::New => &mut self.new,
            Age::Marked => &mut self.marked,
        }
    }

    /// 0 without entries.
    fn mean_of_legit(&self) -> f64 {
        let entries = self.new.entries.saturating_add(self.marked.entries);
        let legit = self.new.legit.saturating_add(self.marked.legit);
        legit as f64 / entries.max(1) as f64
    }

    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        let texts = [self.sources.visits(), self.user_agents.visits()];
        texts.iter().chain(&[self.both.visits()]).sum()
    }
}

impl Total {
    fn add(&mut self, entry: &Entry) {
        self.legit = self.legit.saturating_add(entry.legit.into());
        self.entries = self.entries.saturating_add(1);
    }

    fn remove(&mut self, entry: &Entry) {
        self.legit = self.legit.saturating_sub(entry.legit.into());
        self.entries = self.entries.saturating_sub(1);
    }
}
