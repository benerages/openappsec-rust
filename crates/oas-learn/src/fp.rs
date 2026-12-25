//! How often a URI and a name were reported without an attack.

use oas_engine::{Class, HistoryKey};

use crate::state::{Bounded, Pair, pair};

/// All stored scores are computed again when so many events were counted.
const COMPUTE_EVERY: u64 = 20;

#[derive(Debug, Default)]
pub(crate) struct FalsePositives {
    uris: Bounded<Vec<u8>, Counter>,
    names: Bounded<Vec<u8>, Counter>,
    /// URI and name of true positives.
    pages: Bounded<Pair, ()>,
    /// Source and user agent of false positives.
    clients: Bounded<Pair, ()>,
    /// Events that were counted.
    counted: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    true_positives: u32,
    false_positives: u32,
}

/// No computation has to visit it: the counts at the last one are known when somebody asks.
#[derive(Clone, Copy, Debug, Default)]
struct Counter {
    now: Counts,
    /// The number of computations before `now` was changed last.
    computations: u64,
    /// The counts at the last of these computations.
    stored: Counts,
}

impl Counts {
    fn score(self) -> f64 {
        let true_positives = f64::from(self.true_positives) + 51.0;
        10.0 * true_positives / (10.0 * f64::from(self.false_positives) + true_positives)
    }
}

impl Counter {
    fn stored(&self, computations: u64) -> Counts {
        if self.computations < computations {
            self.now
        } else {
            self.stored
        }
    }
}

impl FalsePositives {
    /// For the URI and for the name.
    pub(crate) fn scores(&self, uri: &[u8], name: &[u8]) -> (f64, f64) {
        let score = |map: &Bounded<Vec<u8>, Counter>, key: &[u8]| {
            let counter = map.get(key.to_vec()).map(|(counter, _)| *counter);
            // Without counts it is 10.
            let counter = counter.unwrap_or_default();
            counter.stored(self.computations()).score()
        };
        (score(&self.uris, uri), score(&self.names, name))
    }

    pub(crate) fn seen(&self, key: &HistoryKey<'_>) -> bool {
        let (map, one, other) = match key {
            HistoryKey::UriParam(uri, name) => (&self.pages, uri, name),
            HistoryKey::Client(source, user_agent) => (&self.clients, source, user_agent),
        };
        map.get(pair(one, other)).is_some()
    }

    /// Marks the pair that belongs to the class as seen.
    pub(crate) fn remember(&mut self, class: Class, page: (&[u8], &[u8]), client: (&[u8], &[u8])) {
        let (map, (one, other)) = match class {
            Class::TruePositive => (&mut self.pages, page),
            Class::FalsePositive => (&mut self.clients, client),
            Class::Unknown => return,
        };
        map.put(pair(one, other), ());
    }

    pub(crate) fn count(&mut self, class: Class, uri: &[u8], name: &[u8]) {
        let (more_true, more_false) = match class {
            Class::TruePositive => (1, 0),
            Class::FalsePositive => (0, 1),
            Class::Unknown => return,
        };
        let computations = self.computations();
        for (map, key) in [(&mut self.uris, uri), (&mut self.names, name)] {
            let before = map.get(key.to_vec()).map(|(counter, _)| *counter);
            let before = before.unwrap_or_default();
            let Counts {
                true_positives,
                false_positives,
            } = before.now;
            let counter = Counter {
                now: Counts {
                    true_positives: true_positives.saturating_add(more_true),
                    false_positives: false_positives.saturating_add(more_false),
                },
                computations,
                stored: before.stored(computations),
            };
            map.put(key.to_vec(), counter);
        }
        self.counted = self.counted.saturating_add(1);
    }

    /// How often all scores were computed so far.
    fn computations(&self) -> u64 {
        self.counted / COMPUTE_EVERY
    }

    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        let counters = [self.uris.visits(), self.names.visits()];
        let pairs = [self.pages.visits(), self.clients.visits()];
        counters.iter().chain(&pairs).sum()
    }
}
