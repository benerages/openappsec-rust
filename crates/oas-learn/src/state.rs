//! The state of one asset.

use oas_engine::{Effects, HistoryKey, Reputation, ReputationView};

/// Lives in memory.
#[derive(Debug, Default)]
pub struct AssetState {}

impl AssetState {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 19. It always is a new state.
impl Reputation for AssetState {
    fn view(&self, _source: &[u8], _user_agent: &[u8]) -> ReputationView {
        ReputationView::default()
    }

    fn fp_scores(&self, _uri: &[u8], _name: &[u8]) -> (f64, f64) {
        (10.0, 10.0)
    }

    fn seen(&self, _key: &HistoryKey<'_>) -> bool {
        false
    }
}

/// Applies the events of a verdict, in their order.
pub fn commit(_state: &mut AssetState, _effects: &Effects) {
    // Stub: task 19
}
