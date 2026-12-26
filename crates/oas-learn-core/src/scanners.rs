//! Sources that look like scanners.

use std::collections::BTreeSet;

use crate::Groups;

/// What the sources sent in a window: source -> key -> indicators.
#[derive(Clone, Default)]
pub struct Monitor {
    pub groups: Groups,
}

impl Monitor {
    // Stub: learnd 07
    /// Adds the file of another agent.
    pub fn merge(&mut self, _other: Self) {}
}

/// The last windows, at most 5. The oldest one is the first.
#[derive(Clone, Default)]
pub struct ScannerState {
    pub windows: Vec<Monitor>,
}

/// The sources that look like scanners.
#[derive(Clone, Default)]
pub struct Suspects(pub BTreeSet<String>);

impl ScannerState {
    // Stub: learnd 07
    /// Adds a window. The oldest one goes when there are too many.
    pub fn push(&mut self, _window: Monitor) {}

    // Stub: learnd 07
    #[must_use]
    pub fn suspects(&self) -> Suspects {
        Suspects::default()
    }
}
