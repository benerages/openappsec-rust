//! What trusted sources sent.

use crate::Groups;

/// Key -> value -> trusted sources.
#[derive(Clone, Default)]
pub struct Trust {
    pub groups: Groups,
}

impl Trust {
    // Stub: learnd 07
    /// Adds all that is in `other`.
    pub fn merge(&mut self, _other: Self) {}
}
