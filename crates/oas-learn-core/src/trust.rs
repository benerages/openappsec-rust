//! What trusted sources sent.

use crate::Groups;

/// Key -> value -> trusted sources.
#[derive(Clone, Default)]
pub struct Trust {
    pub groups: Groups,
}

impl Trust {
    /// Adds all that is in `other`. A key without values and a value without sources stay.
    pub fn merge(&mut self, other: Self) {
        self.groups.merge(other.groups);
    }
}
