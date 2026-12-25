//! Differences in serialised PHP.

use std::collections::BTreeSet;

use crate::compare::{Allowed, Compared};

// Stub: task 11. No difference is known.
pub(crate) const IDS: &[&str] = &[];

pub(crate) fn explain(_c: &Compared<'_>, _allowed: &Allowed) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
