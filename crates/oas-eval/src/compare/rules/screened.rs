//! Differences in JSON inside a JSON string.

use std::collections::BTreeSet;

use crate::compare::{Allowed, Compared};

// Stub: task 05. No difference is known.
pub(crate) const IDS: &[&str] = &[];

pub(crate) fn explain(_c: &Compared<'_>, _allowed: &Allowed) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
