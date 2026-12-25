//! Differences in serialised PHP.

use std::collections::BTreeSet;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

// Stub: task 11. No difference is known.
pub(crate) const IDS: &[&str] = &[];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, _input: &[u8]) -> Option<Found> {
    None
}

pub(crate) fn explain(_c: &Compared<'_>, _allowed: &Allowed) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
