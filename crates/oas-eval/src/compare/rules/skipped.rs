//! Differences in content that is not examined.

use std::collections::BTreeSet;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Parser};

// Stub: task 08. No difference is known.
pub(crate) const IDS: &[&str] = &[];

/// What the decoder must find, found without it.
pub(crate) fn find(_parser: Parser, _args: &Args, _input: &[u8]) -> Option<Found> {
    None
}

pub(crate) fn explain(_c: &Compared<'_>, _allowed: &Allowed) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
