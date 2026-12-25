//! Differences in nested decoding.

use std::collections::BTreeSet;

use crate::compare::Allowed;
use crate::compare_requests::RequestDifference;

// Stub: task 22. No difference is known.
pub(crate) const IDS: &[&str] = &[];

// Stub: task 22
pub(crate) fn explain(
    _difference: &RequestDifference<'_>,
    _allowed: &Allowed,
) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
