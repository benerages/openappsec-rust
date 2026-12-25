//! Differences in nested decoding.

use std::collections::BTreeSet;

use crate::compare::Allowed;
use crate::compare_requests::RequestDifference;

pub(crate) const IDS: &[&str] = &[
    "depth-lost",
    "empty-part",
    "long-name",
    "long-value-parts",
    "name-restored",
    "nosql-prefix",
    "value-not-lost",
];

// Stub: task 23
pub(crate) fn explain(
    _difference: &RequestDifference<'_>,
    _allowed: &Allowed,
) -> BTreeSet<&'static str> {
    BTreeSet::new()
}
