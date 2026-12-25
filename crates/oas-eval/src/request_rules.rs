//! Known differences that show only in whole requests, or in a part that is not a decoder.
//!
//! Each file of `docs/differences` that does not belong to a decoder has a module with its ids
//! here.

use std::collections::BTreeSet;

use crate::compare::Allowed;
use crate::compare_requests::RequestDifference;

pub(crate) mod clean_headers;
pub(crate) mod deep;
pub(crate) mod request;
pub(crate) mod score;
pub(crate) mod signatures;
pub(crate) mod text;
pub(crate) mod verdict;

/// The ids of all modules.
pub(crate) fn ids() -> impl Iterator<Item = &'static str> {
    let all: [&[&str]; 7] = [
        clean_headers::IDS,
        deep::IDS,
        request::IDS,
        score::IDS,
        signatures::IDS,
        text::IDS,
        verdict::IDS,
    ];
    all.into_iter().flatten().copied()
}

/// The listed differences that account for all differences in the values of a request.
pub(crate) fn explain(
    difference: &RequestDifference<'_>,
    allowed: &Allowed,
) -> BTreeSet<&'static str> {
    let mut ids = deep::explain(difference, allowed);
    ids.extend(request::explain(difference, allowed));
    ids
}
