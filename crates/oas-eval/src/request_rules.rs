//! Known differences that show only in whole requests, or in a part that is not a decoder.
//!
//! Each file of `docs/differences` that does not belong to a decoder has a module with its ids
//! here.

pub(crate) mod clean_headers;
pub(crate) mod deep;
pub(crate) mod request;
pub(crate) mod signatures;
pub(crate) mod text;
pub(crate) mod verdict;

/// The ids of all modules.
pub(crate) fn ids() -> impl Iterator<Item = &'static str> {
    let all: [&[&str]; 6] = [
        clean_headers::IDS,
        deep::IDS,
        request::IDS,
        signatures::IDS,
        text::IDS,
        verdict::IDS,
    ];
    all.into_iter().flatten().copied()
}
