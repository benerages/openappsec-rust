//! Differences in the verdict and the state.

// The golden file shows none of these, so tests of `oas-learn` do.
const BOUNDED_STATE: &str = "bounded-state";
const MARK_WITHOUT_TEXT: &str = "mark-without-text";
const ONE_CLEANUP_PER_COUNT: &str = "one-cleanup-per-count";

pub(crate) const IDS: &[&str] = &[BOUNDED_STATE, MARK_WITHOUT_TEXT, ONE_CLEANUP_PER_COUNT];
