//! What the interfaces promise, whatever is behind them.

use std::time::Duration;

use oas_agent::{CppVerdict, SessionLimits, SharedBytes};
use oas_eval as _; // Stub: task 10

#[test]
fn only_two_verdicts_block() {
    for (number, verdict, blocks) in [
        (0, CppVerdict::Inspect, false),
        (1, CppVerdict::Accept, false),
        (2, CppVerdict::Drop, true),
        (3, CppVerdict::Inject, false),
        (4, CppVerdict::Irrelevant, false),
        (5, CppVerdict::Reconf, false),
        (6, CppVerdict::Delayed, false),
        (7, CppVerdict::LimitResponseHeaders, false),
        (8, CppVerdict::CustomResponse, true),
    ] {
        assert_eq!(verdict as u16, number);
        assert_eq!(verdict.blocks(), blocks, "{verdict:?}");
    }
}

#[test]
fn the_limits_are_those_of_the_text() {
    let limits = SessionLimits::default();
    assert_eq!(limits.open, 1024);
    assert_eq!(limits.state_entries, 8000);
    assert_eq!(limits.head_bytes, 1_114_112);
    assert_eq!(limits.headers, 16_384);
    assert_eq!(limits.age, Duration::from_mins(1));
    assert_eq!(limits.grace, Duration::from_secs(2));
}

#[test]
fn connections_can_share_the_bytes() {
    fn is_sync<T: Sync>() {}
    is_sync::<SharedBytes>();
}
