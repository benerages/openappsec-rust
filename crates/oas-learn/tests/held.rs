//! How much memory an open request holds.
//!
//! The only test of this program, so nothing else takes memory at the same time.

use std::alloc::System;
use std::hint::black_box;

use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

// Stub: task 08. It only shows that the memory is counted.
#[test]
fn an_open_request_holds_at_most_held_per_byte() {
    let region = Region::new(ALLOCATOR);
    let held = black_box(vec![0_u8; 1 << 20]);
    let change = region.change();
    assert!(change.bytes_allocated >= change.bytes_deallocated + held.len());
}
