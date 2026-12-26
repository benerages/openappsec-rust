//! What the interfaces promise, whatever is behind them.

#![allow(clippy::arithmetic_side_effects)]

use std::sync::Arc;

use oas_ipc::{Buffer, Geometry, MAX_MESSAGE, Memory, Reader, Region, SEGMENT, Writer};

fn is_send<T: Send>() {}
fn is_sync<T: Sync>() {}

#[test]
fn both_sides_can_be_in_threads_of_their_own() {
    is_sync::<Region>();
    is_send::<Reader>();
    is_send::<Writer>();
    is_send::<Reader<Arc<Region>>>();
    is_send::<Writer<Arc<Region>>>();
    is_send::<Buffer>();
}

#[test]
fn a_shared_region_is_a_memory_too() {
    fn is_memory<M: Memory>() {}
    is_memory::<Region>();
    is_memory::<Arc<Region>>();
}

/// Tries every position of an empty ring with the rule for a free place in `ring.md`.
#[test]
fn what_always_fits_really_does() {
    for segments in 2..=64_usize {
        let ring = Geometry::new(u16::try_from(segments).unwrap()).unwrap();
        let fits = |needed: usize| {
            (0..segments).all(|at| {
                let left = segments - at;
                needed < left || (needed == left && at > 0) || needed < at
            })
        };
        let needed = ring.always_fits().div_ceil(SEGMENT);
        assert!(fits(needed), "{segments} segments");
        // One more does not fit everywhere, unless no message is longer.
        assert!(ring.always_fits() == MAX_MESSAGE || !fits(needed + 1));
    }
}
