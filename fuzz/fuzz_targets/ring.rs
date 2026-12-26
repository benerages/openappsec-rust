#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_ipc::{Buffer, Geometry, Reader, Region};

// Stub: task 03
fuzz_target!(|segments: u8| {
    let Some(ring) = Geometry::new(segments.into()) else {
        return;
    };
    let mut reader = Reader::new(Region::heap(ring), ring);
    let _ = reader.read(&mut Buffer::new());
});
