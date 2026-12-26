#![no_main]

// Stub: learnd 05
use libfuzzer_sys::fuzz_target;
use oas_learn_core::{Budget, Limits, Log, read};

fuzz_target!(|data: &[u8]| {
    let _ = read::<Log>(&mut &*data, &mut Budget::new(Limits::DEFAULT));
});
