#![no_main]

// Stub: learnd 04
use libfuzzer_sys::fuzz_target;
use oas_learn_core::never_learned;

fuzz_target!(|key: &str| {
    let _ = never_learned(key);
});
