#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_agent::SharedBytes;

// Stub: task 10
fuzz_target!(|bytes: (u16, u16)| {
    let shared = SharedBytes::new(bytes.0.into());
    if shared.take(bytes.1.into()) {
        shared.give(bytes.1.into());
    }
});
