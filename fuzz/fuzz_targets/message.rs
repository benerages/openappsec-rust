#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_agent::parse;

// Stub: task 09
fuzz_target!(|bytes: &[u8]| {
    let _ = parse(bytes);
});
