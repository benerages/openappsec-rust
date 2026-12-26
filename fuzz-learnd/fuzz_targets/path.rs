#![no_main]
use libfuzzer_sys::fuzz_target;
use oas_learnd::storage::StorePath;

fuzz_target!(|raw: &[u8]| {
    let _ = StorePath::new(raw);
});
