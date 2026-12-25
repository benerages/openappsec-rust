#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{Budget, Limits, base64};

fuzz_target!(|data: &[u8]| {
    let mut budget = Budget::new(Limits::default());
    for offset in [0, 1] {
        let _ = base64::test(data, offset, &mut budget);
    }
    let _ = base64::replace(data, &mut budget);
    let _ = base64::align(data);
});
