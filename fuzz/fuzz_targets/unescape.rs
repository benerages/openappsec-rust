#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{Budget, Limits};
use oas_engine::unescape;

fuzz_target!(|data: &[u8]| {
    let mut budget = Budget::new(Limits::default());
    let (mut out, mut tmp) = (b"before".to_vec(), b"before".to_vec());
    if unescape(data, &mut out, &mut tmp, &mut budget).is_ok() {
        assert!(out.is_ascii());
        assert!(out.len() <= data.len());
        let mut fresh = Vec::new();
        unescape(data, &mut fresh, &mut Vec::new(), &mut budget).unwrap();
        assert_eq!(out, fresh, "used and new buffers");
    }
});
