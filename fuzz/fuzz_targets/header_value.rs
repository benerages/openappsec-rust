#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::HeaderValue;
use oas_fuzz::{Input, check};

fuzz_target!(|input: Input| check(&input, HeaderValue::new));
