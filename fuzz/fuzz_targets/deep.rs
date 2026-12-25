#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_fuzz::{Input, check_deep};

fuzz_target!(|input: Input| check_deep(&input));
