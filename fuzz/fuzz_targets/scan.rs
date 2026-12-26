#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_fuzz::{Value, check_scan};

fuzz_target!(|input: Value| check_scan(&input));
