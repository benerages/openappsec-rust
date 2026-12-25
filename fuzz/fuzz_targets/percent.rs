#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::Percent;
use oas_fuzz::{Input, check};

fuzz_target!(|input: Input| check(&input, Percent::new));
