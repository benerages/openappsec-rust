#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_fuzz::{Input, check_inspect};

fuzz_target!(|input: Input| check_inspect(&input));
