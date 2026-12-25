#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_fuzz::{Request, check_inspect};

fuzz_target!(|input: Request| check_inspect(&input));
