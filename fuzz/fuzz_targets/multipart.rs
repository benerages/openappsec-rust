#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{Multipart, PartHeaders};
use oas_fuzz::{Input, check};

fuzz_target!(|input: Input| {
    for part_headers in [PartHeaders::Ignored, PartHeaders::Examined] {
        check(&input, || Multipart::with_part_headers(b"B", part_headers));
    }
});
