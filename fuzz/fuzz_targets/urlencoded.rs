#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::UrlEncoded;
use oas_fuzz::{Input, check};

fuzz_target!(|input: Input| {
    for (percent, plus) in [(true, true), (true, false), (false, true), (false, false)] {
        check(&input, || UrlEncoded::with_decoding(b'&', percent, plus));
    }
});
