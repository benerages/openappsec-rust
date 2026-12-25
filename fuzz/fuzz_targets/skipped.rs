#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{FileTail, FileType, PdfTail, SensorData};
use oas_fuzz::{Input, check};

fuzz_target!(|input: Input| {
    check(&input, PdfTail::new);
    check(&input, SensorData::new);
    for kind in [FileType::Png, FileType::Jpeg, FileType::Pdf] {
        check(&input, || FileTail::new(kind));
    }
});
