#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{Budget, Limits, Outcome};
use oas_engine::{Sample, Scratch, Stage, ValueWork, scan, scan_response};

fuzz_target!(|data: &[u8]| {
    let Some(model) = oas_fuzz::model() else {
        return;
    };
    let mut budget = Budget::new(Limits::default());
    let mut scratch = Scratch::default();
    for stage in [Stage::Url, Stage::Header, Stage::Other] {
        let sample = Sample {
            value: data,
            stage,
            binary: false,
            split: None,
        };
        let sigs = &model.signatures;
        let result = scan(
            &sample,
            sigs,
            ValueWork::Unbounded,
            &mut scratch,
            &mut budget,
        );
        assert!(!matches!(result.outcome, Outcome::Malformed { .. }));
    }
    let _ = scan_response(data, &model.signatures, &mut budget);
});
