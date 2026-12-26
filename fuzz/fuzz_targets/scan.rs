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
        let mut scan_with = |work| {
            let before = budget.work_used();
            let result = scan(&sample, sigs, work, &mut scratch, &mut budget);
            assert!(!matches!(result.outcome, Outcome::Malformed { .. }));
            (result, budget.work_used().saturating_sub(before))
        };
        let (all, _) = scan_with(ValueWork::Unbounded);
        let (bounded, used) = scan_with(ValueWork::Bounded);
        if let Some(limits) = ValueWork::Bounded.limits() {
            assert!(used <= limits.scan_work(data.len()));
        }
        // Without a limit both find the same.
        if all.outcome == Outcome::Complete && bounded.outcome == Outcome::Complete {
            assert_eq!(all, bounded);
        }
    }
    let _ = scan_response(data, &model.signatures, &mut budget);
});
