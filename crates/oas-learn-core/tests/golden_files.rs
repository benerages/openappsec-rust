//! The files in the golden sequences, against what the learning service in Go reads and writes.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::Path;

use common::{Reading, Sequence, again, sequences};
use oas_learn_core::{Budget, Encoding, Limits};

/// The kind of a file that the service writes.
fn kind_of(path: &str) -> &'static str {
    let ends = [
        ("/remote/confidence.data", "state"),
        ("/remote/data.data", "trust"),
        ("/msrv/carry-on.data", "window"),
        ("/ScannersDetector/remote/state.data", "scanners"),
    ];
    let found = ends.iter().find(|(end, _)| path.ends_with(end));
    found.unwrap_or_else(|| panic!("no kind for {path}")).1
}

/// Reads and writes each file that Go has written. Nothing in it may change.
fn written(sequence: &Sequence, reading: &mut Reading) {
    for (step, answers) in &sequence.answers {
        for answer in answers {
            let files = answer.get("written").and_then(|files| files.as_array());
            for file in files.into_iter().flatten() {
                let path = file[0].as_str().unwrap();
                let name = format!("sequence {} step {step} {path}", sequence.id);
                let kind = kind_of(path);
                let bytes = file[2].to_string().into_bytes();
                let mut budget = Budget::new(Limits::DEFAULT);
                let ours = again(kind, &mut &*bytes, &mut budget, Encoding::Plain);
                let (ours, _) = ours.unwrap_or_else(|error| panic!("{name}: {error}"));
                let ours = serde_json::from_slice(&ours).unwrap();
                reading.compare(&name, kind, &file[2], &ours);
            }
        }
    }
}

#[test]
fn every_golden_file_reads_and_writes_the_same_meaning() {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../oas-learnd-eval/tests/golden");
    let (mut count, mut read, mut stored) = (0, Reading::default(), Reading::default());
    for name in ["01-operations", "02-mixed", "03-faults"] {
        let steps = golden.join(format!("{name}.steps.jsonl.gz"));
        let answers = golden.join(format!("{name}.answers.jsonl.gz"));
        for sequence in sequences(&steps, &answers) {
            count += 1;
            read.steps(&sequence);
            written(&sequence, &mut stored);
        }
    }
    assert_eq!(read.unexplained, Vec::<String>::new());
    assert_eq!(stored.unexplained, Vec::<String>::new());
    assert_eq!(count, 708);
    assert_eq!((read.damaged, read.equal, read.listed), (107, 140, 12));
    let places = [
        ("no unifiedIndicators", 2),
        ("null for an empty list", 3),
        ("other decision", 10),
    ];
    assert_eq!(read.places, places.into());
    assert_eq!((stored.equal, stored.listed), (14_427, 262));
    assert_eq!(stored.places, [("null for an empty list", 265)].into());
}
