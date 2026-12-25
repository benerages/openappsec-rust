//! For tests: the inputs in `tests/golden` and the answers of the C++ agent to them.
#![allow(clippy::panic)] // Only tests call this, and it tells them what is wrong.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::de::DeserializeOwned;

use crate::compare::{Allowed, Comparison, compare};

fn crate_file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn open(name: &str) -> BufReader<GzDecoder<File>> {
    let path = crate_file("tests/golden").join(format!("{name}.jsonl.gz"));
    match File::open(&path) {
        Ok(file) => BufReader::new(GzDecoder::new(file)),
        Err(error) => panic!("{}: {error}", path.display()),
    }
}

/// Compares a decoder with `<name>.cases.jsonl.gz` and `<name>.oracle.jsonl.gz`. Panics if a line
/// is missing or wrong, or if there is a difference that is not listed in `docs/differences`.
/// Differences that wait for a consent are only counted.
pub fn check_decoder(name: &str) -> Comparison {
    let allowed = match Allowed::read(&crate_file("../../docs/differences")) {
        Ok(allowed) => allowed,
        Err(error) => panic!("{error}"),
    };
    let cases = open(&format!("{name}.cases"));
    let result = compare(cases, open(&format!("{name}.oracle")), &allowed);
    if let Some(stop) = &result.stopped {
        panic!("{name}: {stop}");
    }
    assert!(result.unexplained == 0, "{name}: {result}");
    result
}

/// Reads all lines of `<name>.jsonl.gz`. Panics if there is none or one is wrong.
pub fn read_lines<T: DeserializeOwned>(name: &str) -> Vec<T> {
    let mut lines = Vec::new();
    for (line, number) in open(name).lines().zip(1..) {
        let value = line.map_err(serde_json::Error::io);
        match value.and_then(|line| serde_json::from_str(&line)) {
            Ok(value) => lines.push(value),
            Err(error) => panic!("{name}: line {number}: {error}"),
        }
    }
    assert!(!lines.is_empty(), "{name}: there are no lines");
    lines
}
