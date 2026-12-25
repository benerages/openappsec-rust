//! Helpers that several test files share. Not every file uses all of them.
#![allow(dead_code)]

use oas_decode::{Sink, Skipped, ValueKind};

pub type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// Collects everything a decoder reports, in order.
#[derive(Debug, Default)]
pub struct Collect {
    pub fields: Fields,
    pub skipped: Vec<(Skipped, u64)>,
    pub entities: Vec<Vec<u8>>,
}

impl Sink for Collect {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.fields.push((path.to_vec(), value.to_vec()));
    }

    fn skipped(&mut self, what: Skipped, bytes: u64) {
        self.skipped.push((what, bytes));
    }

    fn external_entity(&mut self, path: &[u8]) {
        self.entities.push(path.to_vec());
    }
}

pub fn kv(pairs: &[(&str, &str)]) -> Fields {
    pairs
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

/// Malformed JSON and its first byte that does not fit.
pub const JSON_DOES_NOT_FIT: &[(&[u8], u64)] = &[
    (b"\xef\xbb\xbf1", 0),
    (b"]", 0),
    (b"[1}", 2),
    (b"[1 2]", 3),
    (b"[1,]", 3),
    (b"[,1]", 1),
    (b"{\"a\":1,}", 7),
    (b"{\"a\":}", 5),
    (b"{\"a\" 1}", 5),
    (b"{\"a\":1]", 6),
    (b"{1:2}", 1),
    (b"1,2", 1),
    (b"-x", 1),
    (b"1.x", 2),
    (b"1ex", 2),
    (b"1e+x", 3),
    (b"trux", 3),
    (b"\"\\x41\"", 2),
    (b"\"\\u00g0\"", 5),
    (b"/x", 1),
];

/// JSON that is malformed because its end is missing.
pub const JSON_ENDS_TOO_EARLY: &[&str] = &[
    "",
    " ",
    "{",
    "[",
    "[1",
    "[1,",
    "{\"a",
    "{\"a\"",
    "{\"a\":",
    "{\"a\":1",
    "{\"a\":1,",
    "\"x",
    "\"\\",
    "\"\\u00",
    "-",
    "1.",
    "1e",
    "1e+",
    "tru",
    "/",
    "/* 1",
    "1 /*",
    "1 /",
    "// 1",
];
