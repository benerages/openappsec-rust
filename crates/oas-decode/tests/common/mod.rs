//! Helpers that several test files share.

use oas_decode::{Sink, ValueKind};

pub type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// Collects every field in the order it is reported.
#[derive(Default)]
pub struct Collect(pub Fields);

impl Sink for Collect {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.0.push((path.to_vec(), value.to_vec()));
    }
}

pub fn kv(pairs: &[(&str, &str)]) -> Fields {
    pairs
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}
