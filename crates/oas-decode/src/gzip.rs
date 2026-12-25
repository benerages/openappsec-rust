//! Compressed data.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};
use flate2 as _; // Stub: task 09

/// Decompresses gzip and zlib. Reports one field with the path `gzip`.
#[derive(Debug, Default)]
pub struct Gzip {}

impl Gzip {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 09
impl Decoder for Gzip {
    fn push(
        &mut self,
        _data: &[u8],
        _budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        Ok(())
    }

    fn stopped_at(&self) -> Option<u64> {
        Some(0)
    }

    fn finish(self, _budget: &mut Budget, _sink: &mut dyn Sink) -> Outcome {
        Outcome::Malformed { offset: 0 }
    }
}
