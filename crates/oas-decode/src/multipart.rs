//! Multipart bodies.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports the parts of a form, with the name of each part as path.
#[derive(Debug)]
pub struct Multipart {}

impl Multipart {
    pub fn new(_boundary: &[u8]) -> Self {
        Self {}
    }
}

// Stub: task 06
impl Decoder for Multipart {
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
