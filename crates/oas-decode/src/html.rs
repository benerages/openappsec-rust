//! HTML fragments.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports text and attributes.
#[derive(Debug, Default)]
pub struct Html {}

impl Html {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 12
impl Decoder for Html {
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
