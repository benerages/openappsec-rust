//! `%XX` in one value.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Decodes `%XX`. Reports one field with an empty path.
#[derive(Debug, Default)]
pub struct Percent {}

impl Percent {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 05
impl Decoder for Percent {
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
