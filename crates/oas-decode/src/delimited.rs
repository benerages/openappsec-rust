//! Lists.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports the parts between separators, all with the same path.
#[derive(Debug)]
pub struct Delimited {}

impl Delimited {
    pub fn new(_separator: u8, _name: &'static [u8]) -> Self {
        Self {}
    }
}

// Stub: task 05
impl Decoder for Delimited {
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
