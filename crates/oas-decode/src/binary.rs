//! Text in binary data.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports the text that is found between other bytes.
#[derive(Debug, Default)]
pub struct BinaryText {}

impl BinaryText {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 08
impl Decoder for BinaryText {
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
