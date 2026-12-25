//! Values in the format of PHP `serialize()`.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports the values inside arrays and objects.
#[derive(Debug, Default)]
pub struct Php {}

impl Php {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 11
impl Decoder for Php {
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
