//! Fields in the form `name=value&name=value`, where brackets protect the separator.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Splits pairs at `&`. Nothing is decoded.
#[derive(Debug, Default)]
pub struct Pairs {}

impl Pairs {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 05
impl Decoder for Pairs {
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
