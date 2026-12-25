//! GraphQL documents.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Reports names and values. The path of a value is the last name before it.
#[derive(Debug, Default)]
pub struct GraphQl {}

impl GraphQl {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 10
impl Decoder for GraphQl {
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
