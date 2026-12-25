//! JSON inside a JSON string.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Removes the escapes. Reports one field with the path `json_unscreened`.
#[derive(Debug, Default)]
pub struct ScreenedJson {}

impl ScreenedJson {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 05
impl Decoder for ScreenedJson {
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
