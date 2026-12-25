//! Header values with parameters.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Decodes `text; name=value; name="value"`.
#[derive(Debug, Default)]
pub struct HeaderValue {}

impl HeaderValue {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 06
impl Decoder for HeaderValue {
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
