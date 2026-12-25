//! XML.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink};
use quick_xml as _; // Stub: task 07

/// Reports text and attributes. The path holds the names of the elements around them.
#[derive(Debug, Default)]
pub struct Xml {}

impl Xml {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 07
impl Decoder for Xml {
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
