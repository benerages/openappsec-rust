//! Decides which patterns run.

use aho_corasick as _;
use oas_decode::{Budget, LimitKind}; // Stub: task 16

use crate::Signatures;

/// The active patterns of one value. The memory is used again for the next one.
#[derive(Debug, Default)]
pub struct Gate {}

impl Gate {
    pub fn fill(
        &mut self,
        _sigs: &Signatures,
        _value: &[u8],
        _budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        Err(LimitKind::Work) // Stub: task 16
    }
}
