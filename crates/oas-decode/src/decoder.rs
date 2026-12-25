//! What all decoders have in common.

use crate::{Budget, LimitKind, Outcome, Sink};

/// Decodes input that arrives in pieces. The result does not depend on how it is cut.
pub trait Decoder {
    /// Decodes the next piece of input and reports each field that ends in it. After an error,
    /// further input is ignored and gives the same error. Malformed input is not an error here,
    /// `finish` reports it.
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind>;

    /// Reports what is left and says how decoding ended. If a limit was hit, the outcome names it,
    /// also if the input is malformed.
    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome
    where
        Self: Sized;
}
