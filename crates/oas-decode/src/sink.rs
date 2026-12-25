//! What decoders report and to whom.

use crate::LimitKind;

/// The type a value had in the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    Text,
    Number,
    Bool,
    Null,
}

/// Receives the fields a decoder finds.
pub trait Sink {
    /// Called once for every occurrence, in input order. `path` and `value` can be empty and can
    /// hold any bytes, also NUL and invalid UTF-8.
    fn field(&mut self, path: &[u8], value: &[u8], kind: ValueKind);
}

/// How decoding ended. Fields reported before that stay valid in every case.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// All input was decoded.
    Complete,
    /// The input is not valid from `offset` on, counted in bytes from its start.
    Malformed { offset: u64 },
    /// A limit was hit, the rest was not decoded.
    Incomplete(LimitKind),
}
