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

/// A file format that is recognised by its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    Png,
    Jpeg,
    Pdf,
}

/// Content that was recognised but not examined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skipped {
    Pdf,
    File(FileType),
    SensorData,
}

/// Receives what a decoder finds. No method has a default, so that nobody overlooks an event.
pub trait Sink {
    /// Called once for every occurrence, in input order. `path` and `value` can be empty and can
    /// hold any bytes, also NUL and invalid UTF-8.
    fn field(&mut self, path: &[u8], value: &[u8], kind: ValueKind);

    /// `bytes` of input were recognised as `what` and not examined.
    fn skipped(&mut self, what: Skipped, bytes: u64);

    /// A DTD declares an entity with a system id.
    fn external_entity(&mut self, path: &[u8]);
}

/// How decoding ended. Fields reported before that stay valid in every case.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// All input was decoded.
    Complete,
    /// The input is not valid from `offset` on, counted in bytes from its start. The decoder can
    /// still have reported fields after it. The caller examines the source too.
    Malformed { offset: u64 },
    /// A limit was hit, the rest was not decoded.
    Incomplete(LimitKind),
}
