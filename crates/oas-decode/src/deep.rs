//! Decodes values inside values.

use crate::{Budget, Context, Format, LimitKind, Location, Outcome, Skipped, Split, Window};

/// A value that is not decoded any further.
#[derive(Clone, Copy, Debug)]
pub struct Leaf<'a> {
    pub location: Location,
    /// The names around the value, joined with dots.
    pub name: &'a [u8],
    /// The name that the last decoder gave it.
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub depth: u8,
    pub key_depth: u16,
    pub split: Option<Split>,
    /// It comes from binary data.
    pub binary: bool,
    /// What the whole value was decoded as.
    pub root: Option<Format>,
    pub window: Window,
}

/// What else was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note<'a> {
    XmlEntity {
        name: &'a [u8],
    },
    Wbxml,
    TypeSample {
        name: &'a [u8],
        value: &'a [u8],
    },
    Skipped {
        name: &'a [u8],
        what: Skipped,
        bytes: u64,
    },
}

pub trait LeafSink {
    fn leaf(&mut self, leaf: &Leaf<'_>);
    fn note(&mut self, location: Location, note: &Note<'_>);
}

/// Decodes a value and everything in it. Holds no borrowed data: the caller gives the same context
/// on each call.
#[derive(Debug)]
pub struct Deep {}

// Stub: task 22
impl Deep {
    pub fn new(_name: &[u8]) -> Self {
        Self {}
    }

    pub fn push(
        &mut self,
        _context: &Context<'_>,
        _part: &[u8],
        _budget: &mut Budget,
        _sink: &mut dyn LeafSink,
    ) -> Result<(), LimitKind> {
        Err(LimitKind::Work)
    }

    pub fn finish(
        self,
        _context: &Context<'_>,
        _budget: &mut Budget,
        _sink: &mut dyn LeafSink,
    ) -> Outcome {
        Outcome::Incomplete(LimitKind::Work)
    }
}
