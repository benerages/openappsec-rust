//! The patterns of `waap.data`.

mod find;
mod gate;
mod headers;
mod load;
mod special;
pub mod translate;

pub use find::{Match, MatchSink, find, record};
pub use gate::Gate;
pub use load::Signatures;
#[allow(unused_imports)] // Stub: task 18
pub(crate) use load::single;

/// A list of patterns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum List {
    Specific,
    Words,
    Pattern,
    ResponseWords,
    ResponsePattern,
}

/// The place of a pattern in its list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PatternId {
    pub list: List,
    pub index: u16,
}
