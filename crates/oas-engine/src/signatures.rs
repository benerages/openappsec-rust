//! The patterns of `waap.data`.

mod find;
mod gate;
mod headers;
mod load;
mod special;
pub mod translate;

pub use find::{Match, MatchSink, find, record};
pub(crate) use find::{TextList, record_with};
pub use gate::Gate;
pub use load::Signatures;
pub(crate) use load::{Ignored, single};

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
