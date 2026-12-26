//! Files with the data for levels and trust in one.

use std::collections::BTreeMap;

use crate::{Log, Params, TextId, Texts, Trust};

#[derive(Clone, Default)]
pub struct Central {
    pub texts: Texts,
    /// The trusted sources, sorted by number.
    pub trusted: Vec<TextId>,
    pub entries: BTreeMap<TextId, CentralEntry>,
}

/// What was seen for one key. The lists of sources are sorted by number.
#[derive(Clone, Default)]
pub struct CentralEntry {
    pub total: Vec<TextId>,
    pub indicators: BTreeMap<TextId, Vec<TextId>>,
    pub types: BTreeMap<TextId, Vec<TextId>>,
}

impl Central {
    // Stub: learnd 07
    /// Adds the file of another agent.
    pub fn merge(&mut self, _other: Self) {}

    // Stub: learnd 07
    /// The part for the indicators or the types.
    #[must_use]
    pub fn log(&self, _params: &Params) -> Log {
        Log::default()
    }

    // Stub: learnd 07
    /// The part from trusted sources, for the types or the indicators.
    #[must_use]
    pub fn trust(&self, _types: bool) -> Trust {
        Trust::default()
    }
}
