//! Texts that are stored once and have numbers.

use std::collections::BTreeMap;

/// The number of a text in its [`Texts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TextId(u32);

// Stub: learnd 05
/// Stores each text once. The numbers have the order in which the texts came, not that of the texts.
#[derive(Clone, Default)]
pub struct Texts {}

impl Texts {
    // Stub: learnd 05
    /// The number of a text, which is stored if it is new. `None` if there is no number left.
    pub fn add(&mut self, _text: &str) -> Option<TextId> {
        None
    }

    // Stub: learnd 05
    /// The number of a text that is stored.
    #[must_use]
    pub fn find(&self, _text: &str) -> Option<TextId> {
        None
    }

    // Stub: learnd 05
    /// The text with a number. A number of other texts can give any text or `None`.
    #[must_use]
    pub fn get(&self, _id: TextId) -> Option<&str> {
        None
    }
}

/// Key -> value -> sources. In files that is a list of keys, each with a list of values.
///
/// The parts of a key that is there more than once are joined. A key without values stays.
#[derive(Clone, Default)]
pub struct Groups {
    pub texts: Texts,
    /// The sources are sorted by number, and each is there once.
    pub entries: BTreeMap<TextId, BTreeMap<TextId, Vec<TextId>>>,
}

impl Groups {
    // Stub: learnd 05
    /// Adds all that is in `other`.
    pub fn merge(&mut self, _other: Self) {}
}
