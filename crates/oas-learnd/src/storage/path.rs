//! Paths in the storage.

/// A clean path, relative to the root of the storage and never in the directory for unfinished files.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorePath(Vec<u8>);

impl StorePath {
    // Stub: learnd 10
    /// Cleans a path that is decoded already.
    #[must_use]
    pub fn new(_raw: &[u8]) -> Option<Self> {
        None
    }

    // Stub: learnd 10
    /// The path as the storage gets it when an agent sends this text, which it does not encode.
    #[must_use]
    pub fn from_agent(_text: &str) -> Option<Self> {
        None
    }

    // Stub: learnd 10
    /// Whether the file is removed after some time.
    #[must_use]
    pub fn is_temporary(&self) -> bool {
        false
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
