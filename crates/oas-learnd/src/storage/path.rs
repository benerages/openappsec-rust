//! Paths in the storage.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

/// The longest text of a path, in bytes.
const BYTES: usize = 4096;
/// The most names in a clean path.
const NAMES: usize = 32;
/// Uploads that are not finished are in this directory of the root.
pub(super) const UNFINISHED: &[u8] = b".unfinished";

/// A clean path, relative to the root of the storage and never in the directory for unfinished files.
///
/// Two paths are equal if they name the same file. How they were written does not matter for that.
#[derive(Clone, Debug)]
pub struct StorePath {
    clean: Vec<u8>,
    /// The text ended in `/`, so it means a directory.
    directory: bool,
    temporary: bool,
}

impl StorePath {
    /// Cleans a path that is decoded already.
    ///
    /// The root is a path without a name. `None` is for a path that leaves the root, for the
    /// directory of unfinished files, and for more than 4 KiB or 32 names.
    #[must_use]
    pub fn new(raw: &[u8]) -> Option<Self> {
        if raw.len() > BYTES {
            return None;
        }
        let mut names = Vec::new();
        for name in raw.split(|byte| *byte == b'/') {
            match name {
                b"" | b"." => {}
                b".." => {
                    names.pop()?;
                }
                _ => names.push(name),
            }
        }
        if names.len() > NAMES || names.first() == Some(&UNFINISHED) {
            return None;
        }
        Some(Self {
            clean: names.join(&b'/'),
            directory: raw.ends_with(b"/"),
            temporary: is_temporary(raw),
        })
    }

    /// The path as the storage gets it when an agent sends this text, which it does not encode.
    ///
    /// The text is decoded once. `None` is also for `?`, a broken escape and control characters.
    #[must_use]
    pub fn from_agent(text: &str) -> Option<Self> {
        if text.contains('?') {
            return None;
        }
        let raw = decode(text.as_bytes())?;
        if raw.iter().any(u8::is_ascii_control) {
            return None;
        }
        Self::new(&raw)
    }

    /// Whether the file is removed after some time.
    ///
    /// This looks at the text before it was cleaned, as the service in Go does for an upload.
    #[must_use]
    pub fn is_temporary(&self) -> bool {
        self.temporary
    }

    /// The clean path, without `/` at its ends. It is empty for the root.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.clean
    }

    /// Whether the text ended in `/`.
    pub(super) fn is_directory(&self) -> bool {
        self.directory
    }
}

impl PartialEq for StorePath {
    fn eq(&self, other: &Self) -> bool {
        self.clean == other.clean
    }
}

impl Eq for StorePath {}

impl PartialOrd for StorePath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for StorePath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.clean.cmp(&other.clean)
    }
}

impl Hash for StorePath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.clean.hash(state);
    }
}

/// Decodes percent escapes exactly once. `+` stays. `None` is for a broken escape.
#[must_use]
pub fn decode(raw: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut decoded = Vec::with_capacity(raw.len());
    let mut bytes = raw.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
            decoded.push(u8::try_from(high << 4 | low).ok()?);
        } else {
            decoded.push(byte);
        }
    }
    Some(decoded)
}

/// Whether a file with this path is removed after some time. Any part of the text counts, not only
/// whole names.
pub(super) fn is_temporary(text: &[u8]) -> bool {
    let has = |part: &[u8]| text.windows(part.len()).any(|window| window == part);
    !(has(b"/remote/") || has(b"/processed/") || has(b"/tuning") || has(b"attributes.data"))
}
