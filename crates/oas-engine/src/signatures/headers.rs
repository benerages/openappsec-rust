//! Headers that need no scan.

use crate::{CleanHeaders, Signatures};

/// A longer value is never clean. Entry `clean-header-length`.
const CLEAN_BYTES: usize = 200;

impl Signatures {
    /// Whether the value is one that the header usually has. `None`: there is no rule. The case of
    /// the name does not matter.
    pub fn header_is_clean(&self, name: &[u8], value: &[u8], _rules: CleanHeaders) -> Option<bool> {
        // Switch: task 29. `Strict` and `None` act like `Model`.
        let mut headers = self.singles.headers.iter();
        let (_, pattern) =
            headers.find(|(header, _)| header.as_bytes().eq_ignore_ascii_case(name))?;
        Some(value.len() <= CLEAN_BYTES && pattern.is_match(value))
    }

    /// Whether the name of a header needs no scan.
    pub fn name_is_harmless(&self, name: &[u8]) -> bool {
        self.singles.good_header_name.is_match(name)
    }
}
