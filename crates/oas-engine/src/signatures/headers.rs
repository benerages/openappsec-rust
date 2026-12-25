//! Headers that need no scan.

use crate::{CleanHeaders, Signatures};

impl Signatures {
    /// Whether the value is one that the header usually has. `None`: there is no rule.
    pub fn header_is_clean(
        &self,
        _name: &[u8],
        _value: &[u8],
        _rules: CleanHeaders,
    ) -> Option<bool> {
        // Switch: task 29. `Strict` and `None` act like `Model`.
        None // Stub: task 16
    }

    /// Whether the name of a header needs no scan.
    pub fn name_is_harmless(&self, _name: &[u8]) -> bool {
        false // Stub: task 16
    }
}
