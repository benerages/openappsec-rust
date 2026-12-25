//! What a value looks like.

use oas_decode::{Samples, TypeSet};

use crate::Signatures;

// Stub: task 16
impl Samples for Signatures {
    fn types(&self, _value: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_binary(&self, _value: &[u8]) -> bool {
        false
    }
}
