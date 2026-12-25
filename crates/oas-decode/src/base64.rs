//! Finds and decodes Base64 in values.

use crate::{Budget, FileType, LimitKind};
use libm as _; // Stub: task 13

/// What a value holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding<'a> {
    AsIs,
    /// Replaces the value. Empty: binary data.
    Single {
        value: Vec<u8>,
    },
    KeyValue {
        key: &'a [u8],
        value: Vec<u8>,
    },
    /// Both the text and the decoded value have to be examined. The value can be empty.
    Dual {
        key: &'a [u8],
        value: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Test<'a> {
    pub finding: Finding<'a>,
    pub file: Option<FileType>,
}

/// `offset` is 1 for a URL that starts with `/`.
pub fn test<'a>(
    _value: &'a [u8],
    _offset: usize,
    _budget: &mut Budget,
) -> Result<Test<'a>, LimitKind> {
    Err(LimitKind::Work) // Stub: task 13
}

/// A text whose Base64 parts were decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    pub text: Vec<u8>,
    pub decoded: u32,
    pub deleted: u32,
}

pub fn replace(_value: &[u8], _budget: &mut Budget) -> Result<Replaced, LimitKind> {
    Err(LimitKind::Work) // Stub: task 13
}

pub fn align(value: &[u8]) -> Vec<u8> {
    value.to_vec() // Stub: task 13
}
