//! Reads the patterns and the words that activate them.
#![allow(dead_code)] // Stub: task 14

use regex::bytes::Regex;
use serde_json::Value;

use crate::LoadError;
use crate::signatures::PatternId;

/// Immutable after loading.
pub struct Signatures {}

impl Signatures {
    /// Gets all of `waap.data`.
    pub fn from_json(_data: &Value) -> Result<Self, LoadError> {
        Err(LoadError::Missing("waap_signatures")) // Stub: task 14
    }

    /// Removes the name of a known client from the start of a `User-Agent`.
    pub fn without_agent_prefix<'v>(&self, value: &'v [u8]) -> &'v [u8] {
        value // Stub: task 14
    }
}

pub(crate) struct Compiled {
    pub id: PatternId,
    pub name: String,
    pub search: Search,
}

pub(crate) enum Search {
    Literal(Vec<u8>),
    Whole(Regex),
    /// The keyword is the text after the group.
    Named(Regex),
}

/// The words that activate patterns.
pub(crate) struct Words {}

/// For the single patterns that other modules own.
pub(crate) fn single(name: &str, _pcre2: &str) -> Result<Regex, LoadError> {
    // Stub: task 14
    Err(LoadError::Pattern {
        list: "single".to_owned(),
        index: 0,
        name: name.to_owned(),
        reason: "patterns cannot be translated yet".to_owned(),
    })
}
