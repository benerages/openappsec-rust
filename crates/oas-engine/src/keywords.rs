//! Which words of a finding count, and what they add up to.

use std::collections::BTreeSet;

use oas_decode::{Budget, LimitKind, Location, TypeSet};
use serde_json::Value;

use crate::{Findings, LoadError, ScoreModel};

/// The word lists of the model.
pub struct KeywordLists {}

impl KeywordLists {
    /// Gets all of `waap.data`, because `waap_kw_type_map` belongs to it too.
    pub fn from_json(_data: &Value) -> Result<Self, LoadError> {
        Err(LoadError::Missing("waap_kw_type_map")) // Stub: task 18
    }
}

/// Read only. Lookups and nothing else; the rules that use them are in `score_field`.
pub trait Learned {
    /// `key` comes from `filter_key`.
    fn types(&self, key: &[u8]) -> TypeSet;
    /// `key` is a parameter key or the name of a type.
    fn is_confident(&self, key: &[u8], keyword: &[u8]) -> bool;
}

pub struct NothingLearned;

impl Learned for NothingLearned {
    fn types(&self, _key: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_confident(&self, _key: &[u8], _keyword: &[u8]) -> bool {
        false
    }
}

/// The findings in one value and what the score depends on besides them.
#[derive(Clone, Copy, Debug)]
pub struct Hit<'a> {
    pub location: Location,
    pub name: &'a [u8],
    pub filter_key: &'a [u8],
    pub findings: &'a Findings,
    /// Words that an exception takes out.
    pub ignored: &'a BTreeSet<Vec<u8>>,
    pub types: TypeSet,
    pub wbxml: bool,
    pub any_score: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldScore {
    pub score: f64,
    pub score_unfiltered: f64,
    pub keywords: Vec<Vec<u8>>,
    /// The words that the score was computed from.
    pub scored: Vec<Vec<u8>>,
    /// The words that were taken out.
    pub filtered: Vec<Vec<u8>>,
    pub parts: Vec<f64>,
    pub pairs: Vec<Vec<u8>>,
}

pub fn score_field(
    _model: &ScoreModel,
    _learned: &dyn Learned,
    _lists: &KeywordLists,
    _hit: &Hit<'_>,
    _budget: &mut Budget,
) -> Result<FieldScore, LimitKind> {
    Err(LimitKind::Work) // Stub: task 18
}
