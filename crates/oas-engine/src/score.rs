//! The points for a list of words.

use libm as _;
use serde_json::Value; // Stub: task 18

use crate::LoadError;

/// The points of a model. Immutable.
pub struct ScoreModel {}

/// The part of the model that applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool<'a> {
    Base,
    Headers,
    Named(&'a str),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelScore {
    pub score: f64,
    /// The points of each word and pair.
    pub parts: Vec<f64>,
    pub pairs: Vec<Vec<u8>>,
}

impl ScoreModel {
    /// Gets all of `waap.data`.
    pub fn from_json(_data: &Value) -> Result<Self, LoadError> {
        Err(LoadError::Missing("waap_scores")) // Stub: task 18
    }

    pub fn score(&self, _pool: Pool<'_>, _sorted: &[Vec<u8>]) -> ModelScore {
        // Stub: task 18
        ModelScore {
            score: 10.0,
            parts: Vec::new(),
            pairs: Vec::new(),
        }
    }
}
