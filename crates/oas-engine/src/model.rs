//! What `waap.data` holds.

use std::error::Error;
use std::fmt;

use crate::{KeywordLists, ScoreModel, Signatures};

pub struct Model {
    pub signatures: Signatures,
    pub scores: ScoreModel,
    pub lists: KeywordLists,
}

impl Model {
    /// Loads all of `waap.data` or nothing.
    pub fn load(waap_data: &[u8]) -> Result<Self, LoadError> {
        let data = serde_json::from_slice(waap_data)
            .map_err(|error| LoadError::Json(error.to_string()))?;
        Ok(Self {
            signatures: Signatures::from_json(&data)?,
            scores: ScoreModel::from_json(&data)?,
            lists: KeywordLists::from_json(&data)?,
        })
    }
}

/// Why `waap.data` cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Json(String),
    /// The name of the entry.
    Missing(&'static str),
    Pattern {
        list: String,
        index: usize,
        name: String,
        reason: String,
    },
    Precondition {
        word: String,
        reason: String,
    },
    Number {
        field: String,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(reason) => write!(f, "{reason}"),
            Self::Missing(name) => write!(f, "{name} is missing"),
            Self::Pattern {
                list,
                index,
                name,
                reason,
            } => write!(f, "pattern {index} \"{name}\" of {list}: {reason}"),
            Self::Precondition { word, reason } => write!(f, "precondition \"{word}\": {reason}"),
            Self::Number { field } => write!(f, "{field} is not a valid number"),
        }
    }
}

impl Error for LoadError {}
