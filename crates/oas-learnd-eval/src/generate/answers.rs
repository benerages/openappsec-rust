//! The answers to the steps, in the form of the oracle.

use std::io::BufRead;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::steps::{LineError, Lines, Wrong};

/// All different answers to one step.
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerLine {
    pub id: u64,
    pub step: u64,
    pub runs: u32,
    pub answers: Vec<Answer>,
}

/// One answer. Which fields it has depends on the kind of the step.
#[derive(Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The runs that gave it. Left out if it is the only one.
    #[serde(rename = "in", default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<Vec<Written>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// `null` is a value too.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub value: Option<Value>,
}

fn present<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(from).map(Some)
}

/// A file: path, `plain` or `gzip`, and the JSON value in it.
#[derive(Clone, PartialEq, Deserialize, Serialize)]
pub struct Written(pub String, pub String, pub Value);

/// Reads a file with answers, one line at a time. It ends after the first error.
pub struct AnswerLines<R> {
    lines: Lines<R>,
    ended: bool,
}

impl<R: BufRead> AnswerLines<R> {
    pub fn new(from: R) -> Self {
        Self {
            lines: Lines::new(from),
            ended: false,
        }
    }

    fn line(&mut self) -> Result<Option<AnswerLine>, LineError> {
        let Some(line) = self.lines.next::<AnswerLine>()? else {
            return Ok(None);
        };
        let wrong = if line.id == 0 {
            Wrong::Id
        } else if line.runs == 0 || line.answers.is_empty() {
            Wrong::Fields
        } else {
            return Ok(Some(line));
        };
        Err(self.lines.error(wrong))
    }
}

impl<R: BufRead> Iterator for AnswerLines<R> {
    type Item = Result<AnswerLine, LineError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let next = self.line().transpose();
        self.ended = !matches!(next, Some(Ok(_)));
        next
    }
}
