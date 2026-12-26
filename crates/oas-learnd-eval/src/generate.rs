//! Generates sequences of steps for the learning services.
//!
//! `docs/learnd/behaviour/steps.md` has the form of the steps and the list of what is mixed.
//!
//! | Module | What it does |
//! |---|---|
//! | `steps` | the steps, with a reader that refuses what steps.md refuses |
//! | `answers` | the answers to the steps |
//! | `files` | the text of the files in the steps |
//! | `sequence` | one sequence |

mod answers;
mod files;
mod sequence;
mod steps;

use std::error::Error;
use std::fmt;
use std::io::{self, Write};

pub(crate) use files::gzip;
pub(crate) use steps::Lines;

pub use answers::{Answer, AnswerLine, AnswerLines, Written};
pub use steps::{
    Action, Content, Delete, Fault, FaultKind, LINE_BYTES, LineError, On, Put, Read, ReadKind,
    SEQUENCE_STEPS, Start, Step, Steps, Sync, Wait, Wrong, is_clean, runs,
};

/// What to generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub seed: u64,
    /// The sequences have the numbers from 1 to this one.
    pub sequences: u64,
    /// One sequence in ten gets a fault of the storage.
    pub faults: bool,
    /// Only what `play` can send to a service.
    pub playable: bool,
}

#[derive(Debug)]
pub enum GenerateError {
    /// A fault cannot be played.
    FaultsArePlayed,
    Io(io::Error),
}

impl fmt::Display for GenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FaultsArePlayed => f.write_str("--faults and --playable exclude each other"),
            Self::Io(error) => write!(f, "cannot write: {error}"),
        }
    }
}

impl Error for GenerateError {}

impl From<io::Error> for GenerateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Writes all sequences. A sequence depends on the seed, its number and the two switches, and not on
/// how many there are.
///
/// # Errors
///
/// [`GenerateError::FaultsArePlayed`] for options that exclude each other, else the error of `out`.
pub fn generate(options: &Options, out: &mut dyn Write) -> Result<(), GenerateError> {
    if options.faults && options.playable {
        return Err(GenerateError::FaultsArePlayed);
    }
    for id in 1..=options.sequences {
        for step in sequence::sequence(options, id) {
            step.write(out)?;
        }
    }
    Ok(())
}
