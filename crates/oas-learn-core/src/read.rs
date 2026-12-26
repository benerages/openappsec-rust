//! Reads the files of the agents and of SmartSync, in plain text or packed with gzip.

use std::error::Error;
use std::fmt;
use std::io::{self, BufRead};

use crate::{Budget, LimitKind};

pub(crate) mod cost;
mod files;
mod json;
mod list;
mod unpack;

use json::Reader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// SmartSync cannot read the file either.
    Damaged,
    Limit(LimitKind),
    Io(io::ErrorKind),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Damaged => f.write_str("the file is damaged"),
            Self::Limit(kind) => kind.fmt(f),
            Self::Io(kind) => write!(f, "cannot read: {kind}"),
        }
    }
}

impl Error for ReadError {}

impl From<LimitKind> for ReadError {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Plain,
    Gzip,
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// The content of a file that can be read. The names of the fields ignore case.
pub trait FromFile: sealed::Sealed + Sized {
    #[doc(hidden)]
    fn from_file(reader: &mut Reader<'_>) -> Result<Self, ReadError>;
}

/// Reads one file as a stream and counts its content in the budget of the job.
///
/// Memory that is only needed while the file is read counts too. It is not given back to the budget.
///
/// # Errors
///
/// [`ReadError::Damaged`] if this is no such file, [`ReadError::Limit`] if it is over a limit and
/// [`ReadError::Io`] if `from` fails.
pub fn read<T: FromFile>(
    from: &mut dyn BufRead,
    budget: &mut Budget,
) -> Result<(T, Encoding), ReadError> {
    let mut reader = Reader::new(from, budget)?;
    let value = T::from_file(&mut reader)?;
    reader.finish()?;
    Ok((value, reader.encoding()))
}
