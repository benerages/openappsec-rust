//! Reads the files of the agents and of SmartSync, in plain text or packed with gzip.

use std::error::Error;
use std::fmt;
use std::io::{self, BufRead};

use crate::{
    Budget, CarryOn, Central, Decisions, LimitKind, Log, Monitor, ScannerState, StateFile, Trust,
};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Plain,
    Gzip,
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

// Stub: learnd 05
/// The content of a file that can be read. The names of the fields ignore case.
pub trait FromFile: sealed::Sealed + Sized {}

macro_rules! from_file {
    ($($name:ident),*) => {$(
        impl sealed::Sealed for $name {}
        impl FromFile for $name {}
    )*};
}

from_file!(
    CarryOn,
    Central,
    Decisions,
    Log,
    Monitor,
    ScannerState,
    StateFile,
    Trust
);

// Stub: learnd 05
/// Reads one file as a stream and counts its content in the budget of the job.
///
/// # Errors
///
/// [`ReadError::Damaged`] if this is no such file, [`ReadError::Limit`] if it is over a limit and
/// [`ReadError::Io`] if `from` fails.
pub fn read<T: FromFile>(
    _from: &mut dyn BufRead,
    _budget: &mut Budget,
) -> Result<(T, Encoding), ReadError> {
    Err(ReadError::Io(io::ErrorKind::Unsupported))
}
