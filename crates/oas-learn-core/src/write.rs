//! Writes the files in the form that the agents and SmartSync read.

use std::io::{self, Write};

use crate::read::sealed::Sealed;
use crate::{
    CarryOn, Central, Decisions, Encoding, Log, Monitor, ScannerState, State, StateFile, Trust,
};

// Stub: learnd 05
/// The content of a file that can be written.
pub trait ToFile: Sealed {}

impl Sealed for State {}

macro_rules! to_file {
    ($($name:ident),*) => {$(
        impl ToFile for $name {}
    )*};
}

to_file!(
    CarryOn,
    Central,
    Decisions,
    Log,
    Monitor,
    ScannerState,
    State,
    StateFile,
    Trust
);

// Stub: learnd 05
/// Writes a file with sorted keys.
///
/// # Errors
///
/// The error of `to`.
pub fn write<T: ToFile>(_value: &T, _encoding: Encoding, _to: &mut dyn Write) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
