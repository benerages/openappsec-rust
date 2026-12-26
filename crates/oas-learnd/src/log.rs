//! Writes the log, one JSON object per line.
//!
//! A message can name files, sizes and kinds of errors. It never has content: no values, no sources,
//! no bodies and no passwords.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warning,
    Info,
    Debug,
}

// Stub: learnd 08
pub fn write(_level: Level, _message: fmt::Arguments<'_>) {}
