//! Takes away from the process what it does not need any more.

use std::error::Error;
use std::fmt;
use std::io;

use landlock as _; // Stub: task 12
use seccompiler as _; // Stub: task 12

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Goes on without Landlock if the kernel has none.
    BestEffort,
    /// Fails without Landlock.
    Required,
}

/// What is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Active {
    /// The version of Landlock, if the kernel has it.
    pub landlock_abi: Option<u8>,
    /// Something is missing.
    pub degraded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxError {
    /// The kernel has no Landlock, and it is required.
    NoLandlock,
    Io(io::ErrorKind),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLandlock => write!(f, "the kernel has no Landlock"),
            Self::Io(kind) => write!(f, "{kind}"),
        }
    }
}

impl Error for SandboxError {}

/// Call it after all files and sockets are open and before the first thread starts. It cannot be
/// undone.
// Stub: task 12
pub fn enter(_mode: Mode) -> Result<Active, SandboxError> {
    Err(SandboxError::Io(io::ErrorKind::Unsupported))
}
