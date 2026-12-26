//! Limits for one job, which learns from the files of one window.

use std::error::Error;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Length of one key, value or source.
    pub text_bytes: u32,
    /// Size of one file after unpacking.
    pub unpacked_bytes: u64,
    /// Memory for the content of all files of a job.
    pub memory_bytes: u64,
    /// Number of files of a job.
    pub files: u32,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        text_bytes: 64 << 10,
        unpacked_bytes: 256 << 20,
        memory_bytes: 160 << 20,
        files: 10_000,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Text,
    Unpacked,
    Memory,
    Files,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "a text is over the limit",
            Self::Unpacked => "the unpacked file is over the limit",
            Self::Memory => "the memory of the job is over the limit",
            Self::Files => "the number of files is over the limit",
        })
    }
}

impl Error for LimitKind {}

/// Counts what a job uses, over all its files.
#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    memory: u64,
    files: u32,
}

impl Budget {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            memory: 0,
            files: 0,
        }
    }

    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Counts memory before it is used. After an error every further call is an error too.
    ///
    /// # Errors
    ///
    /// [`LimitKind::Memory`] if the job is over its limit.
    pub fn take(&mut self, bytes: usize) -> Result<(), LimitKind> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.memory = self.memory.saturating_add(bytes);
        if self.memory > self.limits.memory_bytes {
            return Err(LimitKind::Memory);
        }
        Ok(())
    }

    /// Counts one more file. After an error every further call is an error too.
    ///
    /// # Errors
    ///
    /// [`LimitKind::Files`] if the job is over its limit.
    pub fn take_file(&mut self) -> Result<(), LimitKind> {
        self.files = self.files.saturating_add(1);
        if self.files > self.limits.files {
            return Err(LimitKind::Files);
        }
        Ok(())
    }

    /// The memory that was counted, with the part that was refused.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.memory
    }
}
