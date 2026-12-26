//! Learns from the files of a window when an agent asks for it.

pub mod job;
pub mod locks;
pub mod routes;

use std::error::Error;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use oas_learn_core::{LimitKind, Limits, ReadError, Switches};

use crate::storage::{Storage, StoreError};

/// How many large jobs run at a time. The roles `sync` and `tuning` share these places.
pub const JOBS: usize = 2;

/// What an agent asks for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SyncId {
    pub tenant: String,
    pub asset: String,
    pub kind: Kind,
    pub window: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// `Indicators/Confidence`
    IndicatorConfidence,
    /// `Type/Confidence`
    TypeConfidence,
    /// `Indicators/Trust`
    IndicatorTrust,
    /// `Type/Trust`
    TypeTrust,
    /// `ScannersDetector`
    Scanners,
    /// `CentralizedData`
    Central,
    /// Any other text.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Learned,
    /// The state of the agent was copied. The window does not count.
    Copied,
    /// Another request has the window.
    Locked,
    /// There is nothing to do for this kind.
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    Store(StoreError),
    Read {
        file: String,
        error: ReadError,
    },
    Limit(LimitKind),
    /// The window has no file.
    NoFiles,
    /// The job took longer than it can.
    TooLong,
    /// The process ends.
    Stopped,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Read { file, error } => write!(f, "{file}: {error}"),
            Self::Limit(kind) => kind.fmt(f),
            Self::NoFiles => f.write_str("the window has no files"),
            Self::TooLong => f.write_str("the job took too long"),
            Self::Stopped => f.write_str("the process ends"),
        }
    }
}

impl Error for SyncError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => error.source(),
            Self::Read { error, .. } => Some(error),
            Self::Limit(_) | Self::NoFiles | Self::TooLong | Self::Stopped => None,
        }
    }
}

impl From<StoreError> for SyncError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<LimitKind> for SyncError {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncSettings {
    pub switches: Switches,
    pub limits: Limits,
    pub learn_all_paths: bool,
    /// How long a window stays locked after a job without an error.
    pub lock: Duration,
    /// The longest time of a job.
    pub job_time: Duration,
}

// Stub: learnd 12
/// Learns from one window. The caller has the lock of the window.
///
/// # Errors
///
/// What stopped the job. The files that it had written by then stay.
pub fn run(
    _id: &SyncId,
    _storage: &dyn Storage,
    _settings: &SyncSettings,
    _stop: &AtomicBool,
) -> Result<Done, SyncError> {
    Err(SyncError::NoFiles)
}
