//! Files of the agents and of the services, in a directory or in another process.

pub mod expiry;
pub mod local;
pub mod path;
pub mod remote;
pub mod routes;

use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::time::SystemTime;

pub use path::StorePath;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    NotFound,
    /// A file, a list or a name is over its limit.
    Limit,
    Io(io::ErrorKind),
    /// Another status than 200 or 404 from a storage in another process.
    Status(u16),
    Timeout,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("the file does not exist"),
            Self::Limit => f.write_str("over a limit of the storage"),
            Self::Io(kind) => write!(f, "the storage failed: {kind}"),
            Self::Status(status) => write!(f, "the storage answered {status}"),
            Self::Timeout => f.write_str("the storage did not answer in time"),
        }
    }
}

impl Error for StoreError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: Vec<u8>,
    pub modified: SystemTime,
}

/// All calls block, so they run only on threads for work.
pub trait Storage: Send + Sync {
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if there is no such file.
    fn open(&self, path: &StorePath) -> Result<Box<dyn BufRead + Send>, StoreError>;

    /// Replaces the file when `write` has given all of it. After an error the old file is still there.
    ///
    /// # Errors
    ///
    /// The error of `write` or of the storage.
    fn put(
        &self,
        path: &StorePath,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), StoreError>;

    /// The files whose path starts with `prefix`, in the order of the Go service: each directory
    /// sorted by the bytes of its names, and its directories read in place.
    ///
    /// # Errors
    ///
    /// The error of the storage. A directory that does not exist is an empty list.
    fn list(&self, prefix: &[u8]) -> Result<Vec<Entry>, StoreError>;
}
