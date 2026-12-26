//! A storage in a directory.

use std::fs::File;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::Duration;

use super::{Entry, Storage, StoreError, StorePath};

// Stub: learnd 10
pub struct Local {}

const UNSUPPORTED: StoreError = StoreError::Io(io::ErrorKind::Unsupported);

impl Local {
    // Stub: learnd 10
    /// Uses the directory `root`. Files that are not permanent are removed when they were not written
    /// for the time `life`.
    ///
    /// # Errors
    ///
    /// The error of the file system, also if nobody can write in `root`.
    pub fn new(_root: &Path, _life: Duration) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    // Stub: learnd 10
    /// The file and its length, for an answer.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if there is no such file.
    pub fn file(&self, _path: &StorePath) -> Result<(File, u64), StoreError> {
        Err(UNSUPPORTED)
    }
}

// Stub: learnd 10
impl Storage for Local {
    fn open(&self, _path: &StorePath) -> Result<Box<dyn BufRead + Send>, StoreError> {
        Err(UNSUPPORTED)
    }

    fn put(
        &self,
        _path: &StorePath,
        _write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), StoreError> {
        Err(UNSUPPORTED)
    }

    fn list(&self, _prefix: &[u8]) -> Result<Vec<Entry>, StoreError> {
        Err(UNSUPPORTED)
    }
}
