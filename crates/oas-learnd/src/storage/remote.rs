//! A storage in another process, over HTTP.

use std::io::{self, BufRead, Write};

use super::{Entry, Storage, StoreError, StorePath};

// Stub: learnd 11
pub struct Remote {}

const UNSUPPORTED: StoreError = StoreError::Io(io::ErrorKind::Unsupported);

impl Remote {
    // Stub: learnd 11
    /// `base` is the address in front of the paths, such as `http://storage.example.com/api`.
    ///
    /// # Errors
    ///
    /// If `base` is no address with `http`.
    pub fn new(_base: &str) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

// Stub: learnd 11
impl Storage for Remote {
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
