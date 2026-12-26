//! A storage in another process, over HTTP.

use std::io::{self, BufRead, Write};

use super::{Entry, Storage, StoreError, StorePath};

/// How often a request is sent when it fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempts {
    /// For the role `tuning`.
    One,
    /// For the role `sync`: files up to 3 times, a list once.
    Three,
}

// Stub: learnd 11
/// `X-Tenant-Id` has the first part of the path, because [`Storage`] does not know the tenant.
pub struct Remote {}

const UNSUPPORTED: StoreError = StoreError::Io(io::ErrorKind::Unsupported);

impl Remote {
    // Stub: learnd 11
    /// `base` is the address in front of the paths, such as `http://storage.example.com/api`.
    ///
    /// # Errors
    ///
    /// If `base` is no address with `http`.
    pub fn new(_base: &str, _attempts: Attempts) -> io::Result<Self> {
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
