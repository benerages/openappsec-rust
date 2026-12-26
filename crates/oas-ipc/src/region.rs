//! The shared memory. This is the only file with `unsafe`.
#![allow(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rustix as _; // Stub: task 03

use crate::Geometry;

/// Access to the bytes of a ring. Every call reads or writes each of its bytes once.
///
/// It is a trait so that the tests can take the place of the shared memory.
#[doc(hidden)]
pub trait Memory {
    /// `None` if `at` is odd or the two bytes are not all inside.
    fn load(&self, at: usize, order: Ordering) -> Option<u16>;
    /// `None` as for `load`. Then nothing was written.
    fn store(&self, at: usize, value: u16, order: Ordering) -> Option<()>;
    /// Copies as many bytes as `to` has. `None` if they are not all inside; then `to` is as before.
    fn copy_out(&self, at: usize, to: &mut [u8]) -> Option<()>;
    /// `None` if the bytes are not all inside. Then nothing was written.
    fn copy_in(&self, at: usize, from: &[u8]) -> Option<()>;
}

impl<M: Memory> Memory for Arc<M> {
    fn load(&self, at: usize, order: Ordering) -> Option<u16> {
        M::load(self, at, order)
    }

    fn store(&self, at: usize, value: u16, order: Ordering) -> Option<()> {
        M::store(self, at, value, order)
    }

    fn copy_out(&self, at: usize, to: &mut [u8]) -> Option<()> {
        M::copy_out(self, at, to)
    }

    fn copy_in(&self, at: usize, from: &[u8]) -> Option<()> {
        M::copy_in(self, at, from)
    }
}

/// Whether a descriptor must have the three seals that fix its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seals {
    Required,
    /// Only for tests against a file with a name.
    Unchecked,
}

/// Why a descriptor cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Io(io::ErrorKind),
    NotSealed,
    TooSmall {
        /// The size of the file.
        bytes: u64,
    },
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "{kind}"),
            Self::NotSealed => write!(f, "the size of the memory is not sealed"),
            Self::TooSmall { bytes } => write!(f, "the memory has only {bytes} bytes"),
        }
    }
}

impl Error for OpenError {}

/// The memory of one ring. It is given back at the end, also if the descriptor was closed before.
///
/// Both sides of a test can share one with `Arc`.
#[derive(Debug)]
pub struct Region {}

// Stub: task 03. There is no memory yet, so every access is outside.
impl Region {
    /// Makes a new empty ring without a name. Its size is fixed.
    pub fn create(_geometry: Geometry) -> io::Result<(Self, OwnedFd)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Maps a ring that somebody else made. The size comes from `geometry`; what the ring says about
    /// itself is not read.
    pub fn open(
        _fd: BorrowedFd<'_>,
        _geometry: Geometry,
        _seals: Seals,
    ) -> Result<Self, OpenError> {
        Err(OpenError::Io(io::ErrorKind::Unsupported))
    }

    /// A new empty ring in the memory of this process.
    #[doc(hidden)]
    pub fn heap(_geometry: Geometry) -> Self {
        Self {}
    }
}

// Stub: task 03
impl Memory for Region {
    fn load(&self, _at: usize, _order: Ordering) -> Option<u16> {
        None
    }

    fn store(&self, _at: usize, _value: u16, _order: Ordering) -> Option<()> {
        None
    }

    fn copy_out(&self, _at: usize, _to: &mut [u8]) -> Option<()> {
        None
    }

    fn copy_in(&self, _at: usize, _from: &[u8]) -> Option<()> {
        None
    }
}
