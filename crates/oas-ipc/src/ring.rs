//! Writes messages into the ring and reads them.
//!
//! The rules and their order are in `docs/behaviour/ring.md`.

use std::error::Error;
use std::fmt;

use crate::{Geometry, MAX_MESSAGE, Memory, Region};

/// Takes one message of any length. It has no `Debug`, because messages hold requests.
pub struct Buffer {
    #[expect(dead_code)] // Stub: task 03
    bytes: Box<[u8]>,
}

impl Buffer {
    pub fn new() -> Self {
        Self {
            bytes: vec![0; MAX_MESSAGE].into_boxed_slice(),
        }
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

/// The other side broke the format. The connection cannot be used any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// The write position is not inside the ring.
    WritePosition(u16),
    /// The value of segment `at` is not the length of a message that fits there.
    Length { at: u16, value: u16 },
    /// The segments from `at` on are left out, but not up to the end, or no message follows.
    Skip { at: u16 },
    /// The memory is too small for the ring.
    Bounds,
}

impl fmt::Display for Corrupt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WritePosition(position) => {
                write!(f, "the write position {position} is outside of the ring")
            }
            Self::Length { at, value } => {
                write!(
                    f,
                    "segment {at} has the value {value}, which is no valid length"
                )
            }
            Self::Skip { at } => write!(f, "the ring cannot be left out from segment {at} on"),
            Self::Bounds => write!(f, "the memory is too small for the ring"),
        }
    }
}

impl Error for Corrupt {}

/// The reading side. It keeps its own position and never reads it back.
#[derive(Debug)]
pub struct Reader<M: Memory = Region> {
    #[expect(dead_code)] // Stub: task 03
    memory: M,
    #[expect(dead_code)] // Stub: task 03
    geometry: Geometry,
    #[expect(dead_code)] // Stub: task 03
    read: u16,
}

impl<M: Memory> Reader<M> {
    /// Begins at segment 0, so the ring must be new.
    pub fn new(memory: M, geometry: Geometry) -> Self {
        Self {
            memory,
            geometry,
            read: 0,
        }
    }

    /// Copies the next message into `buffer` and makes its place free. `None` if there is none.
    ///
    /// After an error nothing was changed.
    // Stub: task 03
    pub fn read<'b>(&mut self, _buffer: &'b mut Buffer) -> Result<Option<&'b [u8]>, Corrupt> {
        Err(Corrupt::Bounds)
    }
}

/// Why a message was not written. Nothing of it is in the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The message has no bytes.
    Empty,
    /// The message has more than `MAX_MESSAGE` bytes.
    TooLarge,
    /// There is no place for it now.
    Full,
    /// The other side broke the format: its position is not inside the ring.
    ReadPosition(u16),
    /// The memory is too small for the ring.
    Bounds,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "the message is empty"),
            Self::TooLarge => write!(f, "the message has more than {MAX_MESSAGE} bytes"),
            Self::Full => write!(f, "the ring has no place for the message"),
            Self::ReadPosition(position) => {
                write!(f, "the read position {position} is outside of the ring")
            }
            Self::Bounds => write!(f, "the memory is too small for the ring"),
        }
    }
}

impl Error for WriteError {}

/// The writing side. It never waits. It keeps its own position and never reads it back.
#[derive(Debug)]
pub struct Writer<M: Memory = Region> {
    memory: M,
    #[expect(dead_code)] // Stub: task 03
    geometry: Geometry,
    #[expect(dead_code)] // Stub: task 03
    write: u16,
}

impl<M: Memory> Writer<M> {
    /// Begins at segment 0, so the ring must be new.
    pub fn new(memory: M, geometry: Geometry) -> Self {
        Self {
            memory,
            geometry,
            write: 0,
        }
    }

    /// For tests that break the format on purpose.
    #[doc(hidden)]
    pub fn memory(&self) -> &M {
        &self.memory
    }

    /// Writes the joined fragments as one message.
    // Stub: task 03
    pub fn write(&mut self, _fragments: &[&[u8]]) -> Result<(), WriteError> {
        Err(WriteError::Bounds)
    }
}
