//! How both sides agree on a ring, over a Unix socket.
//!
//! The bytes and the order of the checks are in `docs/behaviour/ring.md`.

use std::error::Error;
use std::fmt;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::{OpenError, Reader, Writer};

/// What the side that connects says first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The number of the worker, from 0 on.
    pub worker: u16,
    pub workers: u16,
    /// The number of segments that the ring must have.
    pub segments: u16,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Hello {
    pub const BYTES: usize = 24;

    // Stub: task 04
    pub fn encode(&self) -> [u8; 24] {
        [0; Self::BYTES]
    }

    /// Checks the magic and the version. `accept` checks the number of segments.
    // Stub: task 04
    pub fn decode(_bytes: &[u8; 24]) -> Result<Self, HandshakeError> {
        Err(HandshakeError::Magic)
    }
}

/// The answer to `Hello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Status {
    /// The descriptor of the ring comes with the answer.
    Ready = 0,
    /// The version is not known.
    Version = 1,
    /// There are too many connections.
    Busy = 2,
    /// The number of segments is not allowed.
    Segments = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    /// `TimedOut` if the other side took too long, `UnexpectedEof` if it closed the connection.
    Io(io::ErrorKind),
    Magic,
    Version(u16),
    Segments(u16),
    /// The answer was not `Ready`.
    Refused(Status),
    /// The answer has a status that is not known.
    Status(u16),
    /// There must be exactly one descriptor.
    Descriptors(usize),
    /// The answer names another size for the ring or for a segment.
    Size {
        expected: u32,
        got: u32,
    },
    Open(OpenError),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "{kind}"),
            Self::Magic => write!(f, "the other side does not speak this protocol"),
            Self::Version(version) => write!(f, "version {version} is not known"),
            Self::Segments(segments) => write!(f, "a ring with {segments} segments is not allowed"),
            Self::Refused(status) => write!(f, "refused: {status:?}"),
            Self::Status(status) => write!(f, "status {status} is not known"),
            Self::Descriptors(count) => write!(f, "{count} descriptors came, not 1"),
            Self::Size { expected, got } => write!(f, "{got} bytes, not {expected}"),
            Self::Open(error) => write!(f, "{error}"),
        }
    }
}

// Every text already contains the one of its cause, so `source` stays empty.
impl Error for HandshakeError {}

impl From<OpenError> for HandshakeError {
    fn from(error: OpenError) -> Self {
        Self::Open(error)
    }
}

/// Reads `Hello`, makes a ring and hands it over. Answers a wrong version or number of segments
/// with its status. `wait` is the time for all of it.
// Stub: task 04
pub fn accept(_stream: &UnixStream, _wait: Duration) -> Result<(Hello, Reader), HandshakeError> {
    Err(HandshakeError::Io(io::ErrorKind::Unsupported))
}

/// Answers with `status` and without a ring. Does not need `Hello` for it and never waits.
// Stub: task 04
pub fn refuse(_stream: &UnixStream, _status: Status) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Connects, sends `hello` and maps the ring of the answer. `wait` is the time for all of it.
// Stub: task 04
pub fn connect(
    _path: &Path,
    _hello: &Hello,
    _wait: Duration,
) -> Result<(UnixStream, Writer), HandshakeError> {
    Err(HandshakeError::Io(io::ErrorKind::Unsupported))
}
