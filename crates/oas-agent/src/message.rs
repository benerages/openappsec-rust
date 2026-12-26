//! Reads one message of the module.
//!
//! The bytes are in `docs/behaviour/messages.md`. Nothing is copied: all texts point into the
//! message, which `oas-ipc` has copied out of the shared memory before.

use std::error::Error;
use std::fmt;

/// Kind 0. All texts can have any bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start<'a> {
    pub protocol: &'a [u8],
    pub method: &'a [u8],
    /// The header, empty if there is none.
    pub host: &'a [u8],
    pub listening_ip: &'a [u8],
    pub listening_port: u16,
    /// As it was sent, with the query.
    pub uri: &'a [u8],
    pub client_ip: &'a [u8],
    pub client_port: u16,
    /// The host after nginx has read it.
    pub parsed_host: &'a [u8],
    /// The path after nginx has decoded it, without the query.
    pub parsed_uri: &'a [u8],
    /// The value of `waf_tag`, empty if there is none.
    pub tag: &'a [u8],
}

/// Kind 1. `parse` has checked the bytes, so reading the headers cannot fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Headers<'a> {
    /// No further packet follows.
    pub last: bool,
    /// The number of the first header of the packet, modulo 256.
    pub first: u8,
    #[expect(dead_code)] // Stub: task 09
    bytes: &'a [u8],
}

impl<'a> Headers<'a> {
    /// Name and value of each header, in the order of the request.
    // Stub: task 09
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        std::iter::empty()
    }
}

/// What the C++ agent answered. The numbers are those of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum CppVerdict {
    /// Go on.
    Inspect = 0,
    Accept = 1,
    Drop = 2,
    Inject = 3,
    Irrelevant = 4,
    Reconf = 5,
    Delayed = 6,
    LimitResponseHeaders = 7,
    CustomResponse = 8,
}

impl CppVerdict {
    /// Whether the client gets a page of the agent in place of the answer of the server.
    pub fn blocks(self) -> bool {
        matches!(self, Self::Drop | Self::CustomResponse)
    }
}

/// Kind 0x8002: the module has finished the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// Flag 1: there was at least one answer.
    pub answered: bool,
    /// Flag 2: a message of the session is missing.
    pub lost: bool,
    /// Flag 4: the module has sent the whole request to the C++ agent.
    pub inspected: bool,
    /// Flag 8: the examination of the answer of the server blocked, not the one of the request.
    pub blocked_response: bool,
    /// Flag 16: the session is a further pass after an internal redirect.
    pub internal: bool,
    /// Flag 32: the module had to wait before it could send something to the C++ agent.
    pub waited: bool,
    /// The verdict that the module keeps for the session. Not checked.
    pub verdict: u16,
    /// The HTTP status.
    pub status: u16,
}

/// Kind 0x8003. The numbers of one worker since it started. They only go up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub sessions: u64,
    pub written: u64,
    pub unobserved: u64,
    pub dropped: u64,
    pub unsent: u64,
    pub transparent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Start {
        session: u32,
        start: Start<'a>,
    },
    Headers {
        session: u32,
        headers: Headers<'a>,
    },
    Body {
        session: u32,
        last: bool,
        data: &'a [u8],
    },
    End {
        session: u32,
    },
    Answer {
        session: u32,
        verdict: CppVerdict,
        wait_us: u32,
        /// `CLOCK_MONOTONIC`.
        at_ns: u64,
        /// The id of the event, empty unless the verdict is `Drop`.
        uuid: &'a [u8],
    },
    Done {
        session: u32,
        done: Done,
    },
    Counters(Counters),
    /// A kind from 4 to 10. It is known, but not read.
    Other {
        kind: u16,
    },
}

/// Why a message cannot be read. The connection cannot be used any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadMessage {
    /// The message ends before a field with a fixed size.
    Short,
    /// The length of a text goes over the end of the message or over its limit.
    Length,
    /// A packet has more than 10 headers.
    TooManyHeaders,
    /// Bytes follow after the last field.
    Rest,
    Kind(u16),
    Verdict(u16),
    /// A byte for flags has a value that is not known.
    Flags(u8),
    /// Counters name a session.
    Session(u32),
}

impl fmt::Display for BadMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short => write!(f, "the message is too short"),
            Self::Length => write!(f, "a text is too long"),
            Self::TooManyHeaders => write!(f, "a packet has more than 10 headers"),
            Self::Rest => write!(f, "the message goes on after its end"),
            Self::Kind(kind) => write!(f, "kind {kind} is not known"),
            Self::Verdict(verdict) => write!(f, "verdict {verdict} is not known"),
            Self::Flags(flags) => write!(f, "the flags {flags} are not known"),
            Self::Session(session) => write!(f, "counters cannot belong to session {session}"),
        }
    }
}

impl Error for BadMessage {}

/// Reads a whole message. Each message has only one way to be written, except for the number of a
/// piece of the body, which is not kept, and for `Other`.
// Stub: task 09
pub fn parse(_bytes: &[u8]) -> Result<Message<'_>, BadMessage> {
    Err(BadMessage::Short)
}
