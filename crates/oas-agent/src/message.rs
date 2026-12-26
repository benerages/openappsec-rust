//! Reads one message of the module.
//!
//! The bytes are in `docs/behaviour/messages.md`. Nothing is copied: all texts point into the
//! message, which `oas-ipc` has copied out of the shared memory before.

use std::error::Error;
use std::fmt;

/// The most headers in a packet.
const HEADERS: usize = 10;

/// The most bytes of the id of an event.
const ID: usize = 64;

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
    bytes: &'a [u8],
}

impl<'a> Headers<'a> {
    /// Name and value of each header, in the order of the request.
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        let mut fields = Fields(self.bytes);
        std::iter::from_fn(move || fields.header().ok())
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
    fn from_number(number: u16) -> Result<Self, BadMessage> {
        Ok(match number {
            0 => Self::Inspect,
            1 => Self::Accept,
            2 => Self::Drop,
            3 => Self::Inject,
            4 => Self::Irrelevant,
            5 => Self::Reconf,
            6 => Self::Delayed,
            7 => Self::LimitResponseHeaders,
            8 => Self::CustomResponse,
            _ => return Err(BadMessage::Verdict(number)),
        })
    }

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

/// The bytes that were not read yet.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    /// The next field with a fixed size.
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], BadMessage> {
        let (field, rest) = self.0.split_first_chunk().ok_or(BadMessage::Short)?;
        self.0 = rest;
        Ok(*field)
    }

    fn u8(&mut self) -> Result<u8, BadMessage> {
        self.fixed().map(u8::from_le_bytes)
    }

    fn u16(&mut self) -> Result<u16, BadMessage> {
        self.fixed().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, BadMessage> {
        self.fixed().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, BadMessage> {
        self.fixed().map(u64::from_le_bytes)
    }

    /// A byte that is 0 or 1.
    fn mark(&mut self) -> Result<bool, BadMessage> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(BadMessage::Flags(other)),
        }
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], BadMessage> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(BadMessage::Length)?;
        self.0 = rest;
        Ok(bytes)
    }

    /// A length and as many bytes.
    fn text(&mut self) -> Result<&'a [u8], BadMessage> {
        let len = self.u16()?;
        self.bytes(len.into())
    }

    fn header(&mut self) -> Result<(&'a [u8], &'a [u8]), BadMessage> {
        Ok((self.text()?, self.text()?))
    }

    fn end(&self) -> Result<(), BadMessage> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BadMessage::Rest)
        }
    }
}

/// Reads a whole message. Each message has only one way to be written, except for the number of a
/// piece of the body, which is not kept, and for `Other`.
pub fn parse(bytes: &[u8]) -> Result<Message<'_>, BadMessage> {
    let mut fields = Fields(bytes);
    let kind = fields.u16()?;
    let session = fields.u32()?;
    let message = match kind {
        0 => Message::Start {
            session,
            start: start(&mut fields)?,
        },
        // These two go on until the end of the message.
        1 => {
            return Ok(Message::Headers {
                session,
                headers: headers(&mut fields)?,
            });
        }
        2 => {
            let last = fields.mark()?;
            let _number = fields.u8()?;
            return Ok(Message::Body {
                session,
                last,
                data: fields.0,
            });
        }
        3 => Message::End { session },
        4..=10 => return Ok(Message::Other { kind }),
        0x8001 => Message::Answer {
            session,
            verdict: CppVerdict::from_number(fields.u16()?)?,
            wait_us: fields.u32()?,
            at_ns: fields.u64()?,
            uuid: id(&mut fields)?,
        },
        0x8002 => Message::Done {
            session,
            done: done(&mut fields)?,
        },
        0x8003 if session != 0 => return Err(BadMessage::Session(session)),
        0x8003 => Message::Counters(Counters {
            sessions: fields.u64()?,
            written: fields.u64()?,
            unobserved: fields.u64()?,
            dropped: fields.u64()?,
            unsent: fields.u64()?,
            transparent: fields.u64()?,
        }),
        _ => return Err(BadMessage::Kind(kind)),
    };
    fields.end()?;
    Ok(message)
}

// The fields of a struct are read in the order in which they are written here.
fn start<'a>(fields: &mut Fields<'a>) -> Result<Start<'a>, BadMessage> {
    Ok(Start {
        protocol: fields.text()?,
        method: fields.text()?,
        host: fields.text()?,
        listening_ip: fields.text()?,
        listening_port: fields.u16()?,
        uri: fields.text()?,
        client_ip: fields.text()?,
        client_port: fields.u16()?,
        parsed_host: fields.text()?,
        parsed_uri: fields.text()?,
        tag: fields.text()?,
    })
}

fn headers<'a>(fields: &mut Fields<'a>) -> Result<Headers<'a>, BadMessage> {
    let last = fields.mark()?;
    let first = fields.u8()?;
    let bytes = fields.0;
    for _ in 0..HEADERS {
        if fields.0.is_empty() {
            break;
        }
        fields.header()?;
    }
    if !fields.0.is_empty() {
        return Err(BadMessage::TooManyHeaders);
    }
    Ok(Headers { last, first, bytes })
}

fn id<'a>(fields: &mut Fields<'a>) -> Result<&'a [u8], BadMessage> {
    let len = usize::from(fields.u8()?);
    if len > ID {
        return Err(BadMessage::Length);
    }
    fields.bytes(len)
}

fn done(fields: &mut Fields<'_>) -> Result<Done, BadMessage> {
    let flags = fields.u8()?;
    if flags >= 64 {
        return Err(BadMessage::Flags(flags));
    }
    Ok(Done {
        answered: flags & 1 != 0,
        lost: flags & 2 != 0,
        inspected: flags & 4 != 0,
        blocked_response: flags & 8 != 0,
        internal: flags & 16 != 0,
        waited: flags & 32 != 0,
        verdict: fields.u16()?,
        status: fields.u16()?,
    })
}
