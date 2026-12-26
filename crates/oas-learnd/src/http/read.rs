//! Reads the head and the body of a request, and those of an answer for the client.
//!
//! Nothing here reads from the network. [`Buffer`] takes bytes as they come and finds the end of a
//! head, and [`Body`] decodes a body from them. The result does not depend on how the bytes are cut.
//! `BodyReader` is the body as a role sees it, on its thread.
//!
//! The request line is read here, because `httparse` takes only targets in UTF-8 and skips empty
//! lines in front. The headers of a head are given to `httparse` once, when all of them are there.

use std::io::{self, ErrorKind, Read};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::{Notify, mpsc};

use super::{Headers, HttpLimits, Method, Request};

/// Why a head is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It has another form than the table "Frame" allows.
    Form,
    /// It has more bytes or headers than allowed.
    Limit,
}

/// The bytes of a connection that are not used yet.
#[derive(Default)]
pub struct Buffer {
    bytes: Vec<u8>,
    start: usize,
    /// The bytes after `start` in which no head ends.
    searched: usize,
    /// Where the current line of the head begins, after `start`.
    line: usize,
    looked_at: u64,
}

impl Buffer {
    #[must_use]
    pub fn rest(&self) -> &[u8] {
        self.bytes.get(self.start..).unwrap_or_default()
    }

    /// The bytes that are not used yet, with free space for at least `size` more after them.
    pub(super) fn space(&mut self, size: usize) -> &mut Vec<u8> {
        if self.start > 0 {
            self.bytes.drain(..self.start);
            self.start = 0;
        }
        let free = self.bytes.capacity().saturating_sub(self.bytes.len());
        if free < size {
            self.bytes.reserve_exact(size);
        }
        &mut self.bytes
    }

    /// Space for more of a head. It grows with the head, so the work stays linear.
    pub(super) fn space_for_head(&mut self) -> &mut Vec<u8> {
        let free = self.bytes.capacity().saturating_sub(self.rest().len());
        let size = if free > 0 {
            1
        } else {
            self.bytes.len().max(FIRST)
        };
        self.space(size)
    }

    pub fn push(&mut self, part: &[u8]) {
        let size = part.len().max(self.bytes.len());
        let free = self.bytes.capacity().saturating_sub(self.bytes.len());
        self.space(if free < part.len() { size } else { 0 })
            .extend_from_slice(part);
    }

    /// Drops the first bytes of [`Self::rest`].
    pub fn consume(&mut self, count: usize) {
        self.start = self.start.saturating_add(count).min(self.bytes.len());
        (self.searched, self.line) = (0, 0);
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
    }

    /// Gives memory back while the connection waits for the next request.
    pub(super) fn shrink(&mut self) {
        if self.bytes.is_empty() && self.bytes.capacity() > FIRST {
            self.bytes = Vec::new();
        }
    }

    /// How many bytes were looked at in the search for the end of a head.
    #[must_use]
    pub fn looked_at(&self) -> u64 {
        self.looked_at
    }

    /// The bytes of the next head with the empty line at its end, or `None` if a part is missing. An
    /// empty line at the beginning is a head too, so it is refused at once.
    fn whole(&mut self, limits: &HttpLimits) -> Result<Option<Vec<u8>>, Refused> {
        let rest = self.bytes.get(self.start..).unwrap_or_default();
        let window = rest.get(..limits.head_bytes).unwrap_or(rest);
        while let Some(new) = window.get(self.searched..) {
            let end = new.iter().position(|byte| *byte == b'\n');
            let looked = end.map_or(new.len(), |end| end.saturating_add(1));
            self.looked_at = self.looked_at.saturating_add(looked as u64);
            self.searched = self.searched.saturating_add(looked);
            if end.is_none() {
                break;
            }
            let line = window.get(self.line..self.searched);
            if matches!(line, Some(b"\n" | b"\r\n")) {
                let head = window.get(..self.searched).unwrap_or_default().to_vec();
                self.consume(head.len());
                return Ok(Some(head));
            }
            self.line = self.searched;
        }
        if rest.len() >= limits.head_bytes {
            return Err(Refused::Limit);
        }
        Ok(None)
    }

    /// The next head of a request, or `None` if a part is missing.
    ///
    /// # Errors
    ///
    /// If the request is refused. The connection cannot be used any more.
    pub fn request(&mut self, limits: &HttpLimits) -> Result<Option<Head>, Refused> {
        match self.whole(limits)? {
            Some(bytes) => Head::read(bytes, limits).map(Some),
            None => Ok(None),
        }
    }

    /// The next head of an answer, or `None` if a part is missing.
    ///
    /// # Errors
    ///
    /// If it is no answer with HTTP/1.0 or HTTP/1.1, or over a limit.
    pub fn answer(&mut self, limits: &HttpLimits) -> Result<Option<AnswerHead>, Refused> {
        match self.whole(limits)? {
            Some(bytes) => AnswerHead::read(&bytes, limits).map(Some),
            None => Ok(None),
        }
    }
}

/// The space for a connection that waits.
const FIRST: usize = 4 << 10;

/// A head of a request that is not refused.
pub struct Head {
    bytes: Vec<u8>,
    method: Range<usize>,
    target: Range<usize>,
    headers: Vec<(Range<usize>, Range<usize>)>,
    minor: u8,
    length: Length,
    /// `Expect: 100-continue` is there.
    pub expects: bool,
    /// The client wants to use the connection again.
    pub keep: bool,
}

/// How the end of a body is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Length {
    Known(u64),
    Chunked,
    /// Only for answers.
    UntilClose,
}

const METHODS: [&[u8]; 9] = [
    b"CONNECT", b"DELETE", b"GET", b"HEAD", b"OPTIONS", b"PATCH", b"POST", b"PUT", b"TRACE",
];

impl Head {
    fn read(bytes: Vec<u8>, limits: &HttpLimits) -> Result<Self, Refused> {
        let line = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
        let begin = line.len().saturating_add(1);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut parts = line.split(|byte| *byte == b' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refused::Form);
        };
        let minor = match version {
            [
                b'H',
                b'T',
                b'T',
                b'P',
                b'/',
                b'1',
                b'.',
                digit @ b'0'..=b'9',
            ] => digit.saturating_sub(b'0'),
            _ => return Err(Refused::Form),
        };
        if method.is_empty() || !method.iter().all(|byte| is_token(*byte)) {
            return Err(Refused::Form);
        }
        let after_method = method.len().saturating_add(1);
        let target_end = after_method.saturating_add(target.len());
        let target = target_end.saturating_sub(checked_target(target)?.len())..target_end;
        let method = 0..method.len();

        let mut list = vec![httparse::EMPTY_HEADER; limits.headers];
        let headers = parse_headers(bytes.get(begin..).unwrap_or_default(), &mut list)?;
        let all = Headers(headers);
        check_host(&all, minor)?;
        let expects = match all.get("Expect") {
            None | Some(b"") => false,
            Some(value) if value.eq_ignore_ascii_case(b"100-continue") => minor > 0,
            Some(_) => return Err(Refused::Form),
        };
        let length = length(&all, minor)?.unwrap_or(Length::Known(0));
        let keep = !has_token(&all, "Connection", b"close")
            && (minor > 0 || has_token(&all, "Connection", b"keep-alive"));
        let place = |part: &[u8]| {
            let from = (part.as_ptr().addr()).saturating_sub(bytes.as_ptr().addr());
            from..from.saturating_add(part.len())
        };
        let headers = headers
            .iter()
            .map(|header| (place(header.name.as_bytes()), place(header.value)))
            .collect();
        Ok(Self {
            method,
            target,
            headers,
            minor,
            length,
            expects,
            keep,
            bytes,
        })
    }

    fn part(&self, range: &Range<usize>) -> &[u8] {
        self.bytes.get(range.clone()).unwrap_or_default()
    }

    /// The bytes of the method.
    #[must_use]
    pub fn method(&self) -> &[u8] {
        self.part(&self.method)
    }

    /// Whether the method is one of the nine that are known.
    #[must_use]
    pub fn is_known(&self) -> bool {
        METHODS.contains(&self.method())
    }

    /// `OPTIONS *` asks for the server and not for a path.
    pub(super) fn is_for_the_server(&self) -> bool {
        self.method() == b"OPTIONS" && self.part(&self.target) == b"*"
    }

    /// The digit after `HTTP/1.`.
    #[must_use]
    pub fn minor(&self) -> u8 {
        self.minor
    }

    #[must_use]
    pub fn length(&self) -> Length {
        self.length
    }

    /// Calls `work` with the request as a role sees it.
    pub fn with<T>(&self, work: impl FnOnce(&Request<'_>) -> T) -> T {
        let list: Vec<_> = self
            .headers
            .iter()
            .map(|(name, value)| httparse::Header {
                // The name was a token before, so it is UTF-8.
                name: std::str::from_utf8(self.part(name)).unwrap_or_default(),
                value: self.part(value),
            })
            .collect();
        let headers = Headers(&list);
        let trace = ["X-Trace-Id", "X-Correlation-Id", "X-Request-Id"]
            .into_iter()
            .filter_map(|name| headers.get(name))
            .filter(|value| !value.is_empty())
            .find_map(|value| std::str::from_utf8(value).ok());
        work(&Request {
            method: match self.method() {
                b"GET" => Method::Get,
                b"PUT" => Method::Put,
                b"POST" => Method::Post,
                _ => Method::Other,
            },
            target: match self.part(&self.target) {
                b"" => b"/",
                target => target,
            },
            headers,
            trace,
        })
    }
}

/// The headers and the empty line after them.
fn parse_headers<'a, 'b>(
    bytes: &'b [u8],
    list: &'a mut [httparse::Header<'b>],
) -> Result<&'a [httparse::Header<'b>], Refused> {
    match httparse::parse_headers(bytes, list) {
        Ok(httparse::Status::Complete((used, headers))) if used == bytes.len() => Ok(headers),
        Err(httparse::Error::TooManyHeaders) => Err(Refused::Limit),
        _ => Err(Refused::Form),
    }
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// What a role gets of the target: all of it, or what follows the host.
fn checked_target(target: &[u8]) -> Result<&[u8], Refused> {
    if target.iter().any(u8::is_ascii_control) {
        return Err(Refused::Form);
    }
    let local = if target.starts_with(b"/") || target == b"*" {
        target
    } else {
        let rest = without_scheme(target).ok_or(Refused::Form)?;
        let end = rest.iter().position(|byte| matches!(byte, b'/' | b'?'));
        let (host, local) = rest.split_at(end.unwrap_or(rest.len()));
        authority(host).ok_or(Refused::Form)?;
        local
    };
    let path = local.split(|byte| *byte == b'?').next().unwrap_or(&[]);
    let mut after_percent = path.split(|byte| *byte == b'%').skip(1);
    let good = after_percent
        .all(|part| matches!(part, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()));
    if good { Ok(local) } else { Err(Refused::Form) }
}

/// What follows `http://`, which can have capitals.
pub(super) fn without_scheme(address: &[u8]) -> Option<&[u8]> {
    let (scheme, rest) = address.split_at_checked(7)?;
    scheme.eq_ignore_ascii_case(b"http://").then_some(rest)
}

/// The host without brackets, and the port, of `host[:port]`. The host is a name, an IPv4 address or
/// an IPv6 address in brackets.
pub(super) fn authority(bytes: &[u8]) -> Option<(&str, Option<u16>)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        (host, port)
    } else {
        let (host, port) = text.split_at(text.find(':').unwrap_or(text.len()));
        let good = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
        if host.is_empty() || !host.bytes().all(good) {
            return None;
        }
        (host, port)
    };
    if port.is_empty() {
        return Some((host, None));
    }
    let port = port.strip_prefix(':')?;
    // `parse` takes a sign too.
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((host, Some(port.parse().ok()?)))
}

fn check_host(headers: &Headers<'_>, minor: u8) -> Result<(), Refused> {
    let mut hosts = values(headers, "Host");
    let good = |byte: &u8| byte.is_ascii_alphanumeric() || b"!$%&()*+,-.:;=['_~]".contains(byte);
    match (hosts.next(), hosts.next()) {
        (None, _) if minor == 0 => Ok(()),
        (Some(host), None) if host.iter().all(good) => Ok(()),
        _ => Err(Refused::Form),
    }
}

fn values<'a>(headers: &Headers<'a>, name: &str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .0
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

/// Whether one of the headers has this word in its list.
fn has_token(headers: &Headers<'_>, name: &str, token: &[u8]) -> bool {
    values(headers, name)
        .flat_map(|value| value.split(|byte| *byte == b','))
        .any(|word| word.trim_ascii().eq_ignore_ascii_case(token))
}

/// The length that the headers announce, or `None` if they have none.
fn length(headers: &Headers<'_>, minor: u8) -> Result<Option<Length>, Refused> {
    let mut lengths = values(headers, "Content-Length");
    let mut codings = values(headers, "Transfer-Encoding");
    let first = (lengths.next(), codings.next());
    if lengths.next().is_some() || codings.next().is_some() {
        return Err(Refused::Form);
    }
    match first {
        (None, None) => Ok(None),
        (Some(length), None) => {
            if length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
                return Err(Refused::Form);
            }
            let length = std::str::from_utf8(length).ok();
            let length = length.and_then(|length| length.parse::<u64>().ok());
            // As in Go, the length has a place in 63 bits.
            match length.filter(|length| i64::try_from(*length).is_ok()) {
                Some(length) => Ok(Some(Length::Known(length))),
                None => Err(Refused::Form),
            }
        }
        (None, Some(coding)) if minor > 0 && coding.eq_ignore_ascii_case(b"chunked") => {
            let framing: [&[u8]; 3] = [b"Transfer-Encoding", b"Trailer", b"Content-Length"];
            // These cannot follow the body.
            if framing
                .iter()
                .any(|name| has_token(headers, "Trailer", name))
            {
                return Err(Refused::Form);
            }
            Ok(Some(Length::Chunked))
        }
        _ => Err(Refused::Form),
    }
}

/// The head of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnswerHead {
    pub status: u16,
    pub length: Length,
}

impl AnswerHead {
    fn read(bytes: &[u8], limits: &HttpLimits) -> Result<Self, Refused> {
        let mut list = vec![httparse::EMPTY_HEADER; limits.headers];
        let mut answer = httparse::Response::new(&mut list);
        match answer.parse(bytes) {
            Ok(httparse::Status::Complete(used)) if used == bytes.len() => {}
            Err(httparse::Error::TooManyHeaders) => return Err(Refused::Limit),
            _ => return Err(Refused::Form),
        }
        let (Some(status @ 100..=599), Some(minor)) = (answer.code, answer.version) else {
            return Err(Refused::Form);
        };
        let length = match status {
            // These never have a body.
            100..=199 | 204 | 304 => Length::Known(0),
            _ => length(&Headers(answer.headers), minor)?.unwrap_or(Length::UntilClose),
        };
        Ok(Self { status, length })
    }
}

/// The longest line of `chunked` with its extension, without its CRLF.
const CHUNK_LINE: usize = 256;
/// How many more bytes the lines of `chunked` can have than their chunks allow, as in Go.
const CHUNK_EXCESS: u64 = 16 << 10;

/// What [`Body::decode`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// All bytes are used, and more have to come.
    More,
    /// There is data and no room for it.
    Full,
    /// The body is complete. What follows does not belong to it.
    End,
    /// The form of `chunked` is broken.
    Broken,
}

/// Decodes a body.
pub struct Body {
    state: State,
    head_bytes: usize,
    headers: usize,
}

enum State {
    /// So many bytes of data are left, and then the body ends.
    Known(u64),
    UntilClose,
    Chunk(Chunk, u64),
    /// The lines after the last chunk, and where the last of them begins.
    Trailer(Vec<u8>, usize),
    End,
    Broken,
}

/// Where the next byte of `chunked` is.
#[derive(Clone, Copy)]
enum Chunk {
    Line {
        bytes: usize,
        size: u64,
        digits: u8,
        extension: bool,
    },
    LineEnd {
        bytes: usize,
        size: u64,
    },
    Data(u64),
    DataCr,
    DataLf,
}

const NEW_LINE: Chunk = Chunk::Line {
    bytes: 0,
    size: 0,
    digits: 0,
    extension: false,
};

impl Body {
    #[must_use]
    pub fn new(length: Length, limits: &HttpLimits) -> Self {
        Self {
            state: match length {
                Length::Known(0) => State::End,
                Length::Known(length) => State::Known(length),
                Length::Chunked => State::Chunk(NEW_LINE, 0),
                Length::UntilClose => State::UntilClose,
            },
            head_bytes: limits.head_bytes,
            headers: limits.headers,
        }
    }

    /// The connection has ended after all bytes were decoded. Tells whether the body is complete.
    #[must_use]
    pub fn ends_with_connection(&self) -> bool {
        matches!(self.state, State::UntilClose | State::End)
    }

    /// Appends at most `room` bytes to `out`, and tells how many bytes of `input` were used.
    pub fn decode(&mut self, input: &[u8], room: usize, out: &mut Vec<u8>) -> (usize, Decoded) {
        let end = out.len().saturating_add(room);
        let mut left = input;
        let decoded = loop {
            let free = end.saturating_sub(out.len());
            match &mut self.state {
                State::End => break Decoded::End,
                State::Broken => break Decoded::Broken,
                _ if left.is_empty() => break Decoded::More,
                State::UntilClose => {
                    if free == 0 {
                        break Decoded::Full;
                    }
                    copy(&mut left, u64::MAX, free, out);
                }
                State::Known(size) => {
                    if free == 0 {
                        break Decoded::Full;
                    }
                    *size = size.saturating_sub(copy(&mut left, *size, free, out));
                    if *size == 0 {
                        self.state = State::End;
                    }
                }
                State::Chunk(chunk @ Chunk::Data(_), _) => {
                    if free == 0 {
                        break Decoded::Full;
                    }
                    if let Chunk::Data(size) = chunk {
                        *size = size.saturating_sub(copy(&mut left, *size, free, out));
                        if *size == 0 {
                            *chunk = Chunk::DataCr;
                        }
                    }
                }
                State::Chunk(chunk, excess) => {
                    if let Some((byte, rest)) = left.split_first() {
                        left = rest;
                        self.state = chunk_byte(*chunk, *byte, *excess);
                    }
                }
                State::Trailer(lines, begin) => {
                    let line = left.iter().position(|byte| *byte == b'\n');
                    let count = line.map_or(left.len(), |end| end.saturating_add(1));
                    let (part, rest) = left.split_at_checked(count).unwrap_or((left, &[]));
                    if lines.len().saturating_add(count) > self.head_bytes {
                        self.state = State::Broken;
                        continue;
                    }
                    left = rest;
                    lines.extend_from_slice(part);
                    if line.is_none() {
                        continue;
                    }
                    match lines.get(*begin..) {
                        Some(b"\r\n") => {
                            let mut list = vec![httparse::EMPTY_HEADER; self.headers];
                            let good = parse_headers(lines, &mut list).is_ok();
                            self.state = if good { State::End } else { State::Broken };
                        }
                        Some(line) if line.ends_with(b"\r\n") => *begin = lines.len(),
                        _ => self.state = State::Broken,
                    }
                }
            }
        };
        (input.len().saturating_sub(left.len()), decoded)
    }
}

/// Moves as many bytes as `size` and `free` allow, and tells how many.
fn copy(from: &mut &[u8], size: u64, free: usize, out: &mut Vec<u8>) -> u64 {
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    let count = size.min(free).min(from.len());
    let (part, rest) = from.split_at_checked(count).unwrap_or((from, &[]));
    out.extend_from_slice(part);
    *from = rest;
    part.len() as u64
}

fn chunk_byte(chunk: Chunk, byte: u8, excess: u64) -> State {
    let next = match (chunk, byte) {
        (
            Chunk::Line {
                bytes,
                size,
                digits: 1..,
                ..
            },
            b'\r',
        ) => Chunk::LineEnd { bytes, size },
        (Chunk::Line { bytes, .. }, _) if bytes >= CHUNK_LINE => return State::Broken,
        (
            Chunk::Line {
                bytes,
                size,
                digits,
                extension,
            },
            _,
        ) => {
            let bytes = bytes.saturating_add(1);
            let digit = char::from(byte).to_digit(16);
            match (digit, byte) {
                (Some(digit), _) if !extension && digits < 16 => Chunk::Line {
                    bytes,
                    size: size << 4 | u64::from(digit),
                    digits: digits.saturating_add(1),
                    extension,
                },
                (_, b';') if digits > 0 => Chunk::Line {
                    bytes,
                    size,
                    digits,
                    extension: true,
                },
                _ if extension && (byte == b'\t' || !byte.is_ascii_control()) => Chunk::Line {
                    bytes,
                    size,
                    digits,
                    extension,
                },
                _ => return State::Broken,
            }
        }
        (Chunk::LineEnd { bytes, size }, b'\n') => {
            let line = (bytes as u64).saturating_add(2);
            let allowed = size.saturating_mul(2).saturating_add(16);
            let excess = excess.saturating_add(line).saturating_sub(allowed);
            if excess > CHUNK_EXCESS {
                return State::Broken;
            }
            if size == 0 {
                return State::Trailer(Vec::new(), 0);
            }
            return State::Chunk(Chunk::Data(size), excess);
        }
        (Chunk::DataCr, b'\r') => Chunk::DataLf,
        (Chunk::DataLf, b'\n') => NEW_LINE,
        _ => return State::Broken,
    };
    State::Chunk(next, excess)
}

/// The largest part of a body that is on its way to a role.
pub(super) const PART: usize = 64 << 10;

/// What the thread of a role and the connection know of each other.
#[derive(Default)]
pub(super) struct Shared {
    /// The time is over.
    late: AtomicBool,
    /// The role reads the body.
    pub started: Notify,
    /// How many bytes the role has got.
    taken: AtomicU64,
    too_large: AtomicBool,
    broken: AtomicBool,
    cut: AtomicBool,
}

impl Shared {
    pub fn set_late(&self) {
        self.late.store(true, Ordering::SeqCst);
    }

    pub fn taken(&self) -> u64 {
        self.taken.load(Ordering::SeqCst)
    }

    /// Whether the role has seen an error of this kind.
    pub fn saw(&self, kind: ErrorKind) -> bool {
        self.flag(kind)
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    fn flag(&self, kind: ErrorKind) -> Option<&AtomicBool> {
        match kind {
            ErrorKind::FileTooLarge => Some(&self.too_large),
            ErrorKind::InvalidData => Some(&self.broken),
            ErrorKind::UnexpectedEof => Some(&self.cut),
            _ => None,
        }
    }
}

pub(super) enum Part {
    Data(Vec<u8>),
    End(End),
}

/// How a body ends for the role.
pub(super) type End = Result<(), ErrorKind>;

/// The body of a request on the thread of its role.
pub(super) struct BodyReader {
    shared: Arc<Shared>,
    parts: mpsc::Receiver<Part>,
    part: Vec<u8>,
    used: usize,
    end: Option<End>,
    started: bool,
}

impl BodyReader {
    /// With `end`, nothing is read from the connection.
    pub fn new(shared: Arc<Shared>, parts: mpsc::Receiver<Part>, end: Option<End>) -> Self {
        Self {
            shared,
            parts,
            part: Vec::new(),
            used: 0,
            end,
            started: false,
        }
    }

    fn check_time(&self) -> io::Result<()> {
        if self.shared.late.load(Ordering::SeqCst) {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl Read for BodyReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check_time()?;
            if buffer.is_empty() {
                return Ok(0);
            }
            let mut rest = self.part.get(self.used..).unwrap_or_default();
            if !rest.is_empty() {
                let count = rest.read(buffer)?;
                self.used = self.used.saturating_add(count);
                self.shared.taken.fetch_add(count as u64, Ordering::SeqCst);
                return Ok(count);
            }
            match self.end {
                Some(Ok(())) => return Ok(0),
                Some(Err(kind)) => {
                    if let Some(flag) = self.shared.flag(kind) {
                        flag.store(true, Ordering::SeqCst);
                    }
                    return Err(kind.into());
                }
                None => {}
            }
            if !self.started {
                self.started = true;
                self.shared.started.notify_one();
            }
            // Gives the memory back before the next part comes.
            (self.part, self.used) = (Vec::new(), 0);
            match self.parts.blocking_recv() {
                Some(Part::Data(part)) => self.part = part,
                Some(Part::End(end)) => self.end = Some(end),
                // The connection is given up, so there is no time any more.
                None => self.end = Some(Err(ErrorKind::TimedOut)),
            }
        }
    }
}
