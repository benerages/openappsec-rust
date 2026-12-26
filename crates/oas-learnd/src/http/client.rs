//! Sends requests to a storage in another process.
//!
//! All of it blocks, so it runs on threads for work. Each request has a connection of its own.

use std::fmt::Write as _;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::HttpLimits;
use super::read::{AnswerHead, Body, Buffer, Decoded, authority, without_scheme};
use crate::storage::remote::Attempts;

const PART: usize = 64 << 10;
/// The most answers with a status from 100 to 199 before the real one.
const EARLY_ANSWERS: usize = 16;

/// Sends requests to one address.
pub struct Client {
    /// The name or address without brackets, and the port.
    host: String,
    port: u16,
    /// The header `Host`.
    host_header: String,
    path: String,
    time: Duration,
    attempts: Attempts,
    pauses: Pauses,
}

/// How the client waits between two attempts. A test can put its own clock here.
pub struct Pauses {
    /// Waits for so long.
    pub sleep: Box<dyn Fn(Duration) + Send + Sync>,
    /// A number that is hard to guess.
    pub random: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for Pauses {
    fn default() -> Self {
        Self {
            sleep: Box::new(thread::sleep),
            random: Box::new(|| Uuid::new_v4().as_u64_pair().1),
        }
    }
}

/// An answer. If its body breaks off, reading ends with an error of the kind `UnexpectedEof`, and with
/// `TimedOut` when the time of the attempt is over. A part of the body can be used by then, so the
/// client does not repeat the request. Whoever reads the body starts again.
pub struct Answer {
    pub status: u16,
    pub body: Box<dyn BufRead + Send>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// There is no connection. With `InvalidInput`, the target or a header cannot be sent.
    Connect(ErrorKind),
    /// The time of the attempt is over.
    Timeout,
    /// The connection has ended without an answer, or the answer has another form than HTTP/1.1.
    Broken,
    /// The error of `write` in [`Client::put`].
    Body(ErrorKind),
}

impl Client {
    /// `base` is `http://host[:port][/path]`. `time` is for one attempt, with the body. Only the search
    /// for the addresses of a name is not part of it, as the system has its own limit for that.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `base` has another form.
    pub fn new(base: &str, time: Duration, attempts: Attempts) -> io::Result<Self> {
        Self::with_pauses(base, time, attempts, Pauses::default())
    }

    /// As [`Self::new`], with other pauses.
    ///
    /// # Errors
    ///
    /// As for [`Self::new`].
    pub fn with_pauses(
        base: &str,
        time: Duration,
        attempts: Attempts,
        pauses: Pauses,
    ) -> io::Result<Self> {
        let invalid = || io::Error::from(ErrorKind::InvalidInput);
        let rest = without_scheme(base.as_bytes())
            .and_then(|rest| std::str::from_utf8(rest).ok())
            .ok_or_else(invalid)?;
        let (host_header, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = authority(host_header.as_bytes()).ok_or_else(invalid)?;
        if port == Some(0) || path.contains(['?', '#']) || !can_be_target(path.as_bytes()) {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_owned(),
            port: port.unwrap_or(80),
            host_header: host_header.to_owned(),
            path: path.to_owned(),
            time,
            attempts,
            pauses,
        })
    }

    /// Asks for `target`, which follows the path of the base and is encoded already. With
    /// [`Attempts::Three`], a status from 500 and an error of the connection are tried again.
    ///
    /// # Errors
    ///
    /// The error of the last attempt.
    pub fn get(&self, target: &[u8], headers: &[(&str, &str)]) -> Result<Answer, ClientError> {
        let again = |result: &Result<Answer, ClientError>| match result {
            Ok(answer) => answer.status >= 500,
            Err(ClientError::Connect(kind)) => *kind != ErrorKind::InvalidInput,
            Err(error) => *error == ClientError::Broken,
        };
        self.repeat(again, || self.get_once(target, headers))
    }

    /// As [`Self::get`], but always with one attempt.
    ///
    /// # Errors
    ///
    /// The error of the attempt.
    pub fn get_once(&self, target: &[u8], headers: &[(&str, &str)]) -> Result<Answer, ClientError> {
        let head = self.head("GET", target, headers, "")?;
        let mut stream = self.connect()?;
        stream.write_all(&head).map_err(|error| failed(&error))?;
        self::answer(stream)
    }

    /// Sends what `write` writes, and gives the status. With [`Attempts::Three`], every status except
    /// 200 is tried again, and `write` is called again for it. The body goes out while `write` runs, so
    /// its length is not known before, and it is sent `chunked`.
    ///
    /// # Errors
    ///
    /// An error of the connection or of `write`. Neither is tried again, and after an error of `write`
    /// the body has no end, so the other side does not take it for complete.
    pub fn put(
        &self,
        target: &[u8],
        headers: &[(&str, &str)],
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<u16, ClientError> {
        let again =
            |result: &Result<u16, ClientError>| matches!(result, Ok(status) if *status != 200);
        self.repeat(again, || self.put_once(target, headers, write))
    }

    fn put_once(
        &self,
        target: &[u8],
        headers: &[(&str, &str)],
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<u16, ClientError> {
        let head = self.head("PUT", target, headers, "Transfer-Encoding: chunked\r\n")?;
        let mut out = Chunks {
            stream: self.connect()?,
            part: head,
            begin: 0,
            failed: None,
        };
        out.begin = out.part.len();
        let written = write(&mut out);
        if let (Err(error), None) = (&written, out.failed) {
            return Err(ClientError::Body(error.kind()));
        }
        if out.failed.is_none() {
            // The error is in `failed`.
            let _ = out.finish();
        }
        match out.failed {
            Some(ClientError::Timeout) => Err(ClientError::Timeout),
            // The other side can refuse the body before it has all of it, and then close.
            Some(error) => match answer(out.stream) {
                Ok(answer) if answer.status != 200 => Ok(answer.status),
                _ => Err(error),
            },
            None => answer(out.stream).map(|answer| answer.status),
        }
    }

    fn repeat<T>(
        &self,
        again: impl Fn(&Result<T, ClientError>) -> bool,
        mut attempt: impl FnMut() -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        let pauses: &[u64] = match self.attempts {
            Attempts::One => &[],
            Attempts::Three => &[1000, 2000],
        };
        for pause in pauses {
            let result = attempt();
            if !again(&result) {
                return result;
            }
            // Closes the connection before the pause.
            drop(result);
            let more = (self.pauses.random)() % 1000;
            (self.pauses.sleep)(Duration::from_millis(pause.saturating_add(more)));
        }
        attempt()
    }

    fn head(
        &self,
        method: &str,
        target: &[u8],
        headers: &[(&str, &str)],
        more: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let name = |name: &str| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        };
        let value = |value: &str| !value.bytes().any(|byte| byte.is_ascii_control());
        let good = headers
            .iter()
            .all(|header| name(header.0) && value(header.1));
        let starts = !self.path.is_empty() || target.starts_with(b"/");
        if !good || !starts || !can_be_target(target) {
            return Err(ClientError::Connect(ErrorKind::InvalidInput));
        }
        let mut head = format!("{method} {}", self.path).into_bytes();
        head.extend_from_slice(target);
        let mut rest = format!(
            " HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n{more}",
            self.host_header
        );
        for (name, value) in headers {
            // Writing to a text has no errors.
            let _ = write!(rest, "{name}: {value}\r\n");
        }
        rest.push_str("\r\n");
        head.extend_from_slice(rest.as_bytes());
        Ok(head)
    }

    /// Tries all addresses. Each of them gets an equal share of the time that is left.
    fn connect(&self) -> Result<Timed, ClientError> {
        let connect = |error: &io::Error| ClientError::Connect(error.kind());
        let addresses: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|error| connect(&error))?
            .collect();
        let begin = Instant::now();
        let mut last = ClientError::Connect(ErrorKind::NotFound);
        for (address, count) in addresses.iter().zip((1..=addresses.len()).rev()) {
            let left = self.time.saturating_sub(begin.elapsed());
            let count = u32::try_from(count).unwrap_or(u32::MAX);
            let share = left.checked_div(count).unwrap_or(left);
            if share.is_zero() {
                return Err(ClientError::Timeout);
            }
            match TcpStream::connect_timeout(address, share) {
                Ok(stream) => {
                    // Without it, only the last part would come a little later.
                    let _ = stream.set_nodelay(true);
                    return Ok(Timed {
                        stream,
                        begin,
                        time: self.time,
                    });
                }
                Err(error) => last = connect(&error),
            }
        }
        if begin.elapsed() >= self.time {
            return Err(ClientError::Timeout);
        }
        Err(last)
    }
}

/// Whether these bytes can be in a request line.
fn can_be_target(bytes: &[u8]) -> bool {
    !bytes
        .iter()
        .any(|byte| byte.is_ascii_control() || *byte == b' ')
}

fn failed(error: &io::Error) -> ClientError {
    match error.kind() {
        ErrorKind::TimedOut => ClientError::Timeout,
        _ => ClientError::Broken,
    }
}

/// A connection with one time limit for all that is done with it.
struct Timed {
    stream: TcpStream,
    begin: Instant,
    time: Duration,
}

impl Timed {
    fn left(&self) -> io::Result<Option<Duration>> {
        match self.time.checked_sub(self.begin.elapsed()) {
            Some(left) if !left.is_zero() => Ok(Some(left)),
            _ => Err(ErrorKind::TimedOut.into()),
        }
    }
}

/// The system says `WouldBlock` when the time is over.
fn timed(error: io::Error) -> io::Error {
    match error.kind() {
        ErrorKind::WouldBlock => ErrorKind::TimedOut.into(),
        _ => error,
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buffer).map_err(timed)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(bytes).map_err(timed)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Sends each part of a body with its length. The first part has the head in front.
struct Chunks {
    stream: Timed,
    part: Vec<u8>,
    /// Where the data in `part` begins.
    begin: usize,
    /// The error of the connection.
    failed: Option<ClientError>,
}

impl Chunks {
    fn send(&mut self, end: &[u8]) -> io::Result<()> {
        if let Some(error) = self.failed {
            return Err(io::Error::from(match error {
                ClientError::Timeout => ErrorKind::TimedOut,
                _ => ErrorKind::BrokenPipe,
            }));
        }
        let data = self.part.split_off(self.begin);
        if !data.is_empty() {
            self.part
                .extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
            self.part.extend_from_slice(&data);
            self.part.extend_from_slice(b"\r\n");
        }
        self.part.extend_from_slice(end);
        let result = self.stream.write_all(&self.part);
        self.part.clear();
        self.begin = 0;
        result.inspect_err(|error| self.failed = Some(failed(error)))
    }

    fn finish(&mut self) -> io::Result<()> {
        self.send(b"0\r\n\r\n")
    }
}

impl Write for Chunks {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let free = PART.saturating_sub(self.part.len().saturating_sub(self.begin));
        let part = bytes.get(..free).unwrap_or(bytes);
        self.part.extend_from_slice(part);
        if part.len() == free {
            self.send(b"")?;
        }
        Ok(part.len())
    }

    /// Does nothing, as an answer only comes after the end of the body.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads the head of the answer.
fn answer(mut stream: Timed) -> Result<Answer, ClientError> {
    let limits = HttpLimits::DEFAULT;
    let mut buffer = Buffer::default();
    let mut part = vec![0; PART];
    for _ in 0..=EARLY_ANSWERS {
        let head = loop {
            match buffer.answer(&limits) {
                Ok(Some(head)) => break head,
                Ok(None) => {}
                Err(_) => return Err(ClientError::Broken),
            }
            let count = read(&mut stream, &mut part).map_err(|error| failed(&error))?;
            match part.get(..count) {
                None | Some([]) => return Err(ClientError::Broken),
                Some(part) => buffer.push(part),
            }
        };
        match head {
            // Nobody has asked for another protocol.
            AnswerHead { status: 101, .. } => return Err(ClientError::Broken),
            AnswerHead {
                status: 100..=199, ..
            } => {}
            AnswerHead { status, length } => {
                let body = AnswerBody {
                    body: Body::new(length, &limits),
                    stream,
                    buffer,
                    input: part,
                    part: Vec::new(),
                    used: 0,
                    failed: None,
                };
                return Ok(Answer {
                    status,
                    body: Box::new(body),
                });
            }
        }
    }
    Err(ClientError::Broken)
}

fn read(stream: &mut Timed, part: &mut [u8]) -> io::Result<usize> {
    loop {
        match stream.read(part) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

struct AnswerBody {
    body: Body,
    stream: Timed,
    buffer: Buffer,
    input: Vec<u8>,
    part: Vec<u8>,
    used: usize,
    failed: Option<ErrorKind>,
}

impl AnswerBody {
    /// The next data, or nothing at the end.
    fn next(&mut self) -> io::Result<()> {
        self.part.clear();
        self.used = 0;
        loop {
            let (used, decoded) = self.body.decode(self.buffer.rest(), PART, &mut self.part);
            self.buffer.consume(used);
            if !self.part.is_empty() {
                return Ok(());
            }
            match decoded {
                Decoded::End => return Ok(()),
                Decoded::Broken => return Err(ErrorKind::InvalidData.into()),
                Decoded::More | Decoded::Full => {}
            }
            let count = match read(&mut self.stream, &mut self.input) {
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::TimedOut => return Err(error),
                Err(_) => return Err(ErrorKind::UnexpectedEof.into()),
            };
            match self.input.get(..count) {
                None | Some([]) if self.body.ends_with_connection() => return Ok(()),
                None | Some([]) => return Err(ErrorKind::UnexpectedEof.into()),
                Some(part) => self.buffer.push(part),
            }
        }
    }
}

impl BufRead for AnswerBody {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        if self.used >= self.part.len() {
            self.next()
                .inspect_err(|error| self.failed = Some(error.kind()))?;
        }
        Ok(self.part.get(self.used..).unwrap_or_default())
    }

    fn consume(&mut self, count: usize) {
        self.used = self.used.saturating_add(count).min(self.part.len());
    }
}

impl Read for AnswerBody {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.fill_buf()?.read(buffer)?;
        self.consume(count);
        Ok(count)
    }
}
