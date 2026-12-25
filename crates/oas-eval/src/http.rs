//! A blocking HTTP/1.1 client that sends the bytes it is given.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// For connecting, for sending a request and for reading its answer.
const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD: u64 = 256 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Where to connect to.
#[derive(Clone, Debug)]
pub struct Target {
    pub authority: String,
    addresses: Vec<SocketAddr>,
}

impl Target {
    /// Accepts `http://host[:port]` and resolves the host.
    pub fn resolve(url: &str) -> io::Result<Self> {
        let authority = url
            .strip_prefix("http://")
            .map(|rest| rest.strip_suffix('/').unwrap_or(rest))
            .filter(|rest| !rest.is_empty() && !rest.contains(['/', '?', '#', '@']))
            .ok_or_else(|| invalid("the target is not http://host[:port]"))?;
        let has_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.contains(']'));
        let addresses = if has_port {
            authority.to_socket_addrs()
        } else {
            format!("{authority}:80").to_socket_addrs()
        }?;
        Ok(Self {
            authority: authority.to_owned(),
            addresses: addresses.collect(),
        })
    }

    fn connect(&self) -> io::Result<TcpStream> {
        let mut result = Err(io::Error::other("the target has no address"));
        for address in &self.addresses {
            result = TcpStream::connect_timeout(address, TIMEOUT);
            if result.is_ok() {
                break;
            }
        }
        let stream = result?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

pub struct Answer {
    pub status: u16,
    /// From sending the request to the end of the answer.
    pub time: Duration,
}

/// Keeps one connection open between requests.
pub struct Client<'a> {
    target: &'a Target,
    connection: Option<Connection>,
}

impl<'a> Client<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            connection: None,
        }
    }

    /// `head` tells that the request has the method HEAD.
    pub fn send(&mut self, request: &[u8], head: bool) -> io::Result<Answer> {
        if let Some(connection) = self.connection.take() {
            match self.exchange(connection, request, head) {
                // The server may close an idle connection at any time.
                Err(Failure { closed: true, .. }) => {}
                result => return result.map_err(|failure| failure.error),
            }
        }
        let connection = Connection {
            reader: BufReader::new(Timed {
                stream: self.target.connect()?,
                deadline: Instant::now(),
            }),
        };
        self.exchange(connection, request, head)
            .map_err(|failure| failure.error)
    }

    fn exchange(
        &mut self,
        mut connection: Connection,
        request: &[u8],
        head: bool,
    ) -> Result<Answer, Failure> {
        let start = Instant::now();
        let written = connection.write(request);
        connection.wait().map_err(|failure| match written {
            Err(ref error) if !failure.closed => Failure {
                closed: false,
                error: io::Error::new(error.kind(), format!("cannot send: {error}")),
            },
            _ => failure,
        })?;
        let (status, reusable) = connection.read_answer(head).map_err(|error| Failure {
            closed: false,
            error,
        })?;
        let time = start.elapsed();
        // Bytes after the answer do not belong to the next request.
        if reusable && written.is_ok() && connection.reader.buffer().is_empty() {
            self.connection = Some(connection);
        }
        Ok(Answer { status, time })
    }
}

struct Failure {
    /// The connection ended before the first byte of an answer.
    closed: bool,
    error: io::Error,
}

/// Limits the time for all reads and writes together, not for each one.
struct Timed {
    stream: TcpStream,
    deadline: Instant,
}

impl Timed {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(remaining)
    }

    fn restart(&mut self) -> io::Result<()> {
        self.deadline = Instant::now()
            .checked_add(TIMEOUT)
            .ok_or_else(|| io::Error::other("the clock is out of range"))?;
        Ok(())
    }
}

/// A socket reports its timeout as `WouldBlock`.
fn timed_out(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => error,
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer).map_err(timed_out)
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct Connection {
    reader: BufReader<Timed>,
}

struct Head {
    status: u16,
    keep_alive: bool,
    chunked: bool,
    length: Option<u64>,
}

impl Connection {
    fn write(&mut self, request: &[u8]) -> io::Result<()> {
        let stream = self.reader.get_mut();
        stream.restart()?;
        stream.write_all(request)
    }

    /// Waits for the first byte of the answer. A server may answer although it did not take the
    /// whole request.
    fn wait(&mut self) -> Result<(), Failure> {
        let result = self
            .reader
            .get_mut()
            .restart()
            .and_then(|()| self.reader.fill_buf().map(<[u8]>::is_empty));
        match result {
            Ok(false) => Ok(()),
            Ok(true) => Err(Failure {
                closed: true,
                error: io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection was closed without an answer",
                ),
            }),
            Err(error) => Err(Failure {
                closed: matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ),
                error,
            }),
        }
    }

    /// Returns the status and whether the connection can take another request.
    fn read_answer(&mut self, head_only: bool) -> io::Result<(u16, bool)> {
        let head = loop {
            let head = self.read_head()?;
            // 101 is the only final answer below 200.
            if head.status >= 200 || head.status == 101 {
                break head;
            }
        };
        if head.status == 101 {
            return Ok((head.status, false));
        }
        if head_only || matches!(head.status, 204 | 304) {
            return Ok((head.status, head.keep_alive));
        }
        if head.chunked {
            self.skip_chunks()?;
        } else if let Some(length) = head.length {
            self.skip(length)?;
        } else {
            io::copy(&mut self.reader, &mut io::sink())?;
            return Ok((head.status, false));
        }
        Ok((head.status, head.keep_alive))
    }

    fn read_head(&mut self) -> io::Result<Head> {
        let mut left = MAX_HEAD;
        let line = self.read_line(&mut left)?;
        let (version, rest) = line
            .split_once(' ')
            .ok_or_else(|| invalid("the answer is not HTTP/1"))?;
        if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
            return Err(invalid("the answer is not HTTP/1"));
        }
        let code = rest.split(' ').next().unwrap_or_default();
        let status = code
            .parse()
            .ok()
            .filter(|status| code.len() == 3 && *status >= 100)
            .ok_or_else(|| invalid("the answer has no valid status"))?;
        let mut head = Head {
            status,
            keep_alive: version == "HTTP/1.1",
            chunked: false,
            length: None,
        };
        loop {
            let line = self.read_line(&mut left)?;
            if line.is_empty() {
                return Ok(head);
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(invalid("the answer has an invalid header"));
            };
            let value = value.trim().to_ascii_lowercase();
            match name.to_ascii_lowercase().as_str() {
                "connection" => {
                    head.keep_alive &= !value.split(',').any(|part| part.trim() == "close");
                }
                "transfer-encoding" => {
                    head.chunked = value.rsplit(',').next().map(str::trim) == Some("chunked");
                }
                "content-length" => {
                    let length = value
                        .parse()
                        .map_err(|_| invalid("the answer has an invalid length"))?;
                    if head.length.is_some_and(|before| before != length) {
                        return Err(invalid("the answer has two lengths"));
                    }
                    head.length = Some(length);
                }
                _ => {}
            }
        }
    }

    /// Reads a line without its end and takes its size from `left`.
    fn read_line(&mut self, left: &mut u64) -> io::Result<String> {
        let mut line = Vec::new();
        let read = (&mut self.reader)
            .take(*left)
            .read_until(b'\n', &mut line)?;
        *left = left.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
        let Some(text) = line.strip_suffix(b"\n") else {
            return Err(if *left == 0 {
                invalid("the head of the answer is too large")
            } else {
                io::ErrorKind::UnexpectedEof.into()
            });
        };
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    fn skip(&mut self, length: u64) -> io::Result<()> {
        let skipped = io::copy(&mut (&mut self.reader).take(length), &mut io::sink())?;
        if skipped != length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    fn skip_chunks(&mut self) -> io::Result<()> {
        loop {
            let line = self.read_line(&mut { MAX_HEAD })?;
            let size = line.split(';').next().unwrap_or_default().trim();
            let size = u64::from_str_radix(size, 16)
                .map_err(|_| invalid("the answer has an invalid chunk"))?;
            if size == 0 {
                break;
            }
            self.skip(size)?;
            if !self.read_line(&mut { MAX_HEAD })?.is_empty() {
                return Err(invalid("the answer has an invalid chunk"));
            }
        }
        let mut left = MAX_HEAD;
        while !self.read_line(&mut left)?.is_empty() {}
        Ok(())
    }
}
