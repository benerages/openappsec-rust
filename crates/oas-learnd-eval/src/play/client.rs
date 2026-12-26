//! A client for HTTP/1.1 that sends requests like the agent: one connection that stays open, headers
//! sorted by name, and paths as they are.

use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The longest head of an answer.
const HEAD_BYTES: u64 = 64 << 10;
/// The longest body of an answer.
const BODY_BYTES: u64 = 256 << 20;
const CONNECT: Duration = Duration::from_secs(10);
/// The longest time without data.
const SILENCE: Duration = Duration::from_secs(120);

/// Where a service listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// As it is in the header `Host`.
    host: String,
    /// The same with the port.
    socket: String,
}

/// The text is no address such as `http://127.0.0.1:8080`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressError;

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an address such as http://127.0.0.1:8080 is needed, without a path")
    }
}

impl Error for AddressError {}

impl Address {
    /// Reads `http://host`, `http://host:port` or `http://[address]:port`, with or without `/` at the end.
    ///
    /// # Errors
    ///
    /// [`AddressError`] for anything else.
    pub fn parse(url: &str) -> Result<Self, AddressError> {
        let host = url.strip_prefix("http://").ok_or(AddressError)?;
        let host = host.strip_suffix('/').unwrap_or(host);
        let allowed = |c: char| c.is_ascii_alphanumeric() || "-._:[]".contains(c);
        if host.is_empty() || !host.chars().all(allowed) {
            return Err(AddressError);
        }
        let after_brackets = host.rsplit_once(']').map_or(host, |(_, rest)| rest);
        let socket = match after_brackets.rsplit_once(':') {
            Some((_, port)) => {
                port.parse::<u16>().map_err(|_| AddressError)?;
                host.to_owned()
            }
            None => format!("{host}:80"),
        };
        Ok(Self {
            host: host.to_owned(),
            socket,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// Path and query, as they are sent.
    pub target: &'a str,
    pub tenant: &'a str,
    pub body: &'a [u8],
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// What stopped a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    Io(io::ErrorKind),
    /// The answer is no answer of HTTP/1.1 with a known length.
    Answer,
    /// The answer is over a limit.
    Limit,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "the connection failed: {kind}"),
            Self::Answer => f.write_str("the answer has another form than HTTP/1.1"),
            Self::Limit => f.write_str("the answer is over a limit"),
        }
    }
}

impl Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// One connection to a service, opened when it is needed.
pub struct Client {
    address: Address,
    open: Option<BufReader<TcpStream>>,
}

impl Client {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            open: None,
        }
    }

    fn connect(&self) -> io::Result<BufReader<TcpStream>> {
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for address in self.address.socket.to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    stream.set_read_timeout(Some(SILENCE))?;
                    stream.set_write_timeout(Some(SILENCE))?;
                    return Ok(BufReader::with_capacity(64 << 10, stream));
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Sends a request and reads the answer. If a connection that was used before does not work any
    /// more, the request is sent once more on a new one.
    ///
    /// # Errors
    ///
    /// What stopped the request. The next one uses a new connection.
    pub fn send(&mut self, request: &Request<'_>) -> Result<Response, ClientError> {
        if let Some(stream) = self.open.take() {
            match self.exchange(stream, request) {
                Err(ClientError::Io(kind)) if is_closed(kind) => {}
                result => return result,
            }
        }
        let stream = self.connect()?;
        self.exchange(stream, request)
    }

    fn exchange(
        &mut self,
        mut stream: BufReader<TcpStream>,
        request: &Request<'_>,
    ) -> Result<Response, ClientError> {
        let head = format!(
            "{} {} HTTP/1.1\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\
             Content-Length: {}\r\nContent-type: application/json\r\nHost: {}\r\nX-Tenant-Id: {}\r\n\r\n",
            request.method,
            request.target,
            request.body.len(),
            self.address.host,
            request.tenant
        );
        let out = stream.get_mut();
        if request.body.len() < 32 << 10 {
            out.write_all(&[head.as_bytes(), request.body].concat())?;
        } else {
            out.write_all(head.as_bytes())?;
            out.write_all(request.body)?;
        }
        let (response, stays) = read_response(&mut stream)?;
        if stays {
            self.open = Some(stream);
        }
        Ok(response)
    }
}

fn is_closed(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// The next line without its end. `left` counts the bytes that lines may still have.
fn read_line(from: &mut impl BufRead, left: &mut u64) -> Result<String, ClientError> {
    let mut line = Vec::new();
    from.take(*left).read_until(b'\n', &mut line)?;
    let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
    *left = left.saturating_sub(length);
    if line.pop() != Some(b'\n') {
        return Err(if *left == 0 {
            ClientError::Limit
        } else {
            ClientError::Io(io::ErrorKind::UnexpectedEof)
        });
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn read_bytes(from: &mut impl BufRead, length: u64, body: &mut Vec<u8>) -> Result<(), ClientError> {
    let before = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if before.saturating_add(length) > BODY_BYTES {
        return Err(ClientError::Limit);
    }
    let read = from.take(length).read_to_end(body)?;
    if u64::try_from(read).unwrap_or(u64::MAX) != length {
        return Err(ClientError::Io(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

fn read_chunks(from: &mut impl BufRead) -> Result<Vec<u8>, ClientError> {
    let mut body = Vec::new();
    let mut left = HEAD_BYTES.saturating_add(BODY_BYTES);
    loop {
        let line = read_line(from, &mut left)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ClientError::Answer);
        }
        let size = u64::from_str_radix(size, 16).map_err(|_| ClientError::Limit)?;
        if size == 0 {
            break;
        }
        read_bytes(from, size, &mut body)?;
        if !read_line(from, &mut left)?.is_empty() {
            return Err(ClientError::Answer);
        }
    }
    while !read_line(from, &mut left)?.is_empty() {} // trailers
    Ok(body)
}

/// Reads an answer. Also gives whether the connection can be used again.
fn read_response(from: &mut impl BufRead) -> Result<(Response, bool), ClientError> {
    let mut left = HEAD_BYTES;
    let mut line = read_line(from, &mut left)?;
    // the answer 100 is followed by the real one
    while line.starts_with("HTTP/1.1 100") {
        while !read_line(from, &mut left)?.is_empty() {}
        line = read_line(from, &mut left)?;
    }
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().filter(|status| status.len() == 3);
    let status = status.and_then(|status| status.parse::<u16>().ok());
    let (true, Some(status)) = (version.starts_with("HTTP/1."), status) else {
        return Err(ClientError::Answer);
    };
    let mut stays = version == "HTTP/1.1";
    let mut content_type = None;
    let mut length = None;
    let mut chunked = false;
    loop {
        let line = read_line(from, &mut left)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ClientError::Answer);
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-type" => content_type = Some(value.to_owned()),
            "content-length" => {
                length = Some(value.parse::<u64>().map_err(|_| ClientError::Answer)?);
            }
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "connection" => stays &= !value.eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    let mut body = Vec::new();
    if chunked {
        body = read_chunks(from)?;
    } else if let Some(length) = length {
        read_bytes(from, length, &mut body)?;
    } else if status != 204 && status != 304 {
        // errors of the frame of Go end with the connection
        if stays {
            return Err(ClientError::Answer);
        }
        let limit = BODY_BYTES.saturating_add(1);
        from.take(limit).read_to_end(&mut body)?;
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > BODY_BYTES {
            return Err(ClientError::Limit);
        }
    }
    let response = Response {
        status,
        content_type,
        body,
    };
    Ok((response, stays))
}
