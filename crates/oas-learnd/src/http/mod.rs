//! A small server and client for HTTP/1.1.
//!
//! The target of a request stays as its bytes came, because the agents do not encode paths.

pub mod client;
pub mod read;
pub mod write;

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

pub struct Request<'a> {
    pub method: Method,
    pub target: &'a [u8],
    pub headers: Headers<'a>,
    /// The identifier of the request for the log.
    pub trace: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
    Post,
    Other,
}

#[derive(Clone, Copy)]
pub struct Headers<'a>(pub &'a [httparse::Header<'a>]);

impl<'a> Headers<'a> {
    /// The first header with this name in any case.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.0
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }
}

pub struct Reply {
    pub status: u16,
    pub content_type: ContentType,
    pub body: ReplyBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// The answer has no such header.
    None,
    Json,
    Text,
    Xml,
    Csv,
    Bytes,
}

/// Every answer has `Content-Length`, also an empty one.
pub enum ReplyBody {
    Empty,
    Bytes(Vec<u8>),
    File { file: File, length: u64 },
}

/// A way that a role knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub name: &'static str,
    /// The largest body in bytes.
    pub limit: u64,
    /// How long the answer can take.
    pub time: Duration,
    /// The status after that time.
    pub late: u16,
}

pub trait Role: Send + Sync {
    /// `None` if the request is not for this role.
    fn route(&self, request: &Request<'_>) -> Option<Route>;

    /// Blocks until the work is done. A `body` over the limit of the route ends with an error.
    fn answer(&self, route: Route, request: &Request<'_>, body: &mut dyn Read) -> Reply;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpLimits {
    pub head_bytes: usize,
    pub headers: usize,
    pub connections: usize,
    /// How long a head can take.
    pub head_time: Duration,
    /// How long a connection can wait for the next request.
    pub idle_time: Duration,
}

impl HttpLimits {
    pub const DEFAULT: Self = Self {
        head_bytes: 64 << 10,
        headers: 64,
        connections: 256,
        head_time: Duration::from_secs(10),
        idle_time: Duration::from_secs(60),
    };
}

// Stub: learnd 09
/// Serves until `stop` gets `true`, and then finishes the requests that are running. The first role
/// that has a route for a request answers it.
///
/// # Errors
///
/// The error of a listener.
pub async fn serve(
    _listeners: Vec<TcpListener>,
    _roles: Arc<[Arc<dyn Role>]>,
    _limits: HttpLimits,
    _stop: watch::Receiver<bool>,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
