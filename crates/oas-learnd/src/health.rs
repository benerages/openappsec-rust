//! Answers whether the process is up and ready.
//!
//! This is a [`Role`](crate::http::Role) of its own with the ways below `/health`. The program always
//! adds it. [`ask`] is the other side, for the command `health`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime};

use crate::http::{ContentType, Method, Reply, ReplyBody, Request, Role, Route};
use crate::log::utc;

const LIVE: &str = "/health/live";
const READY: &str = "/health/ready";
/// The name of the route for other methods.
const OTHER: &str = "/health";

pub struct HealthRole {
    begin: Instant,
}

impl HealthRole {
    /// The time since this call is the `uptime`.
    #[must_use]
    #[allow(clippy::new_without_default)] // It reads the clock.
    pub fn new() -> Self {
        Self {
            begin: Instant::now(),
        }
    }
}

fn known(request: &Request<'_>) -> Option<&'static str> {
    let path = request.target.split(|byte| *byte == b'?').next()?;
    [LIVE, READY]
        .into_iter()
        .find(|name| name.as_bytes() == path)
}

fn route(name: &'static str) -> Route {
    Route {
        name,
        limit: 1 << 20,
        time: Duration::from_secs(15),
    }
}

impl Role for HealthRole {
    fn route(&self, request: &Request<'_>) -> Option<Route> {
        if request.method != Method::Get {
            return None;
        }
        known(request).map(route)
    }

    fn rest(&self, request: &Request<'_>) -> Option<Route> {
        known(request).map(|_| route(OTHER))
    }

    fn answer(&self, route: Route, _request: &Request<'_>, _body: &mut dyn Read) -> Reply {
        let now = SystemTime::now();
        let body = match route.name {
            LIVE => live(now),
            READY => ready(now, self.begin.elapsed()),
            _ => {
                return Reply {
                    status: 405,
                    content_type: ContentType::None,
                    body: ReplyBody::Empty,
                };
            }
        };
        Reply {
            status: 200,
            content_type: ContentType::Json,
            body: ReplyBody::Bytes(body.into_bytes()),
        }
    }

    fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
        Reply {
            status: 503,
            content_type: ContentType::None,
            body: ReplyBody::Empty,
        }
    }
}

/// The body of `/health/live`.
#[must_use]
pub fn live(now: SystemTime) -> String {
    format!(r#"{{"up":true,"timestamp":"{}"}}"#, timestamp(now))
}

/// The body of `/health/ready`.
#[must_use]
pub fn ready(now: SystemTime, uptime: Duration) -> String {
    format!(
        r#"{{"ready":true,"uptime":"{}","checkResults":{{}},"timestamp":"{}"}}"#,
        go_duration(uptime),
        timestamp(now)
    )
}

/// RFC 3339 with up to nine digits after the point.
fn timestamp(now: SystemTime) -> String {
    let time = utc(now);
    format!("{time}{}Z", fraction(u128::from(time.nanos), 9))
}

/// A duration as Go writes it.
fn go_duration(time: Duration) -> String {
    let nanos = time.as_nanos();
    match nanos {
        0 => "0s".to_owned(),
        1..1_000 => format!("{nanos}ns"),
        1_000..1_000_000 => {
            format!("{}{}\u{b5}s", nanos / 1_000, fraction(nanos % 1_000, 3))
        }
        1_000_000..1_000_000_000 => {
            let rest = fraction(nanos % 1_000_000, 6);
            format!("{}{rest}ms", nanos / 1_000_000)
        }
        _ => {
            let all = time.as_secs();
            let seconds = format!(
                "{}{}s",
                all % 60,
                fraction(u128::from(time.subsec_nanos()), 9)
            );
            match (all / 3600, all / 60 % 60) {
                (0, 0) => seconds,
                (0, minutes) => format!("{minutes}m{seconds}"),
                (hours, minutes) => format!("{hours}h{minutes}m{seconds}"),
            }
        }
    }
}

/// The point and the digits after it, without zeros at the end. Nothing for 0.
fn fraction(value: u128, digits: usize) -> String {
    if value == 0 {
        return String::new();
    }
    let text = format!(".{value:0digits$}");
    text.trim_end_matches('0').to_owned()
}

/// The largest answer that [`ask`] reads.
const ANSWER_BYTES: usize = 64 << 10;

/// Whether the process that serves `port` on this machine answers `GET /health/ready` with 200. The
/// whole answer has to be there within `time`.
#[must_use]
pub fn ask(port: u16, time: Duration) -> bool {
    let begin = Instant::now();
    // `None` when the time is over, as a time limit of 0 would be an error or no limit.
    let left = || {
        time.checked_sub(begin.elapsed())
            .filter(|left| !left.is_zero())
    };
    let answer = || -> Option<bool> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&address, left()?).ok()?;
        stream.set_write_timeout(Some(left()?)).ok()?;
        stream
            .write_all(
                b"GET /health/ready HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .ok()?;
        let mut answer = Vec::new();
        let mut part = [0; 4096];
        while answer.len() < ANSWER_BYTES {
            stream.set_read_timeout(Some(left()?)).ok()?;
            let length = stream.read(&mut part).ok()?;
            if length == 0 {
                return None;
            }
            answer.extend_from_slice(part.get(..length)?);
            if let Some(status) = whole_answer(&answer)? {
                return Some(status == 200);
            }
        }
        None
    };
    answer().unwrap_or(false)
}

/// The status if the whole answer is there, `Some(None)` if a part is missing, and `None` if it is no
/// answer with a length.
fn whole_answer(bytes: &[u8]) -> Option<Option<u16>> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut answer = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(head) = answer.parse(bytes).ok()? else {
        return Some(None);
    };
    let length: usize = answer
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("Content-Length"))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .and_then(|value| value.parse().ok())?;
    let body = bytes.len().saturating_sub(head);
    Some(answer.code.filter(|_| body >= length))
}
