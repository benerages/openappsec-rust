//! Writes answers, always with their length.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use super::ContentType;
use crate::log::{Level, utc, write};

/// What the header `Connection` of an answer says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connection {
    /// The answer has no such header.
    None,
    Close,
    /// A client with HTTP/1.0 has asked for it.
    KeepAlive,
}

/// The head of an answer, with the empty line at its end.
#[must_use]
pub fn head(
    status: u16,
    content_type: ContentType,
    length: u64,
    connection: Connection,
    now: SystemTime,
) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    let mut add = |name: &str, value: &str| {
        for part in [name, ": ", value, "\r\n"] {
            head.push_str(part);
        }
    };
    match content_type {
        ContentType::None => {}
        ContentType::Json => add("Content-Type", "application/json; charset=UTF-8"),
        ContentType::Text => add("Content-Type", "text/plain; charset=utf-8"),
        ContentType::Csv => add("Content-Type", "text/csv"),
    }
    add("Date", &date(now));
    add("Content-Length", &length.to_string());
    match connection {
        Connection::None => {}
        Connection::Close => add("Connection", "close"),
        Connection::KeepAlive => add("Connection", "keep-alive"),
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// Puts one more header in front of the empty line of `head`.
pub(super) fn add_nosniff(head: &mut Vec<u8>) {
    head.truncate(head.len().saturating_sub(2));
    head.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n\r\n");
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Request Entity Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        // It can be empty, and nobody reads it.
        _ => "",
    }
}

/// The time as the header `Date` has it: `Fri, 02 Jan 2026 03:04:05 GMT`.
#[must_use]
pub fn date(now: SystemTime) -> String {
    let time = utc(now);
    let days = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 86_400;
    // The first day of 1970 was a Thursday.
    let day = match days % 7 {
        0 => "Thu",
        1 => "Fri",
        2 => "Sat",
        3 => "Sun",
        4 => "Mon",
        5 => "Tue",
        _ => "Wed",
    };
    let month = match time.month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };
    format!(
        "{day}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        time.day, time.year, time.hour, time.minute, time.second
    )
}

/// The largest part of a file that is in memory.
const PART: u64 = 64 << 10;

/// Sends all of `bytes`. Each part of them has the time `idle`.
///
/// # Errors
///
/// If the connection is broken, or nothing could be sent for the time `idle`.
pub(super) async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    mut bytes: &[u8],
    idle: Duration,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = timeout(idle, stream.write(bytes)).await??;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = bytes.get(count..).unwrap_or_default();
    }
    timeout(idle, stream.flush()).await?
}

/// Sends `head` and then `length` bytes of `file`. They are read on threads for blocking work.
///
/// # Errors
///
/// As for [`send`], and if the file cannot be read or has fewer bytes.
pub(super) async fn send_file(
    stream: &mut (impl AsyncWrite + Unpin),
    mut head: Vec<u8>,
    mut file: File,
    length: u64,
    idle: Duration,
) -> io::Result<()> {
    let mut left = length;
    while left > 0 {
        let size = left.min(PART);
        let read = move || {
            let result = (&mut file).take(size).read_to_end(&mut head);
            (file, head, result)
        };
        let result;
        (file, head, result) = tokio::task::spawn_blocking(read)
            .await
            .map_err(io::Error::other)?;
        let count = match result {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            result => result,
        }
        .inspect_err(|error| {
            let kind = error.kind();
            write(
                Level::Error,
                format_args!("a file for an answer cannot be read: {kind}"),
            );
        })?;
        left = left.saturating_sub(count as u64);
        send(stream, &head, idle).await?;
        head.clear();
    }
    send(stream, &head, idle).await
}
