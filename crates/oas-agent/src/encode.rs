//! Writes messages as the module does, for tests and for `oas-eval feed`.
//!
//! Every function clears `out` first. A text longer than its length field allows is cut there. No
//! function checks the rest: a message over `oas_ipc::MAX_MESSAGE` does not fit into the ring, and
//! more than 10 headers in a packet are an error for `parse`.

use crate::{Counters, CppVerdict, Done, Start};

/// Clears `out` and writes the 6 bytes that every message begins with.
fn begin(kind: u16, session: u32, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&session.to_le_bytes());
}

fn text(text: &[u8], out: &mut Vec<u8>) {
    let len = u16::try_from(text.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend(text.iter().take(len.into()));
}

pub fn start(session: u32, start: &Start<'_>, out: &mut Vec<u8>) {
    begin(0, session, out);
    text(start.protocol, out);
    text(start.method, out);
    text(start.host, out);
    text(start.listening_ip, out);
    out.extend_from_slice(&start.listening_port.to_le_bytes());
    text(start.uri, out);
    text(start.client_ip, out);
    out.extend_from_slice(&start.client_port.to_le_bytes());
    text(start.parsed_host, out);
    text(start.parsed_uri, out);
    text(start.tag, out);
}

/// One packet. `first` is the number of its first header, modulo 256.
pub fn headers(session: u32, first: u8, last: bool, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
    begin(1, session, out);
    out.push(last.into());
    out.push(first);
    for (name, value) in headers {
        text(name, out);
        text(value, out);
    }
}

/// `part` is the number of the piece. Nobody reads it.
pub fn body(session: u32, last: bool, part: u8, data: &[u8], out: &mut Vec<u8>) {
    begin(2, session, out);
    out.push(last.into());
    out.push(part);
    out.extend_from_slice(data);
}

pub fn end(session: u32, out: &mut Vec<u8>) {
    begin(3, session, out);
}

/// `uuid` is cut after 64 bytes.
pub fn answer(
    session: u32,
    verdict: CppVerdict,
    wait_us: u32,
    at_ns: u64,
    uuid: &[u8],
    out: &mut Vec<u8>,
) {
    begin(0x8001, session, out);
    out.extend_from_slice(&(verdict as u16).to_le_bytes());
    out.extend_from_slice(&wait_us.to_le_bytes());
    out.extend_from_slice(&at_ns.to_le_bytes());
    let len = u8::try_from(uuid.len()).unwrap_or(u8::MAX).min(64);
    out.push(len);
    out.extend(uuid.iter().take(len.into()));
}

pub fn done(session: u32, done: &Done, out: &mut Vec<u8>) {
    begin(0x8002, session, out);
    let mut flags = 0;
    for (set, flag) in [
        (done.answered, 0x01),
        (done.lost, 0x02),
        (done.inspected, 0x04),
        (done.blocked_response, 0x08),
        (done.internal, 0x10),
        (done.waited, 0x20),
    ] {
        if set {
            flags |= flag;
        }
    }
    out.push(flags);
    out.extend_from_slice(&done.verdict.to_le_bytes());
    out.extend_from_slice(&done.status.to_le_bytes());
}

pub fn counters(counters: &Counters, out: &mut Vec<u8>) {
    begin(0x8003, 0, out);
    for number in [
        counters.sessions,
        counters.written,
        counters.unobserved,
        counters.dropped,
        counters.unsent,
        counters.transparent,
    ] {
        out.extend_from_slice(&number.to_le_bytes());
    }
}
