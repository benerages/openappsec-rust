//! Writes messages as the module does, for tests and for `oas-eval feed`.
//!
//! Every function clears `out` first. A text longer than its length field allows is cut there. No
//! function checks the rest: a message over `oas_ipc::MAX_MESSAGE` does not fit into the ring, and
//! more than 10 headers in a packet are an error for `parse`.

use crate::{Counters, CppVerdict, Done, Start};

// Stub: task 09. Until then a message is empty, and the ring refuses it.

pub fn start(_session: u32, _start: &Start<'_>, out: &mut Vec<u8>) {
    out.clear();
}

/// One packet. `first` is the number of its first header, modulo 256.
pub fn headers(
    _session: u32,
    _first: u8,
    _last: bool,
    _headers: &[(&[u8], &[u8])],
    out: &mut Vec<u8>,
) {
    out.clear();
}

/// `part` is the number of the piece. Nobody reads it.
pub fn body(_session: u32, _last: bool, _part: u8, _data: &[u8], out: &mut Vec<u8>) {
    out.clear();
}

pub fn end(_session: u32, out: &mut Vec<u8>) {
    out.clear();
}

/// `uuid` is cut after 64 bytes.
pub fn answer(
    _session: u32,
    _verdict: CppVerdict,
    _wait_us: u32,
    _at_ns: u64,
    _uuid: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
}

pub fn done(_session: u32, _done: &Done, out: &mut Vec<u8>) {
    out.clear();
}

pub fn counters(_counters: &Counters, out: &mut Vec<u8>) {
    out.clear();
}
