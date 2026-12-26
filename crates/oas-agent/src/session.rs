//! Judges the requests of one connection and compares the verdicts.
//!
//! The steps and all limits are in `docs/behaviour/observer.md`. There is no clock here: the time
//! always comes from the caller. It is the value of `CLOCK_MONOTONIC`, because `Message::Answer` has
//! one too.

use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use oas_decode::Location;
use oas_engine::{Engine, Gap, Rules, Verdict};
use oas_learn::CommitMode;

use crate::{Class, Counters, CppVerdict, Message};

/// The bytes that the open sessions of all connections can hold together.
#[derive(Debug)]
pub struct SharedBytes {
    #[expect(dead_code)] // Stub: task 10
    left: AtomicU64,
}

impl SharedBytes {
    pub fn new(bytes: u64) -> Self {
        Self {
            left: AtomicU64::new(bytes),
        }
    }

    /// Takes all of `bytes` or nothing. `false` if so many are not left.
    // Stub: task 10
    #[must_use]
    pub fn take(&self, _bytes: u64) -> bool {
        false
    }

    /// Gives back what was taken before.
    // Stub: task 10
    pub fn give(&self, _bytes: u64) {}
}

/// The limits of one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimits {
    /// Sessions that are open at the same time.
    pub open: usize,
    /// Entries of each map of the learned state.
    pub state_entries: usize,
    /// Bytes of URI and headers.
    pub head_bytes: u64,
    pub headers: usize,
    /// How long a session can be open.
    pub age: Duration,
    /// How long `Done` can take after the final answer.
    pub grace: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            open: 1024,
            state_entries: 8000,
            head_bytes: (1024 + 64) * 1024,
            headers: 16_384,
            age: Duration::from_secs(60),
            grace: Duration::from_secs(2),
        }
    }
}

/// How the messages of a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// `Done` came after the end of the request.
    Complete,
    /// `Done` came without the end of the request, for example because it was blocked before.
    Cut,
    /// Without `Done`: the connection was closed, or another session with the same number began.
    Aborted,
    /// Without `Done`, which did not come in time.
    Expired,
}

/// A session that is over.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub session: u32,
    /// Empty if there was no `Start`.
    pub client_ip: Vec<u8>,
    pub client_port: u16,
    /// Only if digests are wanted and the end of the request came.
    pub digest: Option<[u8; 16]>,
    /// Bytes of the body that came, also those that nobody examined.
    pub body_bytes: u64,
    pub end: End,
    /// The final answer, or else the last one.
    pub cpp: Option<CppVerdict>,
    /// The sum over all answers, at most `u32::MAX`.
    pub wait_us: u32,
    pub uuid: Vec<u8>,
    /// This one and the next two come from `Done`.
    pub status: Option<u16>,
    pub internal: bool,
    pub blocked_response: bool,
    /// The time from the final answer of the C++ agent until Rust has read it.
    pub ring_us: Option<u32>,
    /// The verdict after the headers. `None` if Rust gave the session up before or after it.
    pub head: Option<Verdict>,
    /// The verdict at the end. `None` also if Rust blocks after the headers or the end did not come.
    pub last: Option<Verdict>,
    /// The score of the best finding, before the state of the asset has an influence. 0 without one.
    /// It is the finding of the last verdict, as are the next three.
    pub raw_score: f64,
    /// Where the best finding is.
    pub location: Option<Location>,
    /// Names from the model.
    pub attack_types: BTreeSet<String>,
    pub gaps: Vec<Gap>,
    pub class: Class,
}

/// The open sessions of one connection, with a learned state of their own.
pub struct Sessions<'a> {
    // Stub: task 10
    engine: PhantomData<&'a Engine<'a>>,
}

impl<'a> Sessions<'a> {
    /// `digest`: whether `Seen::digest` is wanted.
    // Stub: task 10
    pub fn new(
        _engine: &'a Engine<'a>,
        _rules: Rules,
        _commit: CommitMode,
        _limits: SessionLimits,
        _bytes: &'a SharedBytes,
        _digest: bool,
    ) -> Self {
        Self {
            engine: PhantomData,
        }
    }

    /// Takes the next message. `out` gets every session that is over because of it.
    // Stub: task 10
    pub fn take(&mut self, _now: Duration, _message: &Message<'_>, _out: &mut Vec<Seen>) {}

    /// Ends the sessions that took too long. Call it only when the ring was read to its end, so that
    /// a pause of this process does not count as their age.
    // Stub: task 10
    pub fn expire(&mut self, _now: Duration, _out: &mut Vec<Seen>) {}

    /// Ends all sessions. Call it when the connection is gone and the ring was read to its end.
    // Stub: task 10
    pub fn close(&mut self, _out: &mut Vec<Seen>) {}

    /// The last counters of the module.
    // Stub: task 10
    pub fn counters(&self) -> Option<Counters> {
        None
    }

    /// How many messages named a session that was not open, without a `Seen` for them.
    // Stub: task 10
    pub fn ignored(&self) -> u64 {
        0
    }

    /// How many sessions are open.
    // Stub: task 10
    pub fn open(&self) -> usize {
        0
    }
}
