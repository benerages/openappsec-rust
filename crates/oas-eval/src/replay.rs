//! Sends every case and collects the verdicts.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::corpus::{Case, CorpusError};
use crate::http::Client;
pub use crate::http::Target;
use crate::report::{Outcome, Report, Tally};

/// After this many errors in a row the target counts as gone.
const MAX_ERRORS_IN_A_ROW: u32 = 20;
const MAX_MESSAGES: usize = 20;
/// Answers of a server that cannot parse the request or finds it too large.
const REJECTED: [u16; 3] = [400, 413, 414];
/// The client owns the connection and the framing, so that a case cannot reach into the next one.
const OWN_HEADERS: [&str; 3] = ["content-length", "transfer-encoding", "connection"];

pub struct Options {
    pub target: Target,
    pub connections: NonZeroUsize,
    pub block_status: u16,
    /// Carries the address of the site, see `source_address` and `is_source_header`.
    pub source_header: Option<String>,
}

pub struct Run {
    pub report: Report,
    /// How often each status was the answer.
    pub statuses: BTreeMap<u16, u64>,
    /// The first errors of single cases.
    pub messages: Vec<String>,
    /// Why the run ended before the last case.
    pub stopped: Option<Stop>,
}

#[derive(Debug)]
pub enum Stop {
    Cases(CorpusError),
    ErrorsInARow(u32),
    Thread(io::Error),
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cases(error) => write!(f, "cannot read the cases: {error}"),
            Self::ErrorsInARow(count) => write!(f, "{count} errors in a row"),
            Self::Thread(error) => write!(f, "a thread failed: {error}"),
        }
    }
}

/// The address a site always has, in 100.64.0.0/10.
///
/// It must not change, or reports can no longer be compared.
pub fn source_address(site: &str) -> Ipv4Addr {
    // FNV-1a
    let hash = site.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    // Without the first and the last address of the range.
    let host = (hash % 0x3f_fffe).saturating_add(1);
    let base = Ipv4Addr::new(100, 64, 0, 0).to_bits();
    Ipv4Addr::from_bits(base | u32::try_from(host).unwrap_or(1))
}

/// Whether requests can carry the address of the site in a header with this name.
pub fn is_source_header(name: &str) -> bool {
    let is_token = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    let mut reserved = OWN_HEADERS.into_iter().chain(["host"]);
    !name.is_empty()
        && name.bytes().all(is_token)
        && !reserved.any(|other| name.eq_ignore_ascii_case(other))
}

/// Builds the request, or says why the case cannot be exactly one request.
fn build_request(case: &Case, options: &Options) -> Result<Vec<u8>, &'static str> {
    let has_line_end = |bytes: &[u8]| bytes.iter().any(|byte| matches!(byte, b'\r' | b'\n'));
    if case.method.is_empty() || has_line_end(case.method.as_bytes()) || has_line_end(&case.uri) {
        return Err("the method or the URI does not fit in a request line");
    }
    let mut request = Vec::new();
    for part in [case.method.as_bytes(), b" ", &case.uri, b" HTTP/1.1\r\n"] {
        request.extend_from_slice(part);
    }
    let mut add = |name: &[u8], value: &[u8]| {
        for part in [name, b": ", value, b"\r\n"] {
            request.extend_from_slice(part);
        }
    };

    let is = |name: &[u8], other: &str| name.trim_ascii().eq_ignore_ascii_case(other.as_bytes());
    if !case.headers.iter().any(|(name, _)| is(name, "host")) {
        add(b"Host", options.target.authority.as_bytes());
    }
    let mut has_length =
        !case.body.is_empty() || ["POST", "PUT", "PATCH"].contains(&case.method.as_str());
    for (name, value) in &case.headers {
        if name.is_empty() || name.contains(&b':') || has_line_end(name) || has_line_end(value) {
            return Err("a header does not fit in one line");
        }
        has_length |= is(name, "content-length");
        let own = OWN_HEADERS
            .into_iter()
            .chain(options.source_header.as_deref())
            .any(|own| is(name, own));
        if !own {
            add(name, value);
        }
    }
    if let Some(name) = &options.source_header
        && !case.site.is_empty()
    {
        add(
            name.as_bytes(),
            source_address(&case.site).to_string().as_bytes(),
        );
    }
    if has_length {
        add(b"Content-Length", case.body.len().to_string().as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(&case.body);
    Ok(request)
}

struct State<I> {
    cases: I,
    tally: Tally,
    statuses: BTreeMap<u16, u64>,
    messages: Vec<String>,
    errors_in_a_row: u32,
    stopped: Option<Stop>,
}

impl<I: Iterator<Item = Result<Case, CorpusError>>> State<I> {
    fn next_case(&mut self) -> Option<Case> {
        if self.stopped.is_some() {
            return None;
        }
        match self.cases.next()? {
            Ok(case) => Some(case),
            Err(error) => {
                self.stopped = Some(Stop::Cases(error));
                None
            }
        }
    }

    fn error(&mut self, case: &Case, message: &str) {
        self.tally.record(&case.class, Outcome::Error);
        if self.messages.len() < MAX_MESSAGES {
            self.messages.push(format!("case {}: {message}", case.id));
        }
    }

    /// An error that may mean that the target is gone.
    fn target_error(&mut self, case: &Case, message: &str) {
        self.error(case, message);
        self.errors_in_a_row = self.errors_in_a_row.saturating_add(1);
        if self.errors_in_a_row >= MAX_ERRORS_IN_A_ROW && self.stopped.is_none() {
            self.stopped = Some(Stop::ErrorsInARow(self.errors_in_a_row));
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn work<I: Iterator<Item = Result<Case, CorpusError>>>(state: &Mutex<State<I>>, options: &Options) {
    let mut client = Client::new(&options.target);
    loop {
        let Some(case) = lock(state).next_case() else {
            return;
        };
        let request = match build_request(&case, options) {
            Ok(request) => request,
            Err(message) => {
                lock(state).error(&case, message);
                continue;
            }
        };
        let result = client.send(&request, case.method == "HEAD");
        let mut state = lock(state);
        let answer = match result {
            Ok(answer) => answer,
            Err(error) => {
                state.target_error(&case, &error.to_string());
                continue;
            }
        };
        let count = state.statuses.entry(answer.status).or_default();
        *count = count.saturating_add(1);
        if answer.status == options.block_status {
            state.errors_in_a_row = 0;
            state
                .tally
                .record(&case.class, Outcome::Blocked(answer.time));
        } else if answer.status >= 500 {
            state.target_error(&case, &format!("the server answered {}", answer.status));
        } else if REJECTED.contains(&answer.status) {
            state.errors_in_a_row = 0;
            state.tally.record(&case.class, Outcome::Rejected);
        } else {
            state.errors_in_a_row = 0;
            state
                .tally
                .record(&case.class, Outcome::Passed(answer.time));
        }
    }
}

/// Sends the cases in their order over a fixed number of connections.
pub fn replay(
    cases: impl Iterator<Item = Result<Case, CorpusError>> + Send,
    options: &Options,
) -> Run {
    let state = Mutex::new(State {
        cases,
        tally: Tally::default(),
        statuses: BTreeMap::new(),
        messages: Vec::new(),
        errors_in_a_row: 0,
        stopped: None,
    });
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..options.connections.get() {
            match thread::Builder::new().spawn_scoped(scope, || work(&state, options)) {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    lock(&state).stopped = Some(Stop::Thread(error));
                    break;
                }
            }
        }
        for worker in workers {
            if worker.join().is_err() {
                lock(&state).stopped = Some(Stop::Thread(io::Error::other("panic")));
            }
        }
    });
    let state = state.into_inner().unwrap_or_else(PoisonError::into_inner);
    Run {
        report: state.tally.finish(state.stopped.is_none()),
        statuses: state.statuses,
        messages: state.messages,
        stopped: state.stopped,
    }
}
