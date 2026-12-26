//! Sends many requests and measures them.
//!
//! Each connection has a tenant and a thread of its own and sends one request at a time, like an agent.
//! All data is made from a seed before the clock starts.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde::Serialize;

use crate::play::{Address, Client, ClientError, Notice, Request, question, questions};
use crate::random::Random;

const SEED: u64 = 1;
const CONNECTIONS: u64 = 1024;
/// The size of a packed window of the shape `large`.
const LARGE: usize = 40 << 20;
/// The first window. Every further one is one later.
const FIRST_WINDOW: u64 = 20_000 * 12;
/// The time between two questions for a state, and the longest time to wait for it.
const PAUSE: Duration = Duration::from_millis(5);
const LEARNED: Duration = Duration::from_secs(180);
/// The largest state after unpacking.
const STATE_BYTES: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Small,
    Medium,
    Large,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// A new window, until the state has it.
    Window,
    Get,
    Put,
    /// Packages of 100 events.
    Events,
}

pub struct Options {
    pub shape: Shape,
    pub work: Work,
    pub connections: u64,
    pub time: Duration,
    pub address: Address,
}

#[derive(Debug)]
pub enum LoadError {
    /// The number of connections is not from 1 to 1024.
    Connections,
    /// No request was answered.
    Client(ClientError),
    /// A thread could not be started.
    Thread,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connections => write!(f, "--connections is a number from 1 to {CONNECTIONS}"),
            Self::Client(error) => error.fmt(f),
            Self::Thread => f.write_str("a thread could not be started"),
        }
    }
}

impl Error for LoadError {}

/// Counts times with an error below 2 percent, in a fixed amount of memory.
#[derive(Clone, Default)]
struct Times {
    /// The bits of the time, the first one and six more, and how often they occurred.
    buckets: BTreeMap<u64, u64>,
    count: u64,
    longest: u64,
}

impl Times {
    /// The largest number that has the same first seven bits.
    fn bucket(micros: u64) -> u64 {
        let bits = u64::BITS.saturating_sub(micros.leading_zeros());
        let low = (1_u64 << bits.saturating_sub(7)).saturating_sub(1);
        micros | low
    }

    fn add(&mut self, time: Duration) {
        let micros = u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
        let count = self.buckets.entry(Self::bucket(micros)).or_default();
        *count = count.saturating_add(1);
        self.count = self.count.saturating_add(1);
        self.longest = self.longest.max(micros);
    }

    fn join(&mut self, other: &Self) {
        for (bucket, more) in &other.buckets {
            let count = self.buckets.entry(*bucket).or_default();
            *count = count.saturating_add(*more);
        }
        self.count = self.count.saturating_add(other.count);
        self.longest = self.longest.max(other.longest);
    }

    /// The time that `percent` of 100 do not exceed.
    fn percentile(&self, percent: u64) -> u64 {
        let wanted = self.count.saturating_mul(percent).div_ceil(100);
        let mut seen: u64 = 0;
        for (bucket, count) in &self.buckets {
            seen = seen.saturating_add(*count);
            if seen >= wanted {
                return self.longest.min(*bucket);
            }
        }
        self.longest
    }
}

/// What was sent and how long it took.
#[derive(Clone, Default)]
pub struct Report {
    /// The times are those of whole windows.
    of_windows: bool,
    requests: u64,
    answers: BTreeMap<u16, u64>,
    failed: u64,
    bytes: u64,
    windows: u64,
    not_learned: u64,
    times: Times,
    elapsed: Duration,
    last_error: Option<ClientError>,
}

/// The report as JSON.
#[derive(Serialize)]
struct Lines<'a> {
    /// What the times belong to.
    measured: &'static str,
    requests: u64,
    /// Number of answers by their status.
    answers: &'a BTreeMap<u16, u64>,
    /// Requests without an answer.
    failed: u64,
    /// Bodies in both directions.
    bytes: u64,
    /// Windows that a state has, and those that it did not have in time.
    windows: u64,
    not_learned: u64,
    p50_us: u64,
    p99_us: u64,
    longest_us: u64,
    elapsed_us: u64,
}

impl Report {
    /// One JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        let lines = Lines {
            measured: if self.of_windows {
                "windows"
            } else {
                "requests"
            },
            requests: self.requests,
            answers: &self.answers,
            failed: self.failed,
            bytes: self.bytes,
            windows: self.windows,
            not_learned: self.not_learned,
            p50_us: self.times.percentile(50),
            p99_us: self.times.percentile(99),
            longest_us: self.times.longest,
            elapsed_us: u64::try_from(self.elapsed.as_micros()).unwrap_or(u64::MAX),
        };
        // numbers and fixed names can always be written
        serde_json::to_string(&lines).unwrap_or_default()
    }

    fn join(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.failed = self.failed.saturating_add(other.failed);
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.windows = self.windows.saturating_add(other.windows);
        self.not_learned = self.not_learned.saturating_add(other.not_learned);
        self.last_error = self.last_error.or(other.last_error);
        self.times.join(&other.times);
        for (status, more) in &other.answers {
            let count = self.answers.entry(*status).or_default();
            *count = count.saturating_add(*more);
        }
    }
}

/// Packs quickly, as the size does not matter much here.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::fast());
    // writing into memory does not fail
    let written = out.write_all(bytes).and_then(|()| out.finish());
    written.unwrap_or_default()
}

/// Bytes that cannot be packed.
fn noise(random: &mut Random, count: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(count.saturating_add(8));
    while bytes.len() < count {
        bytes.extend_from_slice(&random.number().to_le_bytes());
    }
    bytes.truncate(count);
    bytes
}

/// The file of a window with enough sources for each key.
fn window(random: &mut Random, shape: Shape) -> Vec<u8> {
    let sources = "[\"192.0.2.1\",\"192.0.2.2\",\"192.0.2.3\"]";
    let mut file = String::from("{\"window_logger\":[");
    let key = |file: &mut String, number: usize, name: &str| {
        let comma = if number > 0 { "," } else { "" };
        // writing into a text does not fail
        let _ = write!(
            file,
            "{comma}{{\"key\":\"url_param#{number}{name}\",\"value\":[{{\"key\":\"\",\"value\":{sources}}},\
             {{\"key\":\"x\",\"value\":{sources}}}]}}"
        );
    };
    match shape {
        Shape::Small | Shape::Medium => {
            let count = if shape == Shape::Small { 10 } else { 1000 };
            for number in 0..count {
                key(&mut file, number, "");
            }
            file.push_str("]}");
            file.into_bytes()
        }
        Shape::Large => {
            // two digits of a random name need one byte after packing, so the names decide the size
            let length: usize = 4096;
            let count = LARGE.checked_div(length / 2).unwrap_or(0);
            for number in 0..count {
                let mut name = String::with_capacity(length);
                for byte in noise(random, length / 2) {
                    let _ = write!(name, "{byte:02x}");
                }
                key(&mut file, number, &name);
            }
            file.push_str("]}");
            gzip(file.as_bytes())
        }
    }
}

/// A package of 100 events in the form of the agent.
fn events(random: &mut Random) -> Vec<u8> {
    let mut package = String::from("{\"logs\":[");
    for number in 1..=100 {
        if number > 1 {
            package.push(',');
        }
        let source = random.between(1, 254);
        let parameter = random.pick(&["q", "id", "name"]);
        let severity = random.pick(&["High", "Critical", "Medium"]);
        let _ = write!(
            package,
            "{{\"id\":{number},\"tenantId\":\"\",\"log\":{{\"eventTime\":\"2026-12-25T10:00:00.000\",\
             \"eventName\":\"Web Request\",\"eventSeverity\":\"{severity}\",\
             \"eventSource\":{{\"agentId\":\"agent-1\",\"assetId\":\"app.example.com/\"}},\
             \"eventData\":{{\"logIndex\":{number},\"assetName\":\"app\",\
             \"httpSourceId\":\"192.0.2.{source}\",\"matchedParameter\":\"{parameter}\"}}}}}}"
        );
    }
    package.push_str("]}");
    package.into_bytes()
}

fn body(options: &Options) -> Vec<u8> {
    let mut random = Random::new(SEED, 0);
    let bytes = match options.shape {
        Shape::Small => 1 << 10,
        Shape::Medium => 1 << 20,
        Shape::Large => LARGE,
    };
    match options.work {
        Work::Window => window(&mut random, options.shape),
        Work::Get | Work::Put => noise(&mut random, bytes),
        Work::Events => events(&mut random),
    }
}

/// The number after the name `last_window` at the end of a state. Go and Rust write it as the last field.
fn last_window(state: &[u8]) -> Option<u64> {
    let mut end = Vec::new();
    if state.starts_with(b"\x1f\x8b") {
        let mut from = MultiGzDecoder::new(state).take(STATE_BYTES);
        let mut part = vec![0; 64 << 10];
        loop {
            let count = from.read(&mut part).ok()?;
            if count == 0 {
                break;
            }
            end.extend_from_slice(part.get(..count)?);
            // only the last part matters
            end.drain(..end.len().saturating_sub(256));
        }
    } else {
        let from = state.len().saturating_sub(256);
        end.extend_from_slice(state.get(from..)?);
    }
    let end = String::from_utf8_lossy(&end);
    let (_, after) = end.rsplit_once("\"last_window\"")?;
    let digits = after.trim_start().strip_prefix(':')?.trim_start();
    let digits = digits.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

/// One connection with its own tenant.
struct Agent<'a> {
    client: Client,
    tenant: String,
    body: &'a [u8],
    report: Report,
}

impl Agent<'_> {
    /// Sends a request and counts it. Gives the answer and its time.
    fn send(
        &mut self,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Option<(u16, Vec<u8>, Duration)> {
        let request = Request {
            method,
            target,
            tenant: &self.tenant,
            body,
        };
        let begin = Instant::now();
        let result = self.client.send(&request);
        let time = begin.elapsed();
        let report = &mut self.report;
        report.requests = report.requests.saturating_add(1);
        match result {
            Ok(response) => {
                let count = report.answers.entry(response.status).or_default();
                *count = count.saturating_add(1);
                let bytes = body.len().saturating_add(response.body.len());
                let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
                report.bytes = report.bytes.saturating_add(bytes);
                Some((response.status, response.body, time))
            }
            Err(error) => {
                report.failed = report.failed.saturating_add(1);
                report.last_error = Some(error);
                thread::sleep(PAUSE); // a service that is gone gets no storm of requests
                None
            }
        }
    }

    fn one_request(&mut self, method: &str, target: &str, body: &[u8]) {
        if let Some((_, _, time)) = self.send(method, target, body) {
            self.report.times.add(time);
        }
    }

    /// Puts a file, reports its window and asks for the state until it has this window. The questions are
    /// those of the agent for one learner; it only asks more often.
    fn one_window(&mut self, number: u64, question: &[u8]) {
        let kind = "Indicators/Confidence";
        let window = format!("window_{}_{}", number / 12, number % 12);
        let base = format!("{}/A/{kind}", self.tenant);
        let begin = Instant::now();
        let file = format!("/api/{base}/{window}/agent-1/data.data0");
        let body = self.body;
        let mut good = matches!(self.send("PUT", &file, body), Some((200, _, _)));
        let notice = Notice {
            asset_id: "A",
            kind,
            window_id: &window,
        };
        if good {
            let answer = self.send("POST", "/api/sync", &notice.body());
            good = matches!(answer, Some((200, _, _)));
        }
        if !good {
            // nobody learns this window, so there is nothing to wait for
            self.report.not_learned = self.report.not_learned.saturating_add(1);
            thread::sleep(PAUSE);
            return;
        }
        let [mark, list, state] = questions(&base, "confidence.data");
        self.send("GET", &mark, question);
        while begin.elapsed() < LEARNED {
            self.send("GET", &list, &[]);
            if let Some((200, state, _)) = self.send("GET", &state, question)
                && last_window(&state).is_some_and(|last| last >= number)
            {
                self.report.times.add(begin.elapsed());
                self.report.windows = self.report.windows.saturating_add(1);
                return;
            }
            thread::sleep(PAUSE);
        }
        self.report.not_learned = self.report.not_learned.saturating_add(1);
    }
}

fn run(options: &Options, body: &[u8], number: u64) -> Report {
    let mut agent = Agent {
        client: Client::new(options.address.clone()),
        tenant: format!("T{number}"),
        body,
        report: Report::default(),
    };
    let file = format!("/api/{}/A/load/window_1_2/agent-1/data.data", agent.tenant);
    let question = question();
    if options.work == Work::Get {
        // the file has to be there. This request counts, but its time does not
        agent.send("PUT", &file, body);
    }
    let begin = Instant::now();
    let mut window = FIRST_WINDOW;
    while begin.elapsed() < options.time {
        match options.work {
            Work::Window => {
                agent.one_window(window, &question);
                window = window.saturating_add(1);
            }
            Work::Get => agent.one_request("GET", &file, &question),
            Work::Put => agent.one_request("PUT", &file, body),
            Work::Events => agent.one_request("POST", "/api/v1/agents/events/bulk", body),
        }
    }
    agent.report
}

/// Sends requests from all connections for some time.
///
/// # Errors
///
/// A wrong number of connections, or the last failure if no request was answered.
pub fn load(options: &Options) -> Result<Report, LoadError> {
    if !(1..=CONNECTIONS).contains(&options.connections) {
        return Err(LoadError::Connections);
    }
    let body = body(options);
    let begin = Instant::now();
    let reports: Result<Vec<Report>, LoadError> = thread::scope(|scope| {
        let mut threads = Vec::new();
        for number in 1..=options.connections {
            let body = &body;
            let thread =
                thread::Builder::new().spawn_scoped(scope, move || run(options, body, number));
            threads.push(thread.map_err(|_| LoadError::Thread)?);
        }
        let reports = threads.into_iter().map(|thread| thread.join());
        reports
            .map(|report| report.map_err(|_| LoadError::Thread))
            .collect()
    });
    let mut all = Report {
        of_windows: options.work == Work::Window,
        ..Report::default()
    };
    for report in reports? {
        all.join(&report);
    }
    all.elapsed = begin.elapsed();
    match all.last_error {
        Some(error) if all.answers.is_empty() => Err(LoadError::Client(error)),
        _ => Ok(all),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{LARGE, Shape, Times, gzip, last_window, window};
    use crate::random::Random;

    #[test]
    fn the_times_are_close_to_the_real_ones() {
        let mut times = Times::default();
        for micros in 1..=10_000 {
            times.add(Duration::from_micros(micros));
        }
        assert!((5000..=5100).contains(&times.percentile(50)));
        assert!((9900..=10_000).contains(&times.percentile(99)));
        assert_eq!(times.longest, 10_000);
        assert!(times.buckets.len() < 1000);
        assert_eq!(Times::default().percentile(50), 0);
    }

    #[test]
    fn the_last_window_is_found_in_both_encodings() {
        let state = format!(
            "{{\"a\":\"{}\",\n    \"last_window\": 240001\n}}",
            "x".repeat(100_000)
        );
        assert_eq!(last_window(state.as_bytes()), Some(240_001));
        assert_eq!(last_window(&gzip(state.as_bytes())), Some(240_001));
        assert_eq!(last_window(b"{\"last_window\":7}"), Some(7));
        assert_eq!(last_window(b"{}"), None);
        assert_eq!(last_window(b""), None);
    }

    #[test]
    fn the_windows_have_their_sizes() {
        let mut random = Random::new(1, 0);
        for (shape, keys) in [(Shape::Small, 10), (Shape::Medium, 1000)] {
            let file: serde_json::Value =
                serde_json::from_slice(&window(&mut random, shape)).unwrap();
            assert_eq!(file["window_logger"].as_array().unwrap().len(), keys);
        }
        let large = window(&mut random, Shape::Large).len();
        assert!((LARGE..LARGE / 100 * 115).contains(&large), "{large} bytes");
    }
}
