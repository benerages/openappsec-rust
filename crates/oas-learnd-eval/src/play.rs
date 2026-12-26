//! Plays steps against services and records the answers.
//!
//! `docs/learnd/behaviour/steps.md` has the requests, in "Playing the steps against services". The
//! services have one storage for all sequences, so the tenant `T` of sequence 17 is `T17` on the wire.
//! The record has `T` again.

mod client;

use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

pub use client::{Address, AddressError, ClientError};
pub(crate) use client::{Client, Request};

use crate::generate::{Action, LineError, Put, Step, Steps, Sync, Written, gzip};
use crate::tree;

/// The longest time to wait until the files stay as they are.
const SETTLED: Duration = Duration::from_secs(30);

/// The learners with the name of the file with their state.
const LEARNERS: [(&str, &str); 4] = [
    ("Indicators/Confidence", "confidence.data"),
    ("Indicators/Trust", "data.data"),
    ("Type/Confidence", "confidence.data"),
    ("Type/Trust", "data.data"),
];

pub struct Options {
    pub storage: Address,
    pub sync: Address,
    /// The directory of the storage. With it, the record has all files after each report.
    pub tree: Option<PathBuf>,
    /// The work of a report is done when the files have not changed for this time. Without a directory,
    /// `play` waits for this time after each report.
    pub settle: Duration,
}

#[derive(Debug)]
pub enum PlayError {
    Steps(LineError),
    /// Sequence and step that no agent could send.
    Step(u64, u64),
    /// Sequence and step whose request failed.
    Client(u64, u64, ClientError),
    /// The directory of the storage cannot be read.
    Tree(io::ErrorKind),
    /// The record cannot be written.
    Write(io::ErrorKind),
}

impl fmt::Display for PlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Steps(error) => error.fmt(f),
            Self::Step(id, step) => write!(f, "sequence {id} step {step} cannot be played"),
            Self::Client(id, step, error) => write!(f, "sequence {id} step {step}: {error}"),
            Self::Tree(kind) => write!(f, "the directory of the storage: {kind}"),
            Self::Write(kind) => write!(f, "the record: {kind}"),
        }
    }
}

impl Error for PlayError {}

/// Whether a text can be a part of the first line of a request.
fn is_one_line(text: &str) -> bool {
    !text.chars().any(|c| c.is_ascii_control())
}

fn can_be_played(step: &Step) -> bool {
    match &step.action {
        Action::Wait(_) | Action::Delete(_) | Action::Fault(_) => false,
        Action::Put(put) => is_one_line(&put.path),
        Action::Sync(sync) => is_one_line(&sync.tenant) && is_one_line(&sync.asset),
        _ => true,
    }
}

/// Reads all steps and looks whether they can be played, before the first request.
///
/// # Errors
///
/// The line that cannot be read, or the step that cannot be played.
pub fn check(steps: impl BufRead) -> Result<(), PlayError> {
    for sequence in Steps::new(steps) {
        for step in sequence.map_err(PlayError::Steps)? {
            if !can_be_played(&step) {
                return Err(PlayError::Step(step.id, step.step));
            }
        }
    }
    Ok(())
}

/// A line of the record.
#[derive(Serialize)]
struct Line<'a> {
    id: u64,
    step: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree: Option<&'a [Written]>,
}

/// The body of `POST /api/sync`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Notice<'a> {
    pub asset_id: &'a str,
    #[serde(rename = "type")]
    pub kind: &'a str,
    pub window_id: &'a str,
}

impl Notice<'_> {
    pub(crate) fn body(&self) -> Vec<u8> {
        // three texts can always be written
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// The small gzip file that the agent sends with a question for a file. It has no meaning.
pub(crate) fn question() -> Vec<u8> {
    gzip(b"{}")
}

/// What the agent asks for after a report: its own mark, which nobody writes, the list with the time of
/// the state, and the state. The base is `<tenant>/<asset>/<type>`.
pub(crate) fn questions(base: &str, file: &str) -> [String; 3] {
    [
        format!("/api/{base}/internal/lastModified.data"),
        format!("/api/?list-type=2&prefix={base}/remote"),
        format!("/api/{base}/remote/{file}"),
    ]
}

/// The first part of a path or a prefix with another name.
fn with_tenant(path: &str, tenant: &str) -> String {
    match path.split_once('/') {
        Some((_, rest)) => format!("{tenant}/{rest}"),
        None => tenant.to_owned(),
    }
}

struct Player<'a> {
    options: &'a Options,
    storage: Client,
    /// `None` if it is the same service.
    sync: Option<Client>,
    question: Vec<u8>,
    out: &'a mut dyn Write,
}

/// One request, with the names on the wire and in the record.
struct Sending<'a> {
    method: &'a str,
    target: String,
    recorded: String,
    /// The tenant on the wire and in the steps.
    tenant: (&'a str, &'a str),
    body: &'a [u8],
}

impl Player<'_> {
    fn write(&mut self, line: &Line<'_>) -> Result<(), PlayError> {
        let written = serde_json::to_writer(&mut *self.out, line).map_err(io::Error::from);
        let written = written.and_then(|()| self.out.write_all(b"\n"));
        written.map_err(|error| PlayError::Write(error.kind()))
    }

    fn send(&mut self, step: &Step, sending: &Sending<'_>, to_sync: bool) -> Result<(), PlayError> {
        let client = match &mut self.sync {
            Some(sync) if to_sync => sync,
            _ => &mut self.storage,
        };
        let request = Request {
            method: sending.method,
            target: &sending.target,
            tenant: sending.tenant.0,
            body: sending.body,
        };
        let response = client.send(&request);
        let response = response.map_err(|error| PlayError::Client(step.id, step.step, error))?;
        let (body, base64) = match String::from_utf8(response.body) {
            Ok(text) => {
                let (wire, own) = sending.tenant;
                let text = text.replace(&format!("<Key>{wire}/"), &format!("<Key>{own}/"));
                (Some(text), None)
            }
            Err(error) => (None, Some(STANDARD.encode(error.as_bytes()))),
        };
        self.write(&Line {
            id: step.id,
            step: step.step,
            request: Some(format!("{} {}", sending.method, sending.recorded)),
            status: Some(response.status),
            content_type: response.content_type,
            body,
            base64,
            tree: None,
        })
    }

    fn put(&mut self, step: &Step, put: &Put) -> Result<(), PlayError> {
        let own = put.path.split('/').next().unwrap_or_default();
        let tenant = format!("{own}{}", step.id);
        let sending = Sending {
            method: "PUT",
            target: format!("/api/{}", with_tenant(&put.path, &tenant)),
            recorded: format!("/api/{}", put.path),
            tenant: (&tenant, own),
            body: put.content.as_bytes(),
        };
        self.send(step, &sending, false)
    }

    fn report(&mut self, step: &Step, sync: &Sync) -> Result<(), PlayError> {
        let own = sync.tenant.as_str();
        let tenant = format!("{own}{}", step.id);
        let notice = Notice {
            asset_id: &sync.asset,
            kind: &sync.kind,
            window_id: &sync.window,
        };
        let sending = Sending {
            method: "POST",
            target: "/api/sync".to_owned(),
            recorded: "/api/sync".to_owned(),
            tenant: (&tenant, own),
            body: &notice.body(),
        };
        self.send(step, &sending, true)?;

        match self.options.tree.as_deref() {
            Some(root) => {
                let directory = root.join(&tenant);
                settle(&directory, self.options.settle)?;
                let files = tree::read(&directory, &format!("{own}/"));
                let files = files.map_err(|error| PlayError::Tree(error.kind()))?;
                self.write(&Line {
                    id: step.id,
                    step: step.step,
                    request: None,
                    status: None,
                    content_type: None,
                    body: None,
                    base64: None,
                    tree: Some(&files),
                })?;
            }
            None => thread::sleep(self.options.settle),
        }

        let question = self.question.clone();
        for (kind, file) in LEARNERS {
            if sync.kind != kind && sync.kind != "CentralizedData" {
                continue;
            }
            let wire = questions(&format!("{tenant}/{}/{kind}", sync.asset), file);
            let recorded = questions(&format!("{own}/{}/{kind}", sync.asset), file);
            for (target, recorded) in wire.into_iter().zip(recorded) {
                let is_list = target.starts_with("/api/?");
                let sending = Sending {
                    method: "GET",
                    target,
                    recorded,
                    tenant: (&tenant, own),
                    body: if is_list { &[] } else { &question },
                };
                self.send(step, &sending, false)?;
            }
        }
        Ok(())
    }
}

/// Waits until the files have not changed for some time.
fn settle(directory: &Path, time: Duration) -> Result<(), PlayError> {
    let look = || tree::files(directory).map_err(|error| PlayError::Tree(error.kind()));
    let begin = Instant::now();
    let pause = time
        .checked_div(5)
        .unwrap_or_default()
        .clamp(Duration::from_millis(1), Duration::from_millis(50));
    let mut last = look()?;
    let mut since = Instant::now();
    while since.elapsed() < time && begin.elapsed() < SETTLED {
        thread::sleep(pause);
        let now = look()?;
        if now != last {
            last = now;
            since = Instant::now();
        }
    }
    Ok(())
}

/// Plays all steps one after the other and writes one line for each request.
///
/// # Errors
///
/// What stopped it. The lines before it are written.
pub fn play(steps: impl BufRead, options: &Options, out: &mut dyn Write) -> Result<(), PlayError> {
    let sync = (options.sync != options.storage).then(|| Client::new(options.sync.clone()));
    let mut player = Player {
        options,
        storage: Client::new(options.storage.clone()),
        sync,
        question: question(),
        out,
    };
    for sequence in Steps::new(steps) {
        for step in sequence.map_err(PlayError::Steps)? {
            if !can_be_played(&step) {
                return Err(PlayError::Step(step.id, step.step));
            }
            match &step.action {
                Action::Put(put) => player.put(&step, put)?,
                Action::Sync(sync) => player.report(&step, sync)?,
                _ => {}
            }
        }
    }
    Ok(())
}
