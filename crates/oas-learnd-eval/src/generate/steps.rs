//! The steps of a sequence.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, Read as _, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

/// The longest line that is read, with its LF.
pub const LINE_BYTES: u64 = 256 << 20;
/// The largest number of steps in a sequence that is read.
pub const SEQUENCE_STEPS: u64 = 100_000;

/// One line of a file with steps.
#[derive(Clone, PartialEq)]
pub struct Step {
    /// The number of the sequence, from 1.
    pub id: u64,
    pub step: u64,
    pub action: Action,
}

#[derive(Clone, PartialEq)]
pub enum Action {
    Start(Start),
    Put(Put),
    Delete(Delete),
    Fault(Fault),
    Wait(Wait),
    Sync(Sync),
    Read(Read),
    Never(Vec<String>),
    Ln(Vec<u64>),
    LnSum([u64; 2]),
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub learn_all_paths: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // the form that serde asks for
fn is_false(value: &bool) -> bool {
    !*value
}

/// The bytes of a file.
#[derive(Clone, PartialEq)]
pub enum Content {
    Text(String),
    Bytes(Vec<u8>),
}

impl Content {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Bytes(bytes) => bytes,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Put {
    pub path: String,
    pub content: Content,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Delete {
    pub path: String,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Fault {
    pub on: On,
    pub path: String,
    pub kind: FaultKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum On {
    Get,
    Put,
    List,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FaultKind {
    Missing,
    Error,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Wait {
    pub seconds: u64,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sync {
    pub tenant: String,
    pub asset: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub window: String,
}

#[derive(Clone, PartialEq)]
pub struct Read {
    pub kind: ReadKind,
    pub content: Content,
}

/// The kinds of files of the step `read`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadKind {
    Window,
    State,
    Trust,
    Monitor,
    Scanners,
    Central,
    Decisions,
}

impl ReadKind {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::State => "state",
            Self::Trust => "trust",
            Self::Monitor => "monitor",
            Self::Scanners => "scanners",
            Self::Central => "central",
            Self::Decisions => "decisions",
        }
    }
}

/// A line as it is written.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Line {
    id: u64,
    step: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start: Option<Start>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    put: Option<PutLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delete: Option<Delete>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fault: Option<Fault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wait: Option<Wait>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sync: Option<Sync>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read: Option<ReadLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    never: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ln: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ln_sum: Option<[u64; 2]>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PutLine {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReadLine {
    kind: ReadKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
}

fn split(content: &Content) -> (Option<String>, Option<String>) {
    match content {
        Content::Text(text) => (Some(text.clone()), None),
        Content::Bytes(bytes) => (None, Some(STANDARD.encode(bytes))),
    }
}

fn join(text: Option<String>, base64: Option<String>) -> Result<Content, Wrong> {
    match (text, base64) {
        (Some(text), None) => Ok(Content::Text(text)),
        (None, Some(base64)) => STANDARD
            .decode(base64)
            .map(Content::Bytes)
            .map_err(|_| Wrong::Base64),
        _ => Err(Wrong::Content),
    }
}

/// Whether this is the name of a file in the storage after cleaning.
#[must_use]
pub fn is_clean(path: &str) -> bool {
    path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && path.split('/').next() != Some(".unfinished")
}

impl Step {
    /// Writes the step as one line.
    ///
    /// # Errors
    ///
    /// The error of `out`.
    pub fn write(&self, out: &mut dyn Write) -> io::Result<()> {
        let mut line = Line {
            id: self.id,
            step: self.step,
            ..Line::default()
        };
        match &self.action {
            Action::Start(start) => line.start = Some(start.clone()),
            Action::Put(put) => {
                let (text, base64) = split(&put.content);
                let path = put.path.clone();
                line.put = Some(PutLine { path, text, base64 });
            }
            Action::Delete(delete) => line.delete = Some(delete.clone()),
            Action::Fault(fault) => line.fault = Some(fault.clone()),
            Action::Wait(wait) => line.wait = Some(wait.clone()),
            Action::Sync(sync) => line.sync = Some(sync.clone()),
            Action::Read(read) => {
                let (text, base64) = split(&read.content);
                let kind = read.kind;
                line.read = Some(ReadLine { kind, text, base64 });
            }
            Action::Never(keys) => line.never = Some(keys.clone()),
            Action::Ln(numbers) => line.ln = Some(numbers.clone()),
            Action::LnSum(range) => line.ln_sum = Some(*range),
        }
        serde_json::to_writer(&mut *out, &line)?;
        out.write_all(b"\n")
    }

    fn from_line(line: Line) -> Result<Self, Wrong> {
        let actions = [
            line.start.map(|start| Ok(Action::Start(start))),
            line.put.map(|put| {
                let content = join(put.text, put.base64)?;
                let path = put.path;
                Ok(Action::Put(Put { path, content }))
            }),
            line.delete.map(|delete| Ok(Action::Delete(delete))),
            line.fault.map(|fault| Ok(Action::Fault(fault))),
            line.wait.map(|wait| Ok(Action::Wait(wait))),
            line.sync.map(|sync| Ok(Action::Sync(sync))),
            line.read.map(|read| {
                let content = join(read.text, read.base64)?;
                let kind = read.kind;
                Ok(Action::Read(Read { kind, content }))
            }),
            line.never.map(|keys| Ok(Action::Never(keys))),
            line.ln.map(|numbers| Ok(Action::Ln(numbers))),
            line.ln_sum.map(|range| Ok(Action::LnSum(range))),
        ];
        let mut actions = actions.into_iter().flatten();
        let (Some(action), None) = (actions.next(), actions.next()) else {
            return Err(Wrong::Fields);
        };
        let step = Self {
            id: line.id,
            step: line.step,
            action: action?,
        };
        step.check()?;
        Ok(step)
    }

    fn check(&self) -> Result<(), Wrong> {
        let wrong = match &self.action {
            Action::Start(start) if self.step != 0 || start.runs == Some(0) => Wrong::Start,
            Action::Put(put) if !is_clean(&put.path) => Wrong::Path,
            Action::Fault(fault) if fault.on == On::Put && fault.kind == FaultKind::Missing => {
                Wrong::Fault
            }
            Action::Ln(numbers) if numbers.contains(&0) => Wrong::Logarithm,
            Action::LnSum([0, _]) => Wrong::Logarithm,
            _ if self.id == 0 => Wrong::Id,
            _ => return Ok(()),
        };
        Err(wrong)
    }

    /// Whether there is a line of answers for this step.
    #[must_use]
    pub fn has_answer(&self) -> bool {
        matches!(
            self.action,
            Action::Sync(_) | Action::Read(_) | Action::Never(_) | Action::Ln(_) | Action::LnSum(_)
        )
    }
}

/// How often the oracle runs a sequence.
#[must_use]
pub fn runs(sequence: &[Step]) -> u32 {
    match sequence.first().map(|step| &step.action) {
        Some(Action::Start(start)) => start.runs.unwrap_or(8),
        _ => 8,
    }
}

/// What is wrong with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    Io(io::ErrorKind),
    /// The line has no LF at its end.
    End,
    /// A line or a sequence is over its limit.
    Limit,
    /// No JSON object of this form.
    Json,
    /// Not exactly one kind of step.
    Fields,
    Id,
    /// The lines of a sequence do not follow each other, or a number is left out.
    Order,
    Start,
    Path,
    Content,
    Base64,
    Fault,
    Logarithm,
}

/// Names a line, without its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineError {
    pub line: u64,
    pub wrong: Wrong,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: ", self.line)?;
        f.write_str(match self.wrong {
            Wrong::Io(kind) => return write!(f, "cannot read: {kind}"),
            Wrong::End => "it does not end with LF",
            Wrong::Limit => "it is over a limit",
            Wrong::Json => "it is no JSON object of this form",
            Wrong::Fields => "it needs exactly one kind of step",
            Wrong::Id => "the id has to be at least 1",
            Wrong::Order => "the sequences or steps are not in order",
            Wrong::Start => "start is only allowed as step 0, with at least one run",
            Wrong::Path => "this is not the name of a file in the storage",
            Wrong::Content => "exactly one of text and base64 is needed",
            Wrong::Base64 => "the base64 is damaged",
            Wrong::Fault => "unknown fault",
            Wrong::Logarithm => "a logarithm needs a number from 1",
        })
    }
}

impl Error for LineError {}

/// Reads lines with one JSON value each.
pub(crate) struct Lines<R> {
    from: R,
    pub(crate) number: u64,
    text: Vec<u8>,
}

impl<R: BufRead> Lines<R> {
    pub(crate) fn new(from: R) -> Self {
        Self {
            from,
            number: 0,
            text: Vec::new(),
        }
    }

    pub(crate) fn error(&self, wrong: Wrong) -> LineError {
        LineError {
            line: self.number,
            wrong,
        }
    }

    /// The next line, or `None` at the end.
    pub(crate) fn next<T: serde::de::DeserializeOwned>(&mut self) -> Result<Option<T>, LineError> {
        self.number = self.number.saturating_add(1);
        self.text.clear();
        let read = (&mut self.from)
            .take(LINE_BYTES)
            .read_until(b'\n', &mut self.text);
        match read {
            Err(error) => return Err(self.error(Wrong::Io(error.kind()))),
            Ok(0) => return Ok(None),
            Ok(_) => {}
        }
        if self.text.last() != Some(&b'\n') {
            let full = u64::try_from(self.text.len()).unwrap_or(u64::MAX) >= LINE_BYTES;
            return Err(self.error(if full { Wrong::Limit } else { Wrong::End }));
        }
        serde_json::from_slice(&self.text)
            .map(Some)
            .map_err(|_| self.error(Wrong::Json))
    }
}

/// Reads a file with steps, one sequence at a time. It ends after the first error.
pub struct Steps<R> {
    lines: Lines<R>,
    /// The first step of the next sequence.
    next: Option<Step>,
    seen: HashSet<u64>,
    ended: bool,
}

impl<R: BufRead> Steps<R> {
    pub fn new(from: R) -> Self {
        Self {
            lines: Lines::new(from),
            next: None,
            seen: HashSet::new(),
            ended: false,
        }
    }

    fn step(&mut self) -> Result<Option<Step>, LineError> {
        let Some(line) = self.lines.next::<Line>()? else {
            return Ok(None);
        };
        Step::from_line(line)
            .map(Some)
            .map_err(|wrong| self.lines.error(wrong))
    }

    fn sequence(&mut self) -> Result<Option<Vec<Step>>, LineError> {
        let first = match self.next.take() {
            Some(step) => step,
            None => match self.step()? {
                Some(step) => step,
                None => return Ok(None),
            },
        };
        let id = first.id;
        if first.step != 0 || !self.seen.insert(id) {
            return Err(self.lines.error(Wrong::Order));
        }
        let mut sequence = vec![first];
        let mut number: u64 = 0;
        while let Some(step) = self.step()? {
            if step.id != id {
                self.next = Some(step);
                return Ok(Some(sequence));
            }
            number = number.saturating_add(1);
            if step.step != number {
                return Err(self.lines.error(Wrong::Order));
            }
            if number >= SEQUENCE_STEPS {
                return Err(self.lines.error(Wrong::Limit));
            }
            sequence.push(step);
        }
        Ok(Some(sequence))
    }
}

impl<R: BufRead> Iterator for Steps<R> {
    type Item = Result<Vec<Step>, LineError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let next = self.sequence().transpose();
        self.ended = !matches!(next, Some(Ok(_)));
        next
    }
}
