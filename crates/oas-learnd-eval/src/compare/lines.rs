//! The answers of one sequence, from the oracle or from a record of `play`.

use std::io::BufRead;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

use super::canonical::canonical;
use crate::generate::{Answer, LineError, Lines, Written, Wrong};
use crate::tree::value_of;

/// The most runs of a sequence.
const RUNS: u32 = 10_000;

/// A line of either form.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    id: u64,
    step: u64,
    // of the oracle
    runs: Option<u32>,
    answers: Option<Vec<Answer>>,
    // of a record
    request: Option<String>,
    status: Option<u16>,
    content_type: Option<String>,
    body: Option<String>,
    base64: Option<String>,
    tree: Option<Vec<Written>>,
}

/// What one side gave for a step or a request.
#[derive(Clone)]
pub enum Got {
    Answer(Answer),
    /// An answer over HTTP: status, `Content-Type` and body.
    Http(Vec<(&'static str, String)>),
    /// A state that a service has sent: its `Content-Type`, and the file as the only one in `written`.
    State(Option<String>, Answer),
}

impl Got {
    /// The files or the value, if they can be compared by their meaning.
    pub fn answer(&self) -> Option<&Answer> {
        match self {
            Self::Answer(answer) | Self::State(_, answer) => Some(answer),
            Self::Http(_) => None,
        }
    }

    /// The same with another content.
    pub fn with(&self, answer: Answer) -> Self {
        match self {
            Self::State(content_type, _) => Self::State(content_type.clone(), answer),
            _ => Self::Answer(answer),
        }
    }

    /// Equal texts mean equal answers.
    pub fn text(&self) -> String {
        match self {
            Self::Answer(answer) => answer_text(answer),
            Self::Http(parts) => format!("{parts:?}"),
            Self::State(content_type, answer) => {
                format!("{content_type:?}\n{}", answer_text(answer))
            }
        }
    }
}

/// One of the different answers to a step.
#[derive(Clone)]
pub struct Alternative {
    /// The runs that gave it. `None` means all.
    pub runs: Option<Vec<u32>>,
    pub got: Got,
    /// Equal texts mean equal answers.
    pub text: String,
}

/// All answers to one step, or to one request of a record.
#[derive(Clone)]
pub struct Item {
    pub step: u64,
    /// The request of a record, or `tree`. Empty for the oracle.
    pub name: String,
    pub runs: u32,
    pub answers: Vec<Alternative>,
}

/// The value of an answer whose order counts, as in the steps `never` and `ln`.
pub fn is_ordered(answer: &Answer) -> bool {
    answer.value.is_some() && answer.encoding.is_none()
}

fn answer_text(answer: &Answer) -> String {
    let error = answer.error.as_ref().map(|error| !error.is_empty());
    let written = answer.written.as_ref().map(|files| {
        let mut files: Vec<String> = files
            .iter()
            .map(|Written(path, encoding, value)| {
                format!("{path:?} {encoding:?} {}", canonical(value, false))
            })
            .collect();
        files.sort_unstable();
        files.join("\n")
    });
    let value = answer.value.as_ref();
    let value = value.map(|value| canonical(value, is_ordered(answer)));
    let (locked, encoding) = (answer.locked, &answer.encoding);
    format!("{error:?} {locked:?} {encoding:?} {value:?}\n{written:?}")
}

/// Leaves out the values that differ in every run of a service.
fn masked(body: &str) -> String {
    let parts = [
        ("<LastModified>", '<'),
        ("\"Timestamp\":\"", '"'),
        ("\"referenceId\":\"", '"'),
        ("\"uptime\":\"", '"'),
    ];
    let mut text = body.to_owned();
    for (start, end) in parts {
        let mut out = String::with_capacity(text.len());
        let mut pieces = text.split(start);
        out.push_str(pieces.next().unwrap_or_default());
        for piece in pieces {
            out.push_str(start);
            out.push_str(
                piece
                    .find(end)
                    .and_then(|at| piece.get(at..))
                    .unwrap_or(piece),
            );
        }
        text = out;
    }
    text
}

impl Alternative {
    fn new(runs: Option<Vec<u32>>, got: Got) -> Self {
        Self {
            runs,
            text: got.text(),
            got,
        }
    }
}

impl Item {
    fn single(step: u64, name: String, answer: Alternative) -> Self {
        Self {
            step,
            name,
            runs: 1,
            answers: vec![answer],
        }
    }

    /// The answer of our code.
    pub fn of_ours(step: u64, answer: Answer) -> Self {
        Self::single(
            step,
            String::new(),
            Alternative::new(None, Got::Answer(answer)),
        )
    }

    /// The place of the answer that a run gave, for each run. `None` if a run has none or several.
    pub fn by_run(&self) -> Option<Vec<usize>> {
        let runs = usize::try_from(self.runs).ok()?;
        if let [Alternative { runs: None, .. }] = self.answers.as_slice() {
            return Some(vec![0; runs]);
        }
        let listed: usize = self
            .answers
            .iter()
            .map(|answer| answer.runs.as_ref().map_or(0, Vec::len))
            .fold(0, usize::saturating_add);
        if listed != runs {
            return None;
        }
        let mut places = vec![None; runs];
        for (place, answer) in self.answers.iter().enumerate() {
            for run in answer.runs.iter().flatten() {
                let slot = places.get_mut(usize::try_from(*run).ok()?)?;
                if slot.replace(place).is_some() {
                    return None;
                }
            }
        }
        places.into_iter().collect()
    }
}

/// The file in the answer to a question for a state, `GET /api/T/A/<type>/remote/<file>`.
fn state_of(
    request: &str,
    status: u16,
    body: Option<&str>,
    base64: Option<&str>,
) -> Option<Answer> {
    let path = request.strip_prefix("GET /api/")?;
    let (_, name) = path.rsplit_once("/remote/")?;
    if status != 200 || !["confidence.data", "data.data"].contains(&name) {
        return None;
    }
    let bytes = match (body, base64) {
        (Some(body), _) => body.as_bytes().to_vec(),
        (None, base64) => STANDARD.decode(base64?).ok()?,
    };
    let (encoding, value) = value_of(&bytes);
    Some(Answer {
        written: Some(vec![Written(path.to_owned(), encoding.to_owned(), value)]),
        ..Answer::default()
    })
}

fn item(line: Line) -> Result<Item, Wrong> {
    if line.runs.is_some_and(|runs| runs > RUNS) {
        return Err(Wrong::Limit);
    }
    match line {
        Line {
            runs: Some(runs),
            answers: Some(answers),
            request: None,
            status: None,
            content_type: None,
            body: None,
            base64: None,
            tree: None,
            ..
        } if runs > 0 && !answers.is_empty() => {
            let answers = answers.into_iter().map(|mut answer| {
                let runs = answer.runs.take();
                Alternative::new(runs, Got::Answer(answer))
            });
            Ok(Item {
                step: line.step,
                name: String::new(),
                runs,
                answers: answers.collect(),
            })
        }
        Line {
            runs: None,
            answers: None,
            request: None,
            status: None,
            content_type: None,
            body: None,
            base64: None,
            tree: Some(tree),
            ..
        } => {
            let answer = Answer {
                written: Some(tree),
                ..Answer::default()
            };
            let answer = Alternative::new(None, Got::Answer(answer));
            Ok(Item::single(line.step, "tree".to_owned(), answer))
        }
        Line {
            runs: None,
            answers: None,
            request: Some(request),
            status: Some(status),
            content_type,
            body,
            base64,
            tree: None,
            ..
        } if body.is_some() != base64.is_some() => {
            let state = state_of(&request, status, body.as_deref(), base64.as_deref());
            let got = match state {
                Some(state) => Got::State(content_type, state),
                None => Got::Http(vec![
                    ("status", status.to_string()),
                    ("content_type", format!("{content_type:?}")),
                    ("body", body.map(|body| masked(&body)).unwrap_or_default()),
                    ("base64", base64.unwrap_or_default()),
                ]),
            };
            let answer = Alternative::new(None, got);
            Ok(Item::single(line.step, request, answer))
        }
        _ => Err(Wrong::Fields),
    }
}

/// Reads the lines of a file one sequence at a time.
pub struct Items<R> {
    lines: Lines<R>,
    next: Option<(u64, Item)>,
    ended: bool,
}

impl<R: BufRead> Items<R> {
    pub fn new(from: R) -> Self {
        Self {
            lines: Lines::new(from),
            next: None,
            ended: false,
        }
    }

    fn peek(&mut self) -> Result<Option<u64>, LineError> {
        if self.next.is_none() && !self.ended {
            match self.lines.next::<Line>()? {
                Some(line) => {
                    let id = line.id;
                    let item = item(line).map_err(|wrong| self.lines.error(wrong))?;
                    self.next = Some((id, item));
                }
                None => self.ended = true,
            }
        }
        Ok(self.next.as_ref().map(|(id, _)| *id))
    }

    /// The lines of this sequence, if they are the next ones.
    pub fn take(&mut self, id: u64) -> Result<Vec<Item>, LineError> {
        let mut items = Vec::new();
        while self.peek()? == Some(id) {
            items.extend(self.next.take().map(|(_, item)| item));
        }
        Ok(items)
    }

    /// Whether lines are left. Goes to the end of the file, so that its form is checked.
    pub fn has_more(&mut self) -> Result<bool, LineError> {
        let mut more = false;
        while self.peek()?.is_some() {
            more = true;
            self.next = None;
        }
        Ok(more)
    }
}
