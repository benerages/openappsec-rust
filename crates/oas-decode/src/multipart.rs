//! Multipart bodies.

use crate::header_value::{HeaderValue, report_field, split_at};
use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// The only header of a part that counts, in lower case.
const DISPOSITION: &[u8] = b"content-disposition";

/// Reports the parts of a form, with the name of each part as path.
///
/// - The name is the last parameter `name` of the last header `Content-Disposition`. If this is
///   empty or missing, it is `part-N`, with the number of the part from 1. Without such a header
///   the name is empty.
/// - A part is reported when the delimiter after it is complete. The line break before the
///   delimiter does not belong to the data.
/// - Nothing is decoded after the first byte that does not fit. The input is also malformed if it
///   ends before the last delimiter. What follows the last delimiter is ignored.
///
/// After a limit was hit, `finish` still reports the beginning of the data where the input was
/// cut, as far as the budget allows. A line break and what follows it are left out if they can
/// belong to a delimiter.
#[derive(Debug)]
pub struct Multipart {
    /// Two hyphens and the boundary.
    delimiter: Vec<u8>,
    state: State,
    /// The number of the open part.
    number: u64,
    name: Vec<u8>,
    /// Data of the open part. What can still be a delimiter is not in here.
    data: Vec<u8>,
    /// The header `Content-Disposition` that is being read.
    disposition: Option<Disposition>,
    /// Number of input bytes before the ones that are decoded next.
    offset: u64,
    /// Where decoding stopped at a byte that does not fit.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

#[derive(Debug, Default)]
struct Disposition {
    header: HeaderValue,
    /// The last parameter `name` so far.
    name: Vec<u8>,
}

/// What was read last. `matched` counts bytes of the delimiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Start {
        matched: usize,
    },
    /// The line end after a delimiter has begun.
    PartEnd,
    /// The name of a header, up to its end. `matched` counts the bytes that are the same as in
    /// `DISPOSITION`. It is `None` if there is another byte.
    HeaderName {
        matched: Option<usize>,
    },
    ValueStart,
    Value,
    ValueEnd,
    HeadersEnd,
    Data,
    /// After a CR in the data.
    DataCr,
    /// After CR, LF and `matched` bytes.
    Boundary {
        matched: usize,
    },
    /// After the delimiter that ends a part.
    Delimiter,
    FinalHyphen,
    End,
}

enum Stop {
    Limit(LimitKind),
    /// The next byte does not fit.
    Malformed,
}

impl From<LimitKind> for Stop {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

impl Multipart {
    pub fn new(boundary: &[u8]) -> Self {
        Self {
            delimiter: [b"--", boundary].concat(),
            state: State::Start { matched: 0 },
            number: 0,
            name: Vec::new(),
            data: Vec::new(),
            disposition: None,
            offset: 0,
            malformed: None,
            hit: None,
        }
    }

    fn decode(
        &mut self,
        mut data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if self.malformed.is_some() {
            return Ok(());
        }
        while !data.is_empty() {
            match self.step(data, budget, sink) {
                Ok(rest) => {
                    let taken = bytes(data.len().saturating_sub(rest.len()));
                    self.offset = self.offset.saturating_add(taken);
                    data = rest;
                }
                Err(Stop::Limit(kind)) => return Err(kind),
                Err(Stop::Malformed) => {
                    self.malformed = Some(self.offset);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Reads one byte, or more if they all belong to a value. Returns the rest. `data` is not
    /// empty. A step that takes nothing leads to a state that takes this byte.
    fn step<'a>(
        &mut self,
        data: &'a [u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<&'a [u8], Stop> {
        let Some((&byte, rest)) = data.split_first() else {
            return Ok(data);
        };
        self.state = match (self.state, byte) {
            (State::Start { matched }, _) => match self.delimiter.get(matched) {
                Some(expected) if *expected == byte => State::Start {
                    matched: matched.saturating_add(1),
                },
                None if byte == b'\r' => State::PartEnd,
                _ => return Err(Stop::Malformed),
            },
            (State::PartEnd, b'\n') => {
                self.number = self.number.saturating_add(1);
                self.name.clear();
                State::HeaderName { matched: Some(0) }
            }
            (State::HeaderName { matched }, b':') => {
                let is_disposition = matched == Some(DISPOSITION.len());
                self.disposition = is_disposition.then(Disposition::default);
                State::ValueStart
            }
            (State::HeaderName { .. }, b'\r') => State::HeadersEnd,
            (State::HeaderName { matched }, b'-' | b'a'..=b'z' | b'A'..=b'Z') => {
                let is_same = |at: &usize| DISPOSITION.get(*at) == Some(&byte.to_ascii_lowercase());
                State::HeaderName {
                    matched: matched.filter(is_same).map(|at| at.saturating_add(1)),
                }
            }
            (State::HeadersEnd, b'\n') => State::Data,
            (State::ValueStart, b' ') => State::ValueStart,
            (State::ValueStart | State::Value, _) => {
                let (value, end) = split_at(data, |b| b == b'\r');
                if let Some(disposition) = &mut self.disposition {
                    disposition.read(value)?;
                }
                let (state, rest) = match end {
                    Some((_, rest)) => (State::ValueEnd, rest),
                    None => (State::Value, &[][..]),
                };
                self.state = state;
                return Ok(rest);
            }
            (State::ValueEnd, b'\n') => {
                if let Some(disposition) = self.disposition.take() {
                    self.name = disposition.finish()?;
                    if self.name.is_empty() {
                        self.name = format!("part-{}", self.number).into_bytes();
                    }
                }
                State::HeaderName { matched: Some(0) }
            }
            (State::Data, _) => {
                let (value, end) = split_at(data, |b| b == b'\r');
                self.data.extend_from_slice(value);
                let Some((_, rest)) = end else {
                    return Ok(&[]);
                };
                self.state = State::DataCr;
                return Ok(rest);
            }
            (State::DataCr, b'\n') => State::Boundary { matched: 0 },
            (State::DataCr, _) => {
                self.data.push(b'\r');
                self.state = State::Data;
                return Ok(data);
            }
            (State::Boundary { matched }, _) => {
                if self.delimiter.get(matched) != Some(&byte) {
                    self.data.extend_from_slice(b"\r\n");
                    let same = self.delimiter.get(..matched).unwrap_or_default();
                    self.data.extend_from_slice(same);
                    self.state = State::Data;
                    return Ok(data);
                }
                let matched = matched.saturating_add(1);
                if matched == self.delimiter.len() {
                    // Also if a limit is hit now, `finish` must not report this part again.
                    self.state = State::Delimiter;
                    self.part_ended(budget, sink)?;
                    State::Delimiter
                } else {
                    State::Boundary { matched }
                }
            }
            (State::Delimiter, b'-') => State::FinalHyphen,
            (State::Delimiter, b'\r') => State::PartEnd,
            (State::FinalHyphen, b'-') => State::End,
            (State::End, _) => return Ok(&[]),
            (
                State::PartEnd
                | State::HeaderName { .. }
                | State::HeadersEnd
                | State::ValueEnd
                | State::Delimiter
                | State::FinalHyphen,
                _,
            ) => return Err(Stop::Malformed),
        };
        Ok(rest)
    }

    fn part_ended(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        let result = report_field(&self.name, &self.data, budget, sink);
        self.data.clear();
        result
    }
}

impl Disposition {
    fn read(&mut self, value: &[u8]) -> Result<(), LimitKind> {
        let Self { header, name } = self;
        header.read(value, &mut |key, value| keep_name(name, key, value))
    }

    /// The name of the part, or nothing.
    fn finish(self) -> Result<Vec<u8>, LimitKind> {
        let Self {
            mut header,
            mut name,
        } = self;
        header.field_ended(&mut |key, value| keep_name(&mut name, key, value))?;
        Ok(name)
    }
}

/// Keeps the value of a parameter if it is the name. These bytes were counted with the body.
fn keep_name(name: &mut Vec<u8>, key: &[u8], value: &[u8]) -> Result<(), LimitKind> {
    if key.eq_ignore_ascii_case(b"name") {
        name.clear();
        name.extend_from_slice(value);
    }
    Ok(())
}

impl Decoder for Multipart {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        let result = self.decode(data, budget, sink).and(accepted);
        self.hit = result.err();
        result
    }

    fn stopped_at(&self) -> Option<u64> {
        self.malformed
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if let Some(kind) = self.hit {
            if matches!(
                self.state,
                State::Data | State::DataCr | State::Boundary { .. }
            ) {
                // The outcome names a limit in any case.
                let _ = self.part_ended(budget, sink);
            }
            return Outcome::Incomplete(kind);
        }
        let end = (self.state != State::End).then_some(self.offset);
        match self.malformed.or(end) {
            Some(offset) => Outcome::Malformed { offset },
            None => Outcome::Complete,
        }
    }
}
