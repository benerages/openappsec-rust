//! Multipart bodies.

use std::mem;

use crate::header_value::{HeaderValue, report_field, split_at};
use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, PartHeaders, Sink, ValueKind};

/// The header with the name of a part, in lower case.
const DISPOSITION: &[u8] = b"content-disposition";

/// All paths of file names and headers together may have so many bytes.
const PATH_BYTES: usize = 1024 * 1024;

/// Reports the parts of a form, with the name of each part as path.
///
/// - The name is the last parameter `name` of the last header `Content-Disposition`. If this is
///   empty or missing, it is `part-N`, with the number of the part from 1. Without such a header
///   the name is empty.
/// - A part is reported when the delimiter after it is complete. The line break before the
///   delimiter does not belong to the data.
/// - With `PartHeaders::Examined`, file names and unusual headers are fields too. They are reported
///   when the headers of the part are complete, so they come before its data.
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
    part_headers: PartHeaders,
    /// The headers of the open part as `<name>: <value>`, each with a CR behind it. No header has
    /// a CR in it. Stays empty if they are ignored.
    headers: Vec<u8>,
    /// Bytes in the paths of all file names and headers so far.
    path_bytes: usize,
    /// For each field since `take_origins`, whether it is a file name or a header.
    origins: Vec<bool>,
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
    /// Reports only names and data.
    pub fn new(boundary: &[u8]) -> Self {
        Self::with_part_headers(boundary, PartHeaders::Ignored)
    }

    pub fn with_part_headers(boundary: &[u8], part_headers: PartHeaders) -> Self {
        Self {
            delimiter: [b"--", boundary].concat(),
            state: State::Start { matched: 0 },
            number: 0,
            name: Vec::new(),
            data: Vec::new(),
            disposition: None,
            part_headers,
            headers: Vec::new(),
            path_bytes: 0,
            origins: Vec::new(),
            offset: 0,
            malformed: None,
            hit: None,
        }
    }

    /// For each field that was reported since the last call, whether it is a file name or a header.
    /// The others are the data of a part. A name cannot tell them apart.
    pub(crate) fn take_origins(&mut self) -> Vec<bool> {
        mem::take(&mut self.origins)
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
                self.headers.clear();
                State::HeaderName { matched: Some(0) }
            }
            (State::HeaderName { matched }, b':') => {
                let is_disposition = matched == Some(DISPOSITION.len());
                self.disposition = is_disposition.then(Disposition::default);
                self.keep_header(b": ");
                State::ValueStart
            }
            (State::HeaderName { .. }, b'\r') => State::HeadersEnd,
            (State::HeaderName { matched }, b'-' | b'a'..=b'z' | b'A'..=b'Z') => {
                self.keep_header(&[byte]);
                let is_same = |at: &usize| DISPOSITION.get(*at) == Some(&byte.to_ascii_lowercase());
                State::HeaderName {
                    matched: matched.filter(is_same).map(|at| at.saturating_add(1)),
                }
            }
            (State::HeadersEnd, b'\n') => {
                self.headers_ended(budget, sink)?;
                State::Data
            }
            (State::ValueStart, b' ') => State::ValueStart,
            (State::ValueStart | State::Value, _) => {
                let (value, end) = split_at(data, |b| b == b'\r');
                if let Some(disposition) = &mut self.disposition {
                    disposition.read(value)?;
                }
                self.keep_header(value);
                let (state, rest) = match end {
                    Some((_, rest)) => (State::ValueEnd, rest),
                    None => (State::Value, &[][..]),
                };
                self.state = state;
                return Ok(rest);
            }
            (State::ValueEnd, b'\n') => {
                self.keep_header(b"\r");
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

    fn keep_header(&mut self, bytes: &[u8]) {
        if self.part_headers == PartHeaders::Examined {
            self.headers.extend_from_slice(bytes);
        }
    }

    /// Reports the file names and the unusual headers. The name of the part is known now.
    fn headers_ended(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        let Self {
            name,
            headers,
            path_bytes,
            origins,
            ..
        } = self;
        let mut report = |kind: Kind, value: &[u8]| {
            report_inner(name, kind, value, path_bytes, budget, sink)?;
            origins.push(true);
            Ok(())
        };
        let is_disposition = |header: &Header<'_>| header.name.eq_ignore_ascii_case(DISPOSITION);
        let has_several = Header::all(headers).filter(is_disposition).nth(1).is_some();
        for header in Header::all(headers) {
            let is_usual = if is_disposition(&header) {
                let is_plain = file_names(header.value, &mut |file_name| {
                    report(Kind::FileName, file_name)
                })?;
                is_plain && !has_several
            } else {
                header.name.eq_ignore_ascii_case(b"content-type") && is_media_type(header.value)
            };
            if !is_usual {
                report(Kind::Header, header.text)?;
            }
        }
        Ok(())
    }

    fn part_ended(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        let result = report_field(&self.name, &self.data, budget, sink);
        self.data.clear();
        result?;
        self.origins.push(false);
        Ok(())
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

/// A field besides the data of a part.
#[derive(Clone, Copy)]
enum Kind {
    FileName,
    Header,
}

/// A header of a part.
struct Header<'a> {
    text: &'a [u8],
    name: &'a [u8],
    value: &'a [u8],
}

impl<'a> Header<'a> {
    /// The headers in `Multipart::headers`. What follows the last CR is no header.
    fn all(headers: &'a [u8]) -> impl Iterator<Item = Self> {
        headers
            .split_inclusive(|byte| *byte == b'\r')
            .filter_map(|line| {
                let text = line.strip_suffix(b"\r")?;
                let (name, end) = split_at(text, |byte| byte == b':');
                let (_, value) = end?;
                let value = value.strip_prefix(b" ").unwrap_or(value);
                Some(Self { text, name, value })
            })
    }
}

/// A parameter of a header, with the borders that `HeaderValue` finds, but not decoded.
struct Parameter<'a> {
    /// From the name up to the `;`.
    text: &'a [u8],
    /// `None` if there is no `=`.
    value: Option<&'a [u8]>,
    /// What follows the closing quote.
    ignored: &'a [u8],
}

impl<'a> Parameter<'a> {
    /// The first parameter, and the text after its `;`.
    fn first(text: &'a [u8]) -> (Self, Option<&'a [u8]>) {
        let (_, end) = split_at(text, |byte| matches!(byte, b'=' | b';'));
        let (value, ignored, rest) = match end {
            Some((b'=', [b'"', quoted @ ..])) => {
                let (value, end) = split_at(quoted, |byte| byte == b'"');
                let (ignored, end) = split_at(after(end).unwrap_or_default(), |b| b == b';');
                (Some(value), ignored, after(end))
            }
            Some((b'=', text)) => {
                let (value, end) = split_at(text, |byte| byte == b';');
                (Some(value), &[][..], after(end))
            }
            _ => (None, &[][..], after(end)),
        };
        // With the `;`, if there is one.
        let len = text.len().saturating_sub(rest.map_or(0, <[u8]>::len));
        let text = text.get(..len).unwrap_or_default();
        let text = rest.and_then(|_| text.strip_suffix(b";")).unwrap_or(text);
        let parameter = Self {
            text,
            value,
            ignored,
        };
        (parameter, rest)
    }
}

fn after(end: Option<(u8, &[u8])>) -> Option<&[u8]> {
    end.map(|(_, rest)| rest)
}

/// Gives each file name in a header `Content-Disposition` to `report`. Returns whether the header
/// has nothing but `form-data` and the parameters `name`, `filename` and `filename*`.
fn file_names(
    header: &[u8],
    report: &mut impl FnMut(&[u8]) -> Result<(), LimitKind>,
) -> Result<bool, LimitKind> {
    let mut decoder = HeaderValue::new();
    let mut is_plain = true;
    let mut is_first = true;
    let mut rest = Some(header);
    while let Some(text) = rest {
        let (parameter, next) = Parameter::first(text);
        rest = next;
        let raw = parameter.value.unwrap_or_default();
        let mut is_known = false;
        let mut read = |name: &[u8], value: &[u8]| {
            is_known = true;
            if name.eq_ignore_ascii_case(b"filename") {
                return report(value);
            }
            if name.eq_ignore_ascii_case(b"filename*") {
                // Charset and language have no escapes, so they are as long as before.
                let encoded = charset_len(raw).and_then(|len| value.get(len..));
                return report(encoded.unwrap_or(raw));
            }
            // An empty one is there after the last `;`, for example.
            is_known = name.eq_ignore_ascii_case(b"name") || name.is_empty() && value.is_empty();
            Ok(())
        };
        // It has no `;` that ends a field, so there is one field.
        decoder.read(parameter.text, &mut read)?;
        decoder.field_ended(&mut read)?;
        if is_first {
            is_known = parameter.value.is_none()
                && parameter
                    .text
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"form-data");
        }
        is_plain &= is_known && parameter.ignored.trim_ascii().is_empty();
        is_first = false;
    }
    Ok(is_plain)
}

/// The length of charset, language and both quotes in `UTF-8'en'a%20b`. `None` if the value has
/// another form.
fn charset_len(value: &[u8]) -> Option<usize> {
    let (charset, end) = split_at(value, |byte| byte == b'\'');
    let (language, end) = split_at(after(end)?, |byte| byte == b'\'');
    let is_charset = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_.:".contains(byte);
    let is_language = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'-';
    let has_form = charset.iter().all(is_charset) && language.iter().all(is_language);
    let len = value.len().checked_sub(after(end)?.len())?;
    has_form.then_some(len)
}

/// Whether all of `value` matches `[\w.+-]+/[\w.+-]+(?:; ?charset="?[\w-]+"?)?`.
fn is_media_type(value: &[u8]) -> bool {
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    let is_type = |byte: u8| is_word(byte) || matches!(byte, b'.' | b'+');
    let (kind, Some((b'/', rest))) = split_at(value, |byte| !is_type(byte)) else {
        return false;
    };
    let (subtype, end) = split_at(rest, |byte| !is_type(byte));
    let has_types = !kind.is_empty() && !subtype.is_empty();
    let has_only_charset = match end {
        None => true,
        Some((b';', rest)) => {
            let rest = rest.strip_prefix(b" ").unwrap_or(rest);
            rest.strip_prefix(b"charset=").is_some_and(|charset| {
                let charset = charset.strip_prefix(b"\"").unwrap_or(charset);
                let charset = charset.strip_suffix(b"\"").unwrap_or(charset);
                !charset.is_empty() && charset.iter().all(|byte| is_word(*byte))
            })
        }
        Some(_) => false,
    };
    has_types && has_only_charset
}

/// Counts and reports a field that belongs to the part `name`. The path is repeated for each one.
///
/// `path_bytes` counts all paths. It depends only on the input, not on how this is cut.
fn report_inner(
    name: &mut Vec<u8>,
    kind: Kind,
    value: &[u8],
    path_bytes: &mut usize,
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    budget.field()?;
    let (kind, value_result): (&[u8], _) = match kind {
        Kind::FileName => (b".filename", budget.output(value.len())),
        // The file names in it can be fields too, so its bytes can be reported twice.
        Kind::Header => (b".header", budget.repeat(value.len())),
    };
    value_result?;
    let path_len = name.len().saturating_add(kind.len());
    *path_bytes = path_bytes.saturating_add(path_len);
    if *path_bytes > PATH_BYTES {
        return Err(LimitKind::Output);
    }
    budget.repeat(path_len)?;
    let len = name.len();
    name.extend_from_slice(kind);
    sink.field(name, value, ValueKind::Text);
    name.truncate(len);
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
