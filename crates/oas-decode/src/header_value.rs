//! Header values with parameters.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Decodes `text; name=value; name="value"`.
///
/// - A `;` outside of quotes ends a field, and another one begins, also at the end of the input.
/// - Spaces before a name are skipped. A field without `=` has an empty value.
/// - Quotes count only directly after the `=`. A backslash has no meaning in them, and what
///   follows them up to the next `;` is ignored.
/// - `%XX` becomes a byte, and in values `+` becomes a space. An invalid `%` stays as it is. What
///   is decoded never ends a field.
///
/// No input is malformed. After a limit was hit, `finish` still reports the beginning of the field
/// where the input was cut, as far as the budget allows. An escape that is cut in the middle is
/// left out of it. At the normal end of the input, such an escape stays as it is.
#[derive(Debug, Default)]
pub struct HeaderValue {
    place: Place,
    /// The open field, not decoded yet. The memory is kept to be used again.
    name: Vec<u8>,
    value: Vec<u8>,
    /// A `+` in a value is no space.
    keeps_plus: bool,
    hit: Option<LimitKind>,
}

/// Where the next byte stands.
#[derive(Clone, Copy, Debug, Default)]
enum Place {
    #[default]
    BeforeName,
    Name,
    /// Directly after the `=`.
    ValueStart,
    Value,
    Quoted,
    /// After the closing quote.
    Ignored,
}

impl HeaderValue {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn keeping_plus() -> Self {
        Self {
            keeps_plus: true,
            ..Self::default()
        }
    }

    /// Reads the next piece and gives name and value of each field that ends in it to `report`.
    /// Counts nothing.
    pub(crate) fn read(
        &mut self,
        mut data: &[u8],
        report: &mut impl FnMut(&[u8], &[u8]) -> Result<(), LimitKind>,
    ) -> Result<(), LimitKind> {
        while let Some((&byte, after)) = data.split_first() {
            // Each step takes a byte or goes to a place where the next one does.
            match self.place {
                Place::BeforeName if is_space(byte) => data = after,
                Place::BeforeName => self.place = Place::Name,
                Place::Name => {
                    let (name, end) = split_at(data, |b| matches!(b, b'=' | b';'));
                    self.name.extend_from_slice(name);
                    data = end.map_or(&[], |(_, rest)| rest);
                    match end {
                        Some((b'=', _)) => self.place = Place::ValueStart,
                        Some(_) => self.field_ended(report)?,
                        None => {}
                    }
                }
                Place::ValueStart if byte == b'"' => {
                    self.place = Place::Quoted;
                    data = after;
                }
                Place::ValueStart => self.place = Place::Value,
                Place::Quoted => {
                    let (value, end) = split_at(data, |b| b == b'"');
                    self.value.extend_from_slice(value);
                    data = end.map_or(&[], |(_, rest)| rest);
                    if end.is_some() {
                        self.place = Place::Ignored;
                    }
                }
                Place::Value | Place::Ignored => {
                    let (value, end) = split_at(data, |b| b == b';');
                    if matches!(self.place, Place::Value) {
                        self.value.extend_from_slice(value);
                    }
                    data = end.map_or(&[], |(_, rest)| rest);
                    if end.is_some() {
                        self.field_ended(report)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Ends the last field.
    pub(crate) fn field_ended(
        &mut self,
        report: &mut impl FnMut(&[u8], &[u8]) -> Result<(), LimitKind>,
    ) -> Result<(), LimitKind> {
        self.place = Place::BeforeName;
        let name = decode(&mut self.name, false);
        let value = decode(&mut self.value, !self.keeps_plus);
        let result = report(name, value);
        self.name.clear();
        self.value.clear();
        result
    }

    /// Removes the beginning of an escape at the end, whose rest is not known.
    fn remove_cut_escape(&mut self) {
        let part = match self.place {
            Place::Name => &mut self.name,
            Place::Value | Place::Quoted => &mut self.value,
            Place::BeforeName | Place::ValueStart | Place::Ignored => return,
        };
        let len = match part.as_slice() {
            [whole @ .., b'%'] => whole.len(),
            [whole @ .., b'%', digit] if digit.is_ascii_hexdigit() => whole.len(),
            _ => return,
        };
        part.truncate(len);
    }
}

impl Decoder for HeaderValue {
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
        let result = self
            .read(data, &mut |name, value| {
                report_field(name, value, budget, sink)
            })
            .and(accepted);
        self.hit = result.err();
        result
    }

    /// Every byte fits somehow, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.hit.is_some() {
            self.remove_cut_escape();
        }
        let last = self.field_ended(&mut |name, value| report_field(name, value, budget, sink));
        match self.hit.or(last.err()) {
            Some(kind) => Outcome::Incomplete(kind),
            None => Outcome::Complete,
        }
    }
}

/// Counts and reports a field with a name that is in the input only once.
pub(crate) fn report_field(
    name: &[u8],
    value: &[u8],
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    budget.field()?;
    budget.output(name.len().saturating_add(value.len()))?;
    sink.field(name, value, ValueKind::Text);
    Ok(())
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// What is before the first byte that matches, then this byte and the rest.
pub(crate) fn split_at(data: &[u8], matches: impl Fn(u8) -> bool) -> (&[u8], Option<(u8, &[u8])>) {
    let at = data.iter().position(|&byte| matches(byte));
    match at.and_then(|at| data.split_at_checked(at)) {
        Some((before, [byte, rest @ ..])) => (before, Some((*byte, rest))),
        _ => (data, None),
    }
}

/// Decodes in place and returns the decoded part, which is never longer.
fn decode(data: &mut [u8], plus: bool) -> &[u8] {
    let is_encoded = |byte: &u8| *byte == b'%' || (plus && *byte == b'+');
    let Some(first) = data.iter().position(is_encoded) else {
        return data;
    };
    let (mut from, mut to) = (first, first);
    while let Some((&byte, after)) = data.get(from..).and_then(<[u8]>::split_first) {
        let escaped = match after {
            [high, low, ..] if byte == b'%' => hex(*high).zip(hex(*low)),
            _ => None,
        };
        let (decoded, len) = match escaped {
            Some((high, low)) => ((high << 4) | low, 3),
            None if plus && byte == b'+' => (b' ', 1),
            None => (byte, 1),
        };
        if let Some(place) = data.get_mut(to) {
            *place = decoded;
        }
        from = from.saturating_add(len);
        to = to.saturating_add(1);
    }
    data.get(..to).unwrap_or_default()
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}
