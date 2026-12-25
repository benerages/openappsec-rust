//! Fields in the form `key=value&key=value`.

use crate::{Budget, LimitKind, Outcome, Sink, ValueKind};

/// Decodes URL-encoded fields.
///
/// - The first `=` ends the key. A field without `=` has an empty value.
/// - Nothing between two separators is a field with an empty key and an empty value. The same goes
///   for nothing before the first or after the last separator, and for empty input.
/// - `%XX` becomes a byte and `+` a space, in keys and values. An invalid `%` stays as it is, so
///   no input is malformed.
///
/// After a limit was hit, `finish` still reports the beginning of the field where the input was
/// cut, as far as the budget allows. An escape that is cut in the middle is left out of it. At the
/// normal end of the input, such an escape stays as it is.
#[derive(Debug)]
pub struct UrlEncoded {
    separator: u8,
    /// The undecoded beginning of a field whose end is not known yet. Fields with something to
    /// decode are decoded in here. The memory is kept to be used again.
    open: Vec<u8>,
    hit: Option<LimitKind>,
}

impl UrlEncoded {
    /// `separator` stands between two fields, such as `&`.
    pub fn new(separator: u8) -> Self {
        Self {
            separator,
            open: Vec::new(),
            hit: None,
        }
    }

    /// Decodes the next piece of input and reports each field that ends in it. After an error,
    /// further input is ignored and gives the same error.
    pub fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        let result = self.fields(data, budget, sink).and(accepted);
        self.hit = result.err();
        result
    }

    /// Reports the last field and says how decoding ended.
    pub fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.hit.is_some() {
            self.open.truncate(without_cut_escape(&self.open).len());
        }
        let last = report_encoded(&mut self.open, budget, sink);
        match self.hit.or(last.err()) {
            Some(kind) => Outcome::Incomplete(kind),
            None => Outcome::Complete,
        }
    }

    fn fields(
        &mut self,
        mut data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        while let Some((field, rest)) = split_once(data, self.separator) {
            data = rest;
            if self.open.is_empty() && !field.iter().any(is_encoded) {
                let (key, value) = split_once(field, b'=').unwrap_or((field, &[]));
                report(key, value, budget, sink)?;
            } else {
                self.open.extend_from_slice(field);
                let result = report_encoded(&mut self.open, budget, sink);
                self.open.clear();
                result?;
            }
        }
        self.open.extend_from_slice(data);
        Ok(())
    }
}

/// Decodes a field in place and reports it.
fn report_encoded(
    field: &mut [u8],
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    let key_len = split_once(field, b'=').map_or(field.len(), |(key, _)| key.len());
    let (key, value) = field.split_at_mut_checked(key_len).unwrap_or_default();
    // The first byte of the rest is the `=`.
    let value = value.get_mut(1..).unwrap_or_default();
    report(decode(key), decode(value), budget, sink)
}

fn report(
    key: &[u8],
    value: &[u8],
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    budget.field()?;
    budget.output(key.len().saturating_add(value.len()))?;
    sink.field(key, value, ValueKind::Text);
    Ok(())
}

fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = data.iter().position(|&b| b == separator)?;
    let (left, right) = data.split_at_checked(at)?;
    Some((left, right.get(1..)?))
}

fn is_encoded(byte: &u8) -> bool {
    matches!(byte, b'%' | b'+')
}

/// Removes a `%` or `%X` at the end, which can be the beginning of an escape.
fn without_cut_escape(data: &[u8]) -> &[u8] {
    match data {
        [whole @ .., b'%'] => whole,
        [whole @ .., b'%', digit] if digit.is_ascii_hexdigit() => whole,
        _ => data,
    }
}

/// Decodes in place and returns the decoded part, which is never longer.
fn decode(data: &mut [u8]) -> &[u8] {
    let Some(first) = data.iter().position(is_encoded) else {
        return data;
    };
    let (mut from, mut to) = (first, first);
    while let Some((&byte, after)) = data.get(from..).and_then(<[u8]>::split_first) {
        let (decoded, len) = match (byte, after) {
            (b'+', _) => (b' ', 1),
            (b'%', [high, low, ..]) => match (hex(*high), hex(*low)) {
                (Some(high), Some(low)) => ((high << 4) | low, 3),
                _ => (byte, 1),
            },
            _ => (byte, 1),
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
        .and_then(|v| u8::try_from(v).ok())
}
