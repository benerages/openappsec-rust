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
/// cut, as far as the budget allows.
#[derive(Debug)]
pub struct UrlEncoded {
    separator: u8,
    /// The undecoded beginning of a field whose end is not known yet.
    open: Vec<u8>,
    decoder: FieldDecoder,
    hit: Option<LimitKind>,
}

impl UrlEncoded {
    /// `separator` stands between two fields, such as `&`.
    pub fn new(separator: u8) -> Self {
        Self {
            separator,
            open: Vec::new(),
            decoder: FieldDecoder::default(),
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
        let last = self.decoder.report(&self.open, budget, sink);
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
            if self.open.is_empty() {
                self.decoder.report(field, budget, sink)?;
            } else {
                self.open.extend_from_slice(field);
                let result = self.decoder.report(&self.open, budget, sink);
                self.open.clear();
                result?;
            }
        }
        self.open.extend_from_slice(data);
        Ok(())
    }
}

/// Decodes whole fields. The buffers are kept to be used again.
#[derive(Debug, Default)]
struct FieldDecoder {
    key: Vec<u8>,
    value: Vec<u8>,
}

impl FieldDecoder {
    fn report(
        &mut self,
        field: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        budget.field()?;
        let (key, value) = split_once(field, b'=').unwrap_or((field, &[]));
        let key = decode(key, &mut self.key);
        let value = decode(value, &mut self.value);
        budget.output(key.len().saturating_add(value.len()))?;
        sink.field(key, value, ValueKind::Text);
        Ok(())
    }
}

fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = data.iter().position(|&b| b == separator)?;
    let (left, right) = data.split_at_checked(at)?;
    Some((left, right.get(1..)?))
}

/// Returns `raw` itself if there is nothing to decode, else the content of `buffer`.
fn decode<'a>(raw: &'a [u8], buffer: &'a mut Vec<u8>) -> &'a [u8] {
    let is_plain = |b: &u8| !matches!(b, b'%' | b'+');
    if raw.iter().all(is_plain) {
        return raw;
    }
    buffer.clear();
    let mut rest = raw;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match (byte, after) {
            (b'+', _) => buffer.push(b' '),
            (b'%', [high, low, after @ ..]) => match (hex(*high), hex(*low)) {
                (Some(high), Some(low)) => {
                    buffer.push((high << 4) | low);
                    rest = after;
                }
                _ => buffer.push(byte),
            },
            _ => buffer.push(byte),
        }
    }
    buffer
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|v| u8::try_from(v).ok())
}
