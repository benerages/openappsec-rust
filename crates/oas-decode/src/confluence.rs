//! Confluence macros.

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Decodes `{name:attribute=value|attribute=value}`.
///
/// - The path of a field is the name, a dot and the attribute. An attribute without `=` has an
///   empty value.
/// - Every byte is allowed in names and values, and nothing is decoded.
/// - The first `}` in an attribute or a value ends the macro. Nothing may follow it.
///
/// Nothing is decoded after the first byte that does not fit. After a limit was hit, `finish`
/// still reports the beginning of the value where the input was cut, as far as the budget allows.
/// If the input is malformed and a limit was hit, the outcome names the limit.
#[derive(Debug)]
pub struct Confluence {
    state: State,
    /// The name, from its end on with the dot, and then the attribute.
    path: Vec<u8>,
    /// Length of the name with its dot.
    name_len: usize,
    value: Vec<u8>,
    /// Number of input bytes before the ones that are decoded next.
    offset: u64,
    /// Where decoding stopped at a byte that does not fit.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

/// What the next byte belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Start,
    Name,
    Attribute,
    Value,
    End,
}

impl State {
    /// Whether the byte has a meaning here, or does not fit.
    fn is_special(self, byte: u8) -> bool {
        match self {
            Self::Name => matches!(byte, b':' | b'"'),
            Self::Attribute => matches!(byte, b'=' | b'|' | b'}'),
            Self::Value => matches!(byte, b'|' | b'}'),
            Self::Start | Self::End => true,
        }
    }
}

impl Confluence {
    pub fn new() -> Self {
        Self {
            state: State::Start,
            path: Vec::new(),
            name_len: 0,
            value: Vec::new(),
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
        while self.malformed.is_none() && !data.is_empty() {
            let end = data.iter().position(|byte| self.state.is_special(*byte));
            let (text, rest) = end
                .and_then(|at| data.split_at_checked(at))
                .unwrap_or((data, &[]));
            match self.state {
                State::Value => self.value.extend_from_slice(text),
                _ => self.path.extend_from_slice(text),
            }
            self.offset = self.offset.saturating_add(bytes(text.len()));
            let Some((&byte, after)) = rest.split_first() else {
                break;
            };
            self.state = match (self.state, byte) {
                (State::Start, b'{') => State::Name,
                (State::Name, b':') => {
                    self.path.push(b'.');
                    self.name_len = self.path.len();
                    State::Attribute
                }
                (State::Attribute, b'=') => State::Value,
                (State::Attribute | State::Value, b'|') => {
                    self.report(budget, sink)?;
                    State::Attribute
                }
                (State::Attribute | State::Value, b'}') => {
                    self.report(budget, sink)?;
                    State::End
                }
                _ => {
                    self.malformed = Some(self.offset);
                    break;
                }
            };
            self.offset = self.offset.saturating_add(1);
            data = after;
        }
        Ok(())
    }

    fn report(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        budget.field()?;
        budget.output(self.value.len())?;
        budget.repeat(self.path.len())?;
        sink.field(&self.path, &self.value, ValueKind::Text);
        self.path.truncate(self.name_len);
        self.value.clear();
        Ok(())
    }
}

impl Default for Confluence {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for Confluence {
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
            if self.malformed.is_none() && self.state == State::Value {
                // The outcome names the limit that was hit first.
                let _ = self.report(budget, sink);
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
