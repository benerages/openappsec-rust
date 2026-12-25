//! Fields in the form `name=value&name=value`, where brackets protect the separator.

use std::mem;

use crate::limits::bytes;
use crate::urlencoded::{outcome, report};
use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Splits pairs at `&`. Nothing is decoded.
///
/// - The first `=` ends the name. A field without `=` has an empty value.
/// - In a value, `{` and `[` add 1 to a counter, `}` and `]` take 1 away. An `&` ends the value
///   only if the counter is 0. It is kept for the whole input and can be negative.
/// - The end of the input reports a field too, also an empty one.
/// - Control characters that are no white space belong to the text like any other byte, but the
///   input counts as malformed from the first of them on.
///
/// After a limit was hit, `finish` still reports the beginning of the field where the input was
/// cut, as far as the budget allows.
#[derive(Debug, Default)]
pub struct Pairs {
    /// The name of the field that has not ended yet, and its value after that.
    open: Vec<u8>,
    /// Length of the name, once it has ended.
    name_len: Option<usize>,
    /// Opening brackets less closing ones in all values so far.
    brackets: i64,
    /// Number of input bytes before the next one.
    offset: u64,
    /// The first control character.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

impl Pairs {
    pub fn new() -> Self {
        Self::default()
    }

    fn byte(
        &mut self,
        byte: u8,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        match (byte, self.name_len) {
            (b'=', None) => {
                self.name_len = Some(self.open.len());
                return Ok(());
            }
            (b'&', None) => return self.field_ended(budget, sink),
            (b'&', Some(_)) if self.brackets == 0 => return self.field_ended(budget, sink),
            (b'{' | b'[', Some(_)) => self.brackets = self.brackets.saturating_add(1),
            (b'}' | b']', Some(_)) => self.brackets = self.brackets.saturating_sub(1),
            _ => {}
        }
        self.open.push(byte);
        Ok(())
    }

    fn field_ended(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        let name_len = mem::take(&mut self.name_len).unwrap_or(self.open.len());
        let (name, value) = self.open.split_at_checked(name_len).unwrap_or_default();
        let result = report(name, value, budget, sink);
        self.open.clear();
        result
    }
}

impl Decoder for Pairs {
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
        if self.malformed.is_none() {
            let control = data.iter().position(is_control);
            self.malformed = control.map(|at| self.offset.saturating_add(bytes(at)));
        }
        self.offset = self.offset.saturating_add(bytes(data.len()));
        let result = data
            .iter()
            .try_for_each(|byte| self.byte(*byte, budget, sink))
            .and(accepted);
        self.hit = result.err();
        result
    }

    /// Every byte fits somehow, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let last = self.field_ended(budget, sink);
        outcome(self.hit.or(last.err()), self.malformed)
    }
}

/// A control character that is no white space.
fn is_control(byte: &u8) -> bool {
    matches!(byte, 0..=0x08 | 0x0e..=0x1f)
}
