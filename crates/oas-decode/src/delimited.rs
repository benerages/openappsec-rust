//! Lists.

use crate::limits::bytes;
use crate::urlencoded::outcome;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Reports the parts between separators, all with the same path.
///
/// - Every separator ends a part, except one at the very start. The end of the input ends a part
///   too, also an empty one.
/// - Input without a separator is no list. It gives no field and is malformed at its end.
/// - Nothing is decoded, and every byte is allowed.
///
/// After a limit was hit, `finish` still reports the beginning of the part where the input was
/// cut, as far as the budget allows, but only if there was a separator before.
#[derive(Debug)]
pub struct Delimited {
    separator: u8,
    name: &'static [u8],
    /// The beginning of a part whose end is not known yet.
    open: Vec<u8>,
    /// Number of input bytes so far.
    offset: u64,
    has_separator: bool,
    hit: Option<LimitKind>,
}

impl Delimited {
    pub fn new(separator: u8, name: &'static [u8]) -> Self {
        Self {
            separator,
            name,
            open: Vec::new(),
            offset: 0,
            has_separator: false,
            hit: None,
        }
    }

    fn parts(
        &mut self,
        mut data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if self.offset == 0
            && let Some(after) = data.strip_prefix(&[self.separator])
        {
            self.has_separator = true;
            data = after;
        }
        let separator = self.separator;
        let mut parts = data.split(|byte| *byte == separator);
        // What follows the last separator is still open.
        let open = parts.next_back().unwrap_or_default();
        for part in parts {
            self.has_separator = true;
            if self.open.is_empty() {
                self.report(part, budget, sink)?;
            } else {
                self.open.extend_from_slice(part);
                let result = self.report(&self.open, budget, sink);
                self.open.clear();
                result?;
            }
        }
        self.open.extend_from_slice(open);
        Ok(())
    }

    fn report(
        &self,
        part: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        budget.field()?;
        budget.output(part.len())?;
        budget.repeat(self.name.len())?;
        sink.field(self.name, part, ValueKind::Text);
        Ok(())
    }
}

impl Decoder for Delimited {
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
        let result = self.parts(data, budget, sink).and(accepted);
        self.offset = self.offset.saturating_add(bytes(data.len()));
        self.hit = result.err();
        result
    }

    /// Only the end shows that the input is no list, so it never stops before.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if !self.has_separator {
            return outcome(self.hit, Some(self.offset));
        }
        let last = self.report(&self.open, budget, sink);
        outcome(self.hit.or(last.err()), None)
    }
}
