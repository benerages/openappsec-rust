//! `%XX` in one value.

use crate::limits::bytes;
use crate::urlencoded::{decode, outcome, report, without_cut_escape};
use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

/// Decodes `%XX`. Reports one field with an empty path.
///
/// - `+` stays, and so does a `%` that begins no escape.
/// - Control characters and bytes from 0x80 on are decoded like any other byte, but the input
///   counts as malformed from the first of them on.
///
/// After a limit was hit, `finish` still reports the beginning of the value, as far as the budget
/// allows. An escape that is cut in the middle is left out of it. At the normal end of the input,
/// such an escape stays as it is.
#[derive(Debug, Default)]
pub struct Percent {
    /// The undecoded input.
    open: Vec<u8>,
    /// The first byte that has to be escaped.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

impl Percent {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Decoder for Percent {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        if self.malformed.is_none() {
            let raw = data.iter().position(|byte| !(b' '..=0x7f).contains(byte));
            self.malformed = raw.map(|at| bytes(self.open.len()).saturating_add(bytes(at)));
        }
        self.open.extend_from_slice(data);
        self.hit = accepted.err();
        accepted
    }

    /// Every byte fits somehow, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.hit.is_some() {
            self.open.truncate(without_cut_escape(&self.open).len());
        }
        let value = decode(&mut self.open, true, false);
        let reported = report(b"", value, budget, sink);
        outcome(self.hit.or(reported.err()), self.malformed)
    }
}
