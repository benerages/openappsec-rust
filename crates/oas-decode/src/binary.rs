//! Text in binary data.

use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Shorter runs are no text.
const MIN_RUN: usize = 10;

/// Reports the text that is found between other bytes.
///
/// - The only field has the path `text`. Its value is all runs of at least 10 bytes from 0x20 to
///   0x7E, joined without anything between them.
/// - It is reported at the end, also with an empty value. For empty input the path is empty too.
/// - The input is never malformed.
///
/// After a limit was hit, `finish` still reports the text up to there, as far as the budget
/// allows. A run that is cut before its tenth byte is left out of it.
#[derive(Debug, Default)]
pub struct BinaryText {
    /// The text so far, and at its end the run that has not ended.
    text: Vec<u8>,
    /// Length of the run that has not ended.
    run: usize,
    /// There was a byte of input, also if a limit kept it out.
    has_input: bool,
    hit: Option<LimitKind>,
}

impl BinaryText {
    pub fn new() -> Self {
        Self::default()
    }

    fn end_run(&mut self) {
        if self.run < MIN_RUN {
            let len = self.text.len().saturating_sub(self.run);
            self.text.truncate(len);
        }
        self.run = 0;
    }
}

impl Decoder for BinaryText {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        self.has_input |= !data.is_empty();
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        let runs = data.split(|byte| !(b' '..=b'~').contains(byte));
        for (at, run) in runs.enumerate() {
            // The byte between two runs ends the first one.
            if at > 0 {
                self.end_run();
            }
            self.text.extend_from_slice(run);
            self.run = self.run.saturating_add(run.len());
        }
        self.hit = accepted.err();
        accepted
    }

    /// Every byte fits, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        self.end_run();
        let path: &[u8] = if self.has_input { b"text" } else { b"" };
        let result = budget
            .field()
            .and_then(|()| budget.output(self.text.len()))
            .and_then(|()| budget.repeat(path.len()));
        if result.is_ok() {
            sink.field(path, &self.text, ValueKind::Text);
        }
        match self.hit.or(result.err()) {
            Some(kind) => Outcome::Incomplete(kind),
            None => Outcome::Complete,
        }
    }
}
