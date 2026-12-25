//! JSON inside a JSON string.

use crate::limits::bytes;
use crate::urlencoded::{outcome, report};
use crate::{Budget, Decoder, LimitKind, Outcome, Sink};

const NAME: &[u8] = b"json_unscreened";

/// Removes the escapes. Reports one field with the path `json_unscreened`.
///
/// - The first byte is taken as the opening quote, whatever it is. Other quotes without a
///   backslash are left out too.
/// - A backslash before a backslash or a quote is left out. Before any other byte it stays.
/// - If the input ends directly after the backslash of an escape, there is no field and the input
///   is malformed at its end.
///
/// After a limit was hit, `finish` still reports the beginning of the value, as far as the budget
/// allows. A backslash whose second byte is missing is left out of it.
#[derive(Debug, Default)]
pub struct ScreenedJson {
    state: State,
    /// The value so far, without the escapes.
    open: Vec<u8>,
    /// Number of input bytes so far.
    offset: u64,
    hit: Option<LimitKind>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// Before the first byte.
    #[default]
    Start,
    Text,
    /// After the backslash of an escape.
    Escape,
}

impl ScreenedJson {
    pub fn new() -> Self {
        Self::default()
    }

    fn byte(&mut self, byte: u8) {
        self.state = match (self.state, byte) {
            (State::Start, _) | (State::Text, b'"') => State::Text,
            (State::Text, b'\\') => State::Escape,
            (State::Escape, b'"' | b'\\') | (State::Text, _) => {
                self.open.push(byte);
                State::Text
            }
            (State::Escape, _) => {
                self.open.extend([b'\\', byte]);
                State::Text
            }
        };
    }
}

impl Decoder for ScreenedJson {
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
        for byte in data {
            self.byte(*byte);
        }
        self.offset = self.offset.saturating_add(bytes(data.len()));
        self.hit = accepted.err();
        accepted
    }

    /// Only the end can be missing, so it never stops before.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.hit.is_none() && self.state == State::Escape {
            return Outcome::Malformed {
                offset: self.offset,
            };
        }
        let reported = report(NAME, &self.open, budget, sink);
        outcome(self.hit.or(reported.err()), None)
    }
}
