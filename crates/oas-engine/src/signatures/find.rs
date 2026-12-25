//! Runs the patterns.

use oas_decode::{Budget, LimitKind, Outcome};

use crate::signatures::{Gate, List, PatternId};
use crate::{Findings, Signatures};

#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    pub id: PatternId,
    pub name: &'a str,
    /// The text that was found, or the lower case word of a literal pattern.
    pub value: &'a [u8],
}

pub trait MatchSink {
    fn matched(&mut self, m: &Match<'_>);
}

/// Runs a list in its order. Without a gate every pattern runs. The outcome is `Complete` or
/// `Incomplete`, never `Malformed`.
pub fn find(
    _sigs: &Signatures,
    _list: List,
    _gate: Option<&Gate>,
    _value: &[u8],
    _budget: &mut Budget,
    _sink: &mut dyn MatchSink,
) -> Outcome {
    Outcome::Incomplete(LimitKind::Work) // Stub: task 16
}

/// Adds a match to the findings.
pub fn record(_m: &Match<'_>, _long: bool, _binary: bool, _sigs: &Signatures, _out: &mut Findings) {
    // Stub: task 16
}

impl Signatures {
    /// The kinds of attack that a pattern name stands for.
    pub fn attack_types(&self, _pattern_name: &str) -> &[String] {
        &[] // Stub: task 16
    }
}
