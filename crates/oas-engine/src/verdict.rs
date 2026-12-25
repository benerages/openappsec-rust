//! From the findings to the verdict.

use std::collections::BTreeSet;

use crate::{Finding, Reputation, Standing, StateEvent};

/// What the verdict is about.
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    pub source: &'a [u8],
    pub user_agent: &'a [u8],
    /// From `normalise_uri`.
    pub uri: &'a [u8],
    pub best: Option<&'a Finding>,
    /// No limit was hit so far.
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    AfterHeaders,
    Final,
}

/// The least confidence that is enough to block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Critical,
    High,
    Medium,
}

/// What happens to a request that was not examined completely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhenIncomplete {
    Report,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub enabled: bool,
    /// `None`: nothing is blocked because of its score.
    pub prevent: Option<Confidence>,
    pub log_all: bool,
    pub incomplete: WhenIncomplete,
}

/// Exceptions that match the whole request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestExceptions {
    pub accept: bool,
    pub reject: bool,
    pub no_log: bool,
    pub ids: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Threat {
    None,
    Info,
    Low,
    Medium,
    High,
}

/// What decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Score,
    Incomplete,
    Rejected,
    Accepted,
    Off,
}

#[must_use]
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub block: bool,
    pub threat: Threat,
    pub cause: Cause,
    pub final_score: f64,
    pub standing: Standing,
    pub fp_factor: f64,
    pub mean: f64,
    pub variance: f64,
    pub log: bool,
    pub force_log: bool,
    pub complete: bool,
}

/// What `commit` of `oas-learn` has to apply, in this order.
#[must_use]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Effects {
    pub events: Vec<StateEvent>,
}

/// Judges without changing the state.
pub fn evaluate(
    _state: &dyn Reputation,
    _evidence: &Evidence<'_>,
    rules: &Rules,
    _exceptions: &RequestExceptions,
    _phase: Phase,
) -> (Verdict, Effects) {
    // Stub: task 19
    // Switch: task 27. `WhenIncomplete::Block` acts like `Report`.
    let verdict = Verdict {
        block: rules.enabled && rules.prevent.is_some(),
        threat: Threat::High,
        cause: Cause::Incomplete,
        final_score: 10.0,
        standing: Standing {
            relative: 10.0,
            absolute: 100.0,
        },
        fp_factor: 10.0,
        mean: 40.0,
        variance: 100.0,
        log: true,
        force_log: false,
        complete: false,
    };
    (verdict, Effects::default())
}
