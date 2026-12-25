//! The request and what the engine says about it.

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::{LimitKind, Limits, Location, Skipped};

use crate::{FieldScore, Findings, Learned, Model, Switches};

/// A request without its body.
#[derive(Clone, Copy, Debug)]
pub struct RequestHead<'a> {
    pub method: &'a [u8],
    pub uri: &'a [u8],
    /// In order of arrival, with repeats.
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

/// What the exceptions say about one finding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldRule {
    /// The id of the exception that drops the finding.
    pub ignore: Option<String>,
    pub ignored_indicators: BTreeSet<Vec<u8>>,
}

/// Exceptions for one field. `oas-policy` implements this in phase 4.
pub trait FieldExceptions {
    /// The value is scanned all the same. `true` only means that it teaches nothing: no
    /// `ParamHit`, no `TypeSample`.
    fn skips(&self, location: Location, name: &[u8], value: &[u8]) -> bool;
    fn rule(&self, location: Location, name: &[u8], findings: &Findings) -> FieldRule;
}

pub struct NoExceptions;

impl FieldExceptions for NoExceptions {
    fn skips(&self, _location: Location, _name: &[u8], _value: &[u8]) -> bool {
        false
    }

    fn rule(&self, _location: Location, _name: &[u8], _findings: &Findings) -> FieldRule {
        FieldRule::default()
    }
}

/// Everything besides the request that the result depends on. Read only.
#[derive(Clone, Copy)]
pub struct Engine<'a> {
    pub model: &'a Model,
    pub learned: &'a dyn Learned,
    pub exceptions: &'a dyn FieldExceptions,
    pub limits: Limits,
    pub switches: Switches,
    /// Also reports findings with a score that is too low to matter.
    pub any_score: bool,
}

/// A suspicious value.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub location: Location,
    pub name: Vec<u8>,
    pub text: Vec<u8>,
    pub score: FieldScore,
    /// The matched texts for each pattern name.
    pub patterns: BTreeMap<String, Vec<Vec<u8>>>,
    pub attack_types: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Limit(LimitKind),
    SkippedContent(Skipped),
}

/// Something that was not examined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub location: Location,
    pub name: Vec<u8>,
    pub reason: Reason,
}

/// What others can learn from the request.
#[derive(Clone, Debug, PartialEq)]
pub enum ScanEvent {
    Indicators {
        key: Vec<u8>,
        keywords: Vec<Vec<u8>>,
    },
    ParamHit {
        key: Vec<u8>,
    },
    TypeSample {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Detection {
        location: Location,
        name: Vec<u8>,
        score: f64,
    },
    ExceptionUsed {
        id: String,
        score: f64,
        score_unfiltered: f64,
    },
    CsrfToken {
        location: Location,
        value: Vec<u8>,
    },
}

/// The result for one request.
#[must_use]
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// The best finding in URL and headers.
    pub best_after_head: Option<Finding>,
    pub best: Option<Finding>,
    /// In the order of the scans.
    pub events: Vec<ScanEvent>,
    pub gaps: Vec<Gap>,
}

impl Report {
    /// Whether no limit was hit. Skipped content does not count.
    pub fn is_complete(&self) -> bool {
        let mut reasons = self.gaps.iter().map(|gap| gap.reason);
        !reasons.any(|reason| matches!(reason, Reason::Limit(_)))
    }
}
