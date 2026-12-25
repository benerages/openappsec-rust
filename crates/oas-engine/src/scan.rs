//! Searches one value for signs of an attack.

use std::collections::BTreeMap;

use oas_decode::{Budget, LimitKind, Location, Outcome, Split};

use crate::{Signatures, ValueWork};

/// The place of a value, as far as the search depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Url,
    Referer,
    Header,
    Cookie,
    Other,
}

impl From<Location> for Stage {
    fn from(location: Location) -> Self {
        match location {
            Location::Url => Self::Url,
            Location::Referer => Self::Referer,
            Location::Header => Self::Header,
            Location::Cookie => Self::Cookie,
            Location::UrlParam | Location::RefererParam | Location::Body => Self::Other,
        }
    }
}

/// A value and what is known about it.
#[derive(Clone, Copy, Debug)]
pub struct Sample<'a> {
    pub value: &'a [u8],
    pub stage: Stage,
    pub binary: bool,
    pub split: Option<Split>,
}

/// What was found in a value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub keywords: Vec<Vec<u8>>,
    pub regexes: Vec<Vec<u8>>,
    /// The matched texts for each pattern name.
    pub patterns: BTreeMap<String, Vec<Vec<u8>>>,
    /// The value without its escapes.
    pub unescaped: Vec<u8>,
}

#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// `Some` if the value is suspicious, also without a keyword.
    pub findings: Option<Findings>,
    /// `Complete` or `Incomplete`, never `Malformed`.
    pub outcome: Outcome,
}

/// Memory that is used again for each value.
#[derive(Debug, Default)]
pub struct Scratch {}

impl Scratch {
    /// The names of the steps that ran for the last value.
    pub fn steps(&self) -> &[&'static str] {
        &[] // Stub: task 21
    }
}

// Switch: task 31. `ValueWork::Bounded` acts like `Unbounded`.
pub fn scan(
    _sample: &Sample<'_>,
    _sigs: &Signatures,
    _work: ValueWork,
    _scratch: &mut Scratch,
    _budget: &mut Budget,
) -> Scan {
    // Stub: task 21
    Scan {
        findings: None,
        outcome: Outcome::Incomplete(LimitKind::Work),
    }
}

/// Searches a part of a response.
pub fn scan_response(_value: &[u8], _sigs: &Signatures, _budget: &mut Budget) -> Scan {
    // Stub: task 21
    Scan {
        findings: None,
        outcome: Outcome::Incomplete(LimitKind::Work),
    }
}
