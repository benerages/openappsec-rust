//! Shows what an inspection does. It cannot change the result.

use oas_decode::Leaf;

use crate::{FieldScore, Scan};

/// What is scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanOf {
    Name,
    Value,
}

/// Why a value is not scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    OwnCookie,
    AnalyticsCookie,
    FixedFinding,
}

/// Sees every step. All methods do nothing by default.
pub trait Trace {
    fn value(&mut self, _leaf: &Leaf<'_>, _rescan: bool) {}
    fn skipped(&mut self, _why: SkipReason) {}
    fn scan(&mut self, _of: ScanOf, _input: &[u8], _result: &Scan) {}
    fn scored(&mut self, _score: &FieldScore, _accepted: Option<bool>) {}
}

pub struct NoTrace;

impl Trace for NoTrace {}
