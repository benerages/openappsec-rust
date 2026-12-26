//! Compares whole requests with the C++ agent.
//!
//! The levels and the results are described in `docs/behaviour/request.md`. [`compare_recorded`]
//! is a pure function of the answer of C++ and of what the engine did. [`compare_request`] records
//! that and calls it.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};
use std::path::Path;

use oas_decode::{
    Budget, ContentType, Leaf, LimitKind, Limits, Location, Outcome, Skipped, Window, detect,
};
use oas_engine::{
    Cause, Confidence, Engine, Evidence, FieldExceptions, FieldRule, FieldScore, Finding, Findings,
    Hit, Learned, Model, NoExceptions, NothingLearned, Phase, Reason, RequestExceptions,
    RequestHead, Sample, Scan, ScanOf, Scratch, SkipReason, Stage, Switches, Threat, Trace,
    Verdict, evaluate, normalise_uri, scan, score_field,
};
use oas_learn::{AssetState, Client, CommitMode, commit, process};

use crate::compare::Allowed;
use crate::judge::rules;
use crate::oracle::{
    Answers, Best, JsonLines, Kind, LimitAction, OracleRequest, Place, Record, ScanRecord, Scored,
    Stage2, Verdicts,
};
use crate::policy::{Keys, TestPolicy};
use crate::request_rules;
use crate::requests::{RequestCase, increase, location};

/// Two numbers are equal if they differ by at most this part of their size.
const TOLERANCE: f64 = 1e-9;
/// The final scores at which the threat changes.
const THRESHOLDS: [f64; 3] = [1.0, 3.0, 6.0];
/// C++ divides a value only from this length on.
const MIN_PART_BYTES: usize = 16_384;
/// Each longer value has parts on both sides.
const PART_BYTES: usize = 65_536;
/// The only entry that allows a higher score for the same input.
const SCORE_KEY_NUL: &str = "score-key-nul";
/// So many differences are kept, the others are only counted.
const KEPT: usize = 20;

/// What is compared, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Values,
    Scans,
    Scores,
    Best,
    Stage2,
    Verdict,
}

/// The result for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestResult {
    Equal,
    /// No level differs, but nothing in the answer of C++ says that the joined records are one
    /// value. See [`has_doubtful_parts`].
    DoubtfulParts,
    /// Listed differences explain everything.
    Explained(BTreeSet<&'static str>),
    Differs {
        first: Level,
        /// For values, scans and scores the index of the value, where the parts of a long value
        /// count as one. For the best finding and stage 2: 0 after the headers, 1 at the end. For
        /// the verdict: 0 critical, 1 high, 2 medium.
        at: usize,
    },
    /// Rounding decides about the threat.
    NearThreshold,
    OverALimit(LimitKind),
    /// The answer of C++ says nothing about the request.
    Unusable,
}

/// The numbers of one verdict.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Numbers {
    pub threat: Threat,
    pub final_score: f64,
    pub reputation: f64,
    pub fp_factor: f64,
}

impl From<&Verdict> for Numbers {
    fn from(verdict: &Verdict) -> Self {
        Self {
            threat: verdict.threat,
            final_score: verdict.final_score,
            reputation: verdict.standing.relative,
            fp_factor: verdict.fp_factor,
        }
    }
}

impl From<&Stage2> for Numbers {
    fn from(stage2: &Stage2) -> Self {
        Self {
            threat: stage2.threat,
            final_score: stage2.final_score,
            reputation: stage2.reputation,
            fp_factor: stage2.fp_factor,
        }
    }
}

/// What the engine did with one request.
#[derive(Clone, Debug, PartialEq)]
pub struct Recorded {
    /// In the order of the scans.
    pub values: Vec<RecordedValue>,
    /// The best finding after the headers.
    pub best_head: Option<Finding>,
    /// `None` also if the request ended after the headers.
    pub best_end: Option<Finding>,
    pub head: Option<Numbers>,
    pub end: Option<Numbers>,
    pub verdicts: Verdicts,
    /// The first limit that was hit.
    pub limit: Option<LimitKind>,
}

/// A value, or a part of a long one.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedValue {
    pub location: Location,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    /// Which part of the value it is.
    pub window: Window,
    pub rescan: bool,
    pub skipped: Option<SkipReason>,
    pub scans: Vec<RecordedScan>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecordedScan {
    pub of: ScanOf,
    pub findings: Option<Findings>,
    pub scored: Option<FieldScore>,
}

/// What the engine finds in one input that C++ scanned.
#[derive(Clone, Debug, PartialEq)]
pub struct Replayed {
    pub findings: Option<Findings>,
    /// The score of the findings that C++ has for the input.
    pub scored: Option<FieldScore>,
}

/// A request with a difference, for the rules.
#[derive(Clone, Copy, Debug)]
pub struct RequestDifference<'a> {
    pub case: &'a RequestCase,
    pub cpp: &'a OracleRequest,
    pub ours: &'a Recorded,
    pub first: Level,
    pub at: usize,
}

/// The listed differences and their rules.
pub trait Explain {
    /// The entries that account for every difference in the list of values. Empty if something is
    /// left.
    fn explain(&self, difference: &RequestDifference<'_>) -> BTreeSet<&'static str>;
    /// Whether an entry is listed.
    fn allows(&self, id: &str) -> bool;
}

/// The entries of `docs/differences`. Their rules need to know what the engine was run with.
struct Listed<'a> {
    allowed: &'a Allowed,
    setup: &'a Setup<'a>,
}

impl Explain for Listed<'_> {
    fn explain(&self, difference: &RequestDifference<'_>) -> BTreeSet<&'static str> {
        request_rules::explain(difference, self.allowed, self.setup)
    }

    fn allows(&self, id: &str) -> bool {
        self.allowed.contains(id)
    }
}

/// The findings and the score of one scan, from either side.
#[derive(Clone, Copy)]
struct ScanView<'a> {
    of: ScanOf,
    found: Option<Found<'a>>,
    scored: Option<ScoreView<'a>>,
}

#[derive(Clone, Copy)]
struct Found<'a> {
    keywords: &'a [Vec<u8>],
    regexes: &'a [Vec<u8>],
    patterns: &'a BTreeMap<String, Vec<Vec<u8>>>,
}

#[derive(Clone, Copy)]
struct ScoreView<'a> {
    keywords: &'a [Vec<u8>],
    filtered: &'a [Vec<u8>],
    scored: &'a [Vec<u8>],
    pairs: &'a [Vec<u8>],
    parts: &'a [f64],
    score: f64,
    score_unfiltered: f64,
}

impl<'a> From<&'a ScanRecord> for ScanView<'a> {
    fn from(scan: &'a ScanRecord) -> Self {
        Self {
            of: scan.of,
            found: scan.suspicious.then_some(Found {
                keywords: &scan.keywords,
                regexes: &scan.regexes,
                patterns: &scan.patterns,
            }),
            scored: scan.scored.as_ref().map(ScoreView::from),
        }
    }
}

impl<'a> From<&'a RecordedScan> for ScanView<'a> {
    fn from(scan: &'a RecordedScan) -> Self {
        Self {
            of: scan.of,
            found: scan.findings.as_ref().map(Found::from),
            scored: scan.scored.as_ref().map(ScoreView::from),
        }
    }
}

impl<'a> From<&'a Findings> for Found<'a> {
    fn from(findings: &'a Findings) -> Self {
        Self {
            keywords: &findings.keywords,
            regexes: &findings.regexes,
            patterns: &findings.patterns,
        }
    }
}

impl<'a> From<&'a Scored> for ScoreView<'a> {
    fn from(scored: &'a Scored) -> Self {
        Self {
            keywords: &scored.keywords,
            filtered: &scored.filtered,
            scored: &scored.after_filter,
            pairs: &scored.pairs,
            parts: &scored.parts,
            score: scored.score,
            score_unfiltered: scored.score_unfiltered,
        }
    }
}

impl<'a> From<&'a FieldScore> for ScoreView<'a> {
    fn from(score: &'a FieldScore) -> Self {
        Self {
            keywords: &score.keywords,
            filtered: &score.filtered,
            scored: &score.scored,
            pairs: &score.pairs,
            parts: &score.parts,
            score: score.score,
            score_unfiltered: score.score_unfiltered,
        }
    }
}

/// The same lists, in any order. Every occurrence counts.
fn same_words(one: &[Vec<u8>], other: &[Vec<u8>]) -> bool {
    let sorted = |words: &[Vec<u8>]| {
        let mut words = words.to_vec();
        words.sort();
        words
    };
    one.len() == other.len() && (one == other || sorted(one) == sorted(other))
}

fn is_close(one: f64, other: f64) -> bool {
    let size = one.abs().max(other.abs());
    one == other || (size.is_finite() && (one - other).abs() <= TOLERANCE * size)
}

fn same_found(cpp: Option<Found<'_>>, ours: Option<Found<'_>>) -> bool {
    match (cpp, ours) {
        (None, None) => true,
        (Some(cpp), Some(ours)) => {
            let names = cpp.patterns.keys().eq(ours.patterns.keys());
            let mut texts = cpp.patterns.values().zip(ours.patterns.values());
            same_words(cpp.keywords, ours.keywords)
                && same_words(cpp.regexes, ours.regexes)
                && names
                && texts.all(|(cpp, ours)| same_words(cpp, ours))
        }
        _ => false,
    }
}

/// How two scores compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScoreMatch {
    Same,
    /// Ours is higher, and C++ has a key with a NUL byte or an empty one.
    HigherWithNul,
    Different,
}

fn match_scores(cpp: Option<ScoreView<'_>>, ours: Option<ScoreView<'_>>) -> ScoreMatch {
    let (cpp, ours) = match (cpp, ours) {
        (None, None) => return ScoreMatch::Same,
        (Some(cpp), Some(ours)) => (cpp, ours),
        _ => return ScoreMatch::Different,
    };
    let is_same = same_words(cpp.keywords, ours.keywords)
        && same_words(cpp.filtered, ours.filtered)
        && same_words(cpp.scored, ours.scored)
        && cpp.pairs == ours.pairs
        && cpp.parts.len() == ours.parts.len();
    if !is_same {
        return ScoreMatch::Different;
    }
    let scores = [
        (cpp.score, ours.score),
        (cpp.score_unfiltered, ours.score_unfiltered),
    ];
    let parts: Vec<_> = cpp
        .parts
        .iter()
        .copied()
        .zip(ours.parts.iter().copied())
        .collect();
    let mut all = scores.iter().chain(&parts);
    if all.all(|(cpp, ours)| is_close(*cpp, *ours)) {
        return ScoreMatch::Same;
    }
    // A pair has the name of both words with a space between them. No scored word has a space, but
    // a keyword can have one.
    let has_nul = |word: &[u8]| word.is_empty() || word.contains(&0);
    let has_word_with_nul = |pair: &Vec<u8>| pair.split(|byte| *byte == b' ').any(has_nul);
    let is_higher = |(cpp, ours): &(f64, f64)| ours > cpp && !is_close(*cpp, *ours);
    let is_allowed = |pair: &(f64, f64)| is_higher(pair) || is_close(pair.0, pair.1);
    // First the parts of the words, then those of the pairs.
    let words = cpp.scored.iter().map(|word| has_nul(word));
    let mut keys = words.chain(cpp.pairs.iter().map(has_word_with_nul));
    let has_allowed_parts = parts.iter().all(|pair| {
        let has_nul = keys.next().unwrap_or(false);
        is_close(pair.0, pair.1) || (has_nul && is_higher(pair))
    });
    let mut keys = [cpp.keywords, cpp.filtered, cpp.scored]
        .into_iter()
        .flatten();
    if keys.any(|key| has_nul(key))
        && scores.iter().any(is_higher)
        && scores.iter().all(is_allowed)
        && has_allowed_parts
    {
        ScoreMatch::HigherWithNul
    } else {
        ScoreMatch::Different
    }
}

/// A value as a whole, from either side.
struct Whole<'a> {
    is_body: bool,
    rescan: bool,
    location: &'a str,
    name: &'a [u8],
    value: Cow<'a, [u8]>,
    kind: Kind,
    /// It was divided, or it can have been.
    is_long: bool,
    /// Another part can follow.
    is_open: bool,
    /// How many records it has.
    records: usize,
    /// All records with bytes have the same kinds of scans.
    has_same_kinds: bool,
    scans: Vec<ScanView<'a>>,
}

impl<'a> From<&'a Record> for Whole<'a> {
    fn from(record: &'a Record) -> Self {
        Self {
            is_body: record.stage == Place::Body,
            rescan: record.rescan,
            location: &record.location,
            name: &record.name,
            value: Cow::Borrowed(&record.value),
            kind: record.kind,
            is_long: record.value.len() >= MIN_PART_BYTES,
            is_open: record.value.len() >= MIN_PART_BYTES,
            records: 1,
            has_same_kinds: true,
            scans: record.scans.iter().map(ScanView::from).collect(),
        }
    }
}

impl<'a> From<&'a RecordedValue> for Whole<'a> {
    fn from(value: &'a RecordedValue) -> Self {
        Self {
            is_body: value.location == Location::Body,
            rescan: value.rescan,
            location: value.location.name(),
            name: &value.name,
            value: Cow::Borrowed(&value.value),
            kind: match value.skipped {
                None => Kind::Scanned,
                Some(SkipReason::FixedFinding) => Kind::Fixed,
                Some(SkipReason::OwnCookie | SkipReason::AnalyticsCookie) => Kind::CookieSkipped,
            },
            is_long: value.value.len() >= MIN_PART_BYTES,
            is_open: matches!(value.window, Window::First | Window::Middle),
            records: 1,
            has_same_kinds: true,
            scans: value.scans.iter().map(ScanView::from).collect(),
        }
    }
}

impl Whole<'_> {
    fn is_same_field(&self, other: &Self) -> bool {
        (self.is_body, self.rescan, self.location, self.name)
            == (other.is_body, other.rescan, other.location, other.name)
    }

    fn is_same_value(&self, other: &Self) -> bool {
        self.is_same_field(other) && self.value == other.value
    }

    /// The scans that count. The parts of a long value can have other borders on each side, so
    /// their number says nothing, and a part without a finding is left out.
    fn scans(&self, is_long: bool) -> Vec<&ScanView<'_>> {
        let scans = self.scans.iter();
        scans
            .filter(|scan| !is_long || scan.found.is_some())
            .collect()
    }

    fn has_scan_of(&self, of: ScanOf) -> bool {
        self.scans.iter().any(|scan| scan.of == of)
    }

    /// Whether there is a scan of a name and one of a value.
    fn kinds(&self) -> [bool; 2] {
        [ScanOf::Name, ScanOf::Value].map(|of| self.has_scan_of(of))
    }

    /// Whether fewer records are enough for so many bytes. Then the last one can be another value.
    fn is_doubtful(&self) -> bool {
        self.records > self.value.len().div_ceil(PART_BYTES).max(1)
    }

    fn has_same_scans(&self, other: &Self) -> bool {
        // The two sides record a fixed finding in different ways.
        if self.kind != other.kind || self.kind != Kind::Scanned {
            return self.kind == other.kind;
        }
        if self.kinds() != other.kinds() || !self.has_same_kinds || !other.has_same_kinds {
            return false;
        }
        let is_long = self.is_long || other.is_long;
        let (cpp, ours) = (self.scans(is_long), other.scans(is_long));
        let mut pairs = cpp.iter().zip(&ours);
        cpp.len() == ours.len()
            && pairs.all(|(cpp, ours)| cpp.of == ours.of && same_found(cpp.found, ours.found))
    }

    /// `with_nul` allows what the entry for keys with a NUL byte allows.
    fn has_same_scores(&self, other: &Self, with_nul: bool) -> bool {
        if self.kind != Kind::Scanned {
            return true;
        }
        let is_long = self.is_long || other.is_long;
        let (cpp, ours) = (self.scans(is_long), other.scans(is_long));
        let mut pairs = cpp.iter().zip(&ours);
        pairs.all(|(cpp, ours)| match match_scores(cpp.scored, ours.scored) {
            ScoreMatch::Same => true,
            ScoreMatch::HigherWithNul => with_nul,
            ScoreMatch::Different => false,
        })
    }
}

/// Joins the parts of long values. `continues` gets the index of the last value, the value so far,
/// the next record of the same field and all records after it.
fn join<'a>(
    values: impl Iterator<Item = Whole<'a>>,
    continues: impl Fn(usize, &Whole<'a>, &Whole<'a>, &[Whole<'a>]) -> bool,
) -> Vec<Whole<'a>> {
    let mut joined = Vec::<Whole<'a>>::new();
    let mut values = values.collect::<Vec<_>>().into_iter();
    while let Some(value) = values.next() {
        let at = joined.len().saturating_sub(1);
        match joined.last_mut() {
            Some(last)
                if last.is_open
                    && last.kind == Kind::Scanned
                    && value.kind == Kind::Scanned
                    && last.is_same_field(&value)
                    && continues(at, last, &value, values.as_slice()) =>
            {
                last.has_same_kinds &= value.value.is_empty() || value.kinds() == last.kinds();
                last.value.to_mut().extend_from_slice(&value.value);
                last.scans.extend(value.scans);
                last.is_open = value.is_open;
                last.records = last.records.saturating_add(1);
            }
            _ => joined.push(value),
        }
    }
    joined
}

/// Joins the values of both sides.
///
/// Rust marks the last part of a value. C++ records a value from 16,384 bytes on in consecutive
/// parts with the same location and name. The borders depend on how the data arrived, and nothing
/// marks the end. So the parts are joined up to the length of the value of Rust at the same place.
/// The last part of C++ can be empty: a value of 16,384 bytes can have a part with all bytes and
/// one with none. It is the last part only if C++ has more empty records there than Rust has empty
/// values.
///
/// Two values of C++ still count as one if Rust has one value with the bytes of both.
/// [`has_doubtful_parts`] tells these requests, and they are never equal.
fn join_both<'a>(
    cpp: impl Iterator<Item = Whole<'a>>,
    ours: impl Iterator<Item = Whole<'a>>,
) -> [Vec<Whole<'a>>; 2] {
    let ours = join(ours, |_, _, _, _| true);
    let cpp = join(cpp, |at, last, value, after| {
        let Some([whole, ours @ ..]) = ours.get(at..) else {
            return false;
        };
        if value.value.is_empty() {
            // The empty ones at the start.
            let count = |records: &[Whole<'_>]| {
                let records = records.iter();
                let empty = records.take_while(|record| record.is_same_value(value));
                empty.count()
            };
            count(after).saturating_add(1) > count(ours)
        } else {
            last.value.len() < whole.value.len()
        }
    });
    [cpp, ours]
}

/// Whether records of C++ were joined to one value. Nothing in the answer says that they are one.
pub fn has_joined_parts(cpp: &OracleRequest, ours: &Recorded) -> bool {
    let [cpp, _] = Sides::new(cpp, ours).values;
    cpp.iter().any(|value| value.records > 1)
}

/// Whether records of C++ were joined to one value that needs fewer of them: one for each 65,536
/// bytes that have begun. Then the last record can also be a value that Rust did not report.
pub fn has_doubtful_parts(cpp: &OracleRequest, ours: &Recorded) -> bool {
    Sides::new(cpp, ours).has_doubtful_parts()
}

/// How the numbers of one verdict compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberMatch {
    Same,
    /// Only the threat differs, and rounding decides about it.
    Near,
    Different,
}

fn match_numbers(cpp: Option<Numbers>, ours: Option<Numbers>) -> NumberMatch {
    let (cpp, ours) = match (cpp, ours) {
        (None, None) => return NumberMatch::Same,
        (Some(cpp), Some(ours)) => (cpp, ours),
        _ => return NumberMatch::Different,
    };
    let same = is_close(cpp.reputation, ours.reputation) && is_close(cpp.fp_factor, ours.fp_factor);
    if !same {
        NumberMatch::Different
    } else if cpp.threat != ours.threat && are_near_a_threshold(cpp, ours) {
        NumberMatch::Near
    } else if cpp.threat == ours.threat && is_close(cpp.final_score, ours.final_score) {
        NumberMatch::Same
    } else {
        NumberMatch::Different
    }
}

/// Both final scores are next to the same threshold.
fn are_near_a_threshold(cpp: Numbers, ours: Numbers) -> bool {
    let is_near = |score: f64, limit: f64| (score - limit).abs() <= TOLERANCE * limit;
    THRESHOLDS
        .iter()
        .any(|limit| is_near(cpp.final_score, *limit) && is_near(ours.final_score, *limit))
}

/// Both sides in a form that can be compared.
struct Sides<'a> {
    cpp: &'a OracleRequest,
    ours: &'a Recorded,
    values: [Vec<Whole<'a>>; 2],
    /// The numbers after the headers and at the end, for both sides.
    numbers: [(Option<Numbers>, Option<Numbers>); 2],
    /// Rounding decided that only one side ended after the headers. Nothing can be compared with
    /// what the other one did after that.
    head_only: bool,
}

impl<'a> Sides<'a> {
    fn new(cpp: &'a OracleRequest, ours: &'a Recorded) -> Self {
        let numbers = |stage2: Option<Stage2>| stage2.as_ref().map(Numbers::from);
        let numbers = [
            (numbers(cpp.stage2.head), ours.head),
            (numbers(cpp.stage2.end), ours.end),
        ];
        let [(cpp_head, our_head), (cpp_end, our_end)] = numbers;
        let head_only = cpp_end.is_some() != our_end.is_some()
            && match_numbers(cpp_head, our_head) == NumberMatch::Near;
        let is_compared = |value: &Whole<'_>| !(head_only && value.is_body);
        Self {
            cpp,
            ours,
            values: join_both(
                cpp.values.iter().map(Whole::from).filter(is_compared),
                ours.values.iter().map(Whole::from).filter(is_compared),
            ),
            numbers,
            head_only,
        }
    }

    fn has_doubtful_parts(&self) -> bool {
        let [cpp, _] = &self.values;
        cpp.iter().any(Whole::is_doubtful)
    }

    /// The first value for which `is_same` does not hold.
    fn first_value(&self, is_same: impl Fn(&Whole<'_>, &Whole<'_>) -> bool) -> Option<usize> {
        let [cpp, ours] = &self.values;
        let mut pairs = cpp.iter().zip(ours);
        pairs.position(|(cpp, ours)| !is_same(cpp, ours))
    }

    fn other_values(&self) -> Option<usize> {
        let [cpp, ours] = &self.values;
        let shorter = cpp.len().min(ours.len());
        self.first_value(|cpp, ours| cpp.is_same_value(ours))
            .or((cpp.len() != ours.len()).then_some(shorter))
    }

    fn other_scores(&self, with_nul: bool) -> Option<usize> {
        self.first_value(|cpp, ours| cpp.has_same_scores(ours, with_nul))
    }

    fn other_best(&self) -> Option<usize> {
        let pairs = [
            (&self.cpp.best.head, &self.ours.best_head),
            (&self.cpp.best.body, &self.ours.best_end),
        ];
        let compared = if self.head_only { 1 } else { pairs.len() };
        let mut pairs = pairs.into_iter().take(compared);
        pairs.position(|(cpp, ours)| !is_same_best(cpp.as_ref(), ours.as_ref()))
    }

    /// The first level that differs, or whether rounding decides about the threat.
    fn compare(&self, up_to: Level) -> Result<bool, (Level, usize)> {
        let check = |level: Level, find: &dyn Fn() -> Option<usize>| {
            let found = if level <= up_to { find() } else { None };
            found.map_or(Ok(()), |at| Err((level, at)))
        };
        check(Level::Values, &|| self.other_values())?;
        check(Level::Scans, &|| {
            self.first_value(|cpp, ours| cpp.has_same_scans(ours))
        })?;
        check(Level::Scores, &|| self.other_scores(false))?;
        check(Level::Best, &|| self.other_best())?;

        let compared = if self.head_only {
            1
        } else {
            self.numbers.len()
        };
        let numbers = self.numbers.iter().take(compared);
        let matches: Vec<_> = numbers
            .map(|(cpp, ours)| match_numbers(*cpp, *ours))
            .collect();
        let is_different = |found: &NumberMatch| *found == NumberMatch::Different;
        check(Level::Stage2, &|| matches.iter().position(is_different))?;
        // With `head_only`, something was left out at every level.
        if self.head_only || (up_to >= Level::Stage2 && matches.contains(&NumberMatch::Near)) {
            return Ok(true);
        }

        let cpp = self.cpp.verdict.as_array();
        let ours = self.ours.verdicts.as_array();
        // The threats are equal here, so rounding decided nothing.
        check(Level::Verdict, &|| {
            cpp.iter().zip(&ours).position(|(cpp, ours)| cpp != ours)
        })?;
        Ok(false)
    }
}

fn is_same_best(cpp: Option<&Best>, ours: Option<&Finding>) -> bool {
    match (cpp, ours) {
        (None, None) => true,
        (Some(cpp), Some(ours)) => {
            cpp.location == ours.location.name()
                && cpp.param == ours.name
                && cpp.sample == ours.text
                && same_words(&cpp.keywords, &ours.score.keywords)
        }
        _ => false,
    }
}

/// Compares the answer of C++ with what the engine did, up to a level.
///
/// `replay` gives the inputs that C++ scanned to the engine. It is called only if a listed
/// difference can explain the result.
pub fn compare_recorded(
    case: &RequestCase,
    cpp: &OracleRequest,
    ours: &Recorded,
    up_to: Level,
    rules: &dyn Explain,
    replay: &dyn Fn() -> Result<Vec<Replayed>, LimitKind>,
) -> RequestResult {
    if cpp.is_unusable() {
        return RequestResult::Unusable;
    }
    if let Some(kind) = ours.limit {
        return RequestResult::OverALimit(kind);
    }
    let sides = Sides::new(cpp, ours);
    let (first, at) = match sides.compare(up_to) {
        Ok(false) if sides.has_doubtful_parts() => return RequestResult::DoubtfulParts,
        Ok(false) => return RequestResult::Equal,
        Ok(true) => return RequestResult::NearThreshold,
        Err(found) => found,
    };
    let differs = RequestResult::Differs { first, at };

    let mut ids = rules.explain(&RequestDifference {
        case,
        cpp,
        ours,
        first,
        at,
    });
    let with_nul = rules.allows(SCORE_KEY_NUL);
    // Without an entry for the values, only scores can be explained.
    let only_scores = with_nul && first == Level::Scores && sides.other_scores(true).is_none();
    if ids.is_empty() && !only_scores {
        return differs;
    }
    let replayed = match replay() {
        Ok(replayed) => replayed,
        Err(kind) => return RequestResult::OverALimit(kind),
    };
    for level in [Level::Scans, Level::Scores] {
        if level > up_to {
            break;
        }
        match compare_inputs(cpp, &replayed, level, with_nul) {
            Ok(false) => {}
            Ok(true) => {
                ids.insert(SCORE_KEY_NUL);
            }
            Err(_) => return differs,
        }
    }
    let verdicts = cpp.verdict.as_array().into_iter();
    let mut verdicts = verdicts.zip(ours.verdicts.as_array());
    let is_lost = up_to == Level::Verdict && verdicts.any(|(cpp, ours)| cpp && !ours);
    if ids.is_empty() || is_lost {
        return differs;
    }
    RequestResult::Explained(ids)
}

/// The scans that C++ made, without those of fixed findings.
fn inputs(cpp: &OracleRequest) -> impl Iterator<Item = (&Record, &ScanRecord)> {
    let values = cpp.values.iter();
    let scanned = values.filter(|record| record.kind == Kind::Scanned);
    scanned.flat_map(|record| record.scans.iter().map(move |scan| (record, scan)))
}

/// Compares one step for the inputs of C++. `true` if a score is higher and `with_nul` allows it,
/// otherwise the index of the first input with another result.
fn compare_inputs(
    cpp: &OracleRequest,
    replayed: &[Replayed],
    level: Level,
    with_nul: bool,
) -> Result<bool, usize> {
    let mut is_higher = false;
    let mut ours = replayed.iter();
    let mut count = 0_usize;
    for (at, (_, scan)) in inputs(cpp).enumerate() {
        count = at.saturating_add(1);
        let ours = ours.next().ok_or(at)?;
        let cpp = ScanView::from(scan);
        let is_same = if level == Level::Scans {
            same_found(cpp.found, ours.findings.as_ref().map(Found::from))
        } else {
            match match_scores(cpp.scored, ours.scored.as_ref().map(ScoreView::from)) {
                ScoreMatch::Same => true,
                ScoreMatch::HigherWithNul => {
                    is_higher = true;
                    with_nul
                }
                ScoreMatch::Different => false,
            }
        };
        if !is_same {
            return Err(at);
        }
    }
    match ours.next() {
        Some(_) => Err(count),
        None => Ok(is_higher),
    }
}

/// Compares only the scans or only the scores of the inputs that C++ recorded. `at` counts these
/// inputs.
pub fn compare_replayed(
    cpp: &OracleRequest,
    replayed: &Result<Vec<Replayed>, LimitKind>,
    level: Level,
) -> RequestResult {
    if cpp.is_unusable() {
        return RequestResult::Unusable;
    }
    match replayed {
        Err(kind) => RequestResult::OverALimit(*kind),
        Ok(replayed) => match compare_inputs(cpp, replayed, level, false) {
            Ok(_) => RequestResult::Equal,
            Err(at) => RequestResult::Differs { first: level, at },
        },
    }
}

/// Names and values of the fields in a body.
type BodyFields = RefCell<Vec<(Vec<u8>, Vec<u8>)>>;

/// Records all steps of an inspection.
struct Recorder<'a> {
    values: Vec<RecordedValue>,
    /// The exceptions for the whole request need them before the inspection has ended.
    body: &'a BodyFields,
}

impl Trace for Recorder<'_> {
    fn value(&mut self, leaf: &Leaf<'_>, rescan: bool) {
        if leaf.location == Location::Body {
            let field = (leaf.name.to_vec(), leaf.value.to_vec());
            self.body.borrow_mut().push(field);
        }
        self.values.push(RecordedValue {
            location: leaf.location,
            name: leaf.name.to_vec(),
            value: leaf.value.to_vec(),
            window: leaf.window,
            rescan,
            skipped: None,
            scans: Vec::new(),
        });
    }

    /// C++ scans an empty text with a name of its own here.
    fn content(&mut self, location: Location, name: &[u8], what: Skipped, rescan: bool) {
        let last: &[u8] = match what {
            Skipped::Pdf => b"PDF",
            Skipped::File(_) => b"BinaryFileSkip",
            Skipped::SensorData => b"SENSOR_DATA",
        };
        let dot: &[u8] = if name.is_empty() { b"" } else { b"." };
        self.values.push(RecordedValue {
            location,
            name: [name, dot, last].concat(),
            value: Vec::new(),
            window: Window::Only,
            rescan,
            skipped: None,
            scans: vec![RecordedScan {
                of: ScanOf::Value,
                findings: None,
                scored: None,
            }],
        });
    }

    fn skipped(&mut self, why: SkipReason) {
        if let Some(value) = self.values.last_mut() {
            value.skipped = Some(why);
        }
    }

    fn scan(&mut self, of: ScanOf, _input: &[u8], result: &Scan) {
        if let Some(value) = self.values.last_mut() {
            value.scans.push(RecordedScan {
                of,
                findings: result.findings.clone(),
                scored: None,
            });
        }
    }

    fn scored(&mut self, score: &FieldScore, _accepted: Option<bool>) {
        let last = self.values.last_mut();
        let scan = last.and_then(|value| value.scans.last_mut());
        if let Some(scan) = scan {
            scan.scored = Some(score.clone());
        }
    }
}

/// What the engine is run with.
#[derive(Clone, Copy)]
pub struct Setup<'a> {
    pub model: &'a Model,
    pub learned: &'a dyn Learned,
    pub policy: Option<&'a TestPolicy>,
}

impl<'a> Setup<'a> {
    /// Nothing is learned and there are no exceptions.
    pub fn new(model: &'a Model) -> Self {
        Self {
            model,
            learned: &NothingLearned,
            policy: None,
        }
    }
}

/// Inspects a request with this state and changes it, as the C++ tool does.
///
/// The user limits are no part of the inspection. So their result is taken from the answer of C++:
/// a request that they end is blocked or accepted here too, and at the same place.
pub(crate) fn record(
    case: &RequestCase,
    cpp: &OracleRequest,
    setup: &Setup<'_>,
    state: &mut AssetState,
) -> Recorded {
    let policy = setup.policy.map(|policy| policy.for_case(case));
    let exceptions: &dyn FieldExceptions = match &policy {
        Some(policy) => policy,
        None => &NoExceptions,
    };
    let engine = Engine {
        model: setup.model,
        learned: setup.learned,
        exceptions,
        limits: Limits::default(),
        switches: Switches::CPP,
        any_score: false,
    };
    let headers: Vec<_> = case
        .headers
        .iter()
        .map(|(name, value)| (&**name, &**value))
        .collect();
    let head = RequestHead {
        method: &case.method,
        uri: &case.uri,
        headers: &headers,
    };
    let user_limit = cpp
        .limits
        .head
        .filter(|action| *action != LimitAction::Inspect);
    let body = if user_limit.is_some() {
        Vec::new()
    } else {
        case.body()
    };
    let fields = BodyFields::default();
    let mut recorder = Recorder {
        values: Vec::new(),
        body: &fields,
    };
    // C++ does not judge a request any more that such a limit has ended, so the state stays too.
    let ended_in_body = cpp.stage2.end.is_none()
        && matches!(
            cpp.limits.body,
            Some(LimitAction::Drop | LimitAction::Accept)
        );
    let is_ended = |phase| user_limit.is_some() || (ended_in_body && phase == Phase::Final);
    let mut of_request = |phase| match (&policy, phase) {
        (_, phase) if is_ended(phase) => RequestExceptions {
            accept: true,
            ..RequestExceptions::default()
        },
        (None, _) => RequestExceptions::default(),
        (Some(policy), Phase::AfterHeaders) => policy.for_request(&head),
        (Some(policy), Phase::Final) => policy.with_body(&head, &fields.borrow()),
    };
    let processed = process(
        state,
        &engine,
        &Client {
            source: case.client(),
            user_agent: case.header("user-agent").unwrap_or_default(),
        },
        &head,
        &body,
        // The verdicts for the other confidences follow from the threat.
        &rules(Confidence::Critical),
        &mut of_request,
        CommitMode::Twice,
        &mut recorder,
    );
    let limits = processed.report.gaps.iter();
    let limit = limits
        .map(|gap| gap.reason)
        .find_map(|reason| match reason {
            Reason::Limit(kind) => Some(kind),
            Reason::SkippedContent(_) => None,
        });
    let (after_head, last) = (&processed.after_head, processed.last.as_ref());
    // C++ judges no request that an exception accepts.
    let numbers =
        |verdict: &Verdict| (verdict.cause != Cause::Accepted).then(|| Numbers::from(verdict));
    let mut recorded = Recorded {
        values: recorder.values,
        best_head: processed.report.best_after_head,
        best_end: last.and(processed.report.best),
        head: numbers(after_head),
        end: last.and_then(numbers),
        verdicts: verdicts(after_head, last),
        limit,
    };
    apply_user_limits(&mut recorded, cpp);
    recorded
}

/// Takes over what the user limits did in C++.
pub fn apply_user_limits(recorded: &mut Recorded, cpp: &OracleRequest) {
    if let Some(action @ (LimitAction::Drop | LimitAction::Accept)) = cpp.limits.head {
        recorded.best_end = None;
        recorded.head = None;
        recorded.end = None;
        recorded.verdicts = Verdicts::all(action == LimitAction::Drop);
    } else if cpp.limits.body == Some(LimitAction::Drop) {
        recorded.verdicts = Verdicts::all(true);
    }
}

/// The verdict for each confidence, from a run that blocks with `Confidence::Critical`.
pub fn verdicts(after_head: &Verdict, last: Option<&Verdict>) -> Verdicts {
    let all = [Some(after_head), last].into_iter().flatten();
    let mut threat = Threat::None;
    for verdict in all {
        match verdict.cause {
            Cause::Rejected => return Verdicts::all(true),
            Cause::Accepted | Cause::Off => return Verdicts::all(false),
            Cause::Score | Cause::Incomplete => threat = threat.max(verdict.threat),
        }
    }
    Verdicts {
        critical: threat >= Threat::High,
        high: threat >= Threat::Medium,
        medium: threat >= Threat::Low,
    }
}

/// Gives the inputs that C++ scanned to `scan`, and what C++ found to `score_field`.
fn replay(
    case: &RequestCase,
    cpp: &OracleRequest,
    setup: &Setup<'_>,
) -> Result<Vec<Replayed>, LimitKind> {
    let policy = setup.policy.map(|policy| policy.for_case(case));
    let keys = Keys::new(case);
    let is_wbxml = OnceCell::new();
    let content_type = case.header("content-type").map(ContentType::detect);
    let has_wbxml_type = content_type == Some(ContentType::Wbxml);
    let mut scratch = Scratch::default();
    let mut replayed = Vec::new();
    let mut name_findings = None;
    for (record, input) in inputs(cpp) {
        // C++ can report a text that is no location. It is handled like a body.
        let location = location(&record.location).unwrap_or(Location::Body);
        let is_value = input.of == ScanOf::Value;
        let sample = Sample {
            value: &input.input,
            stage: Stage::from(location),
            binary: is_value && record.binary,
            split: record.split.filter(|_| is_value).map(Into::into),
        };
        let mut budget = Budget::new(Limits::default());
        let work = Switches::CPP.value_work;
        let found = scan(
            &sample,
            &setup.model.signatures,
            work,
            &mut scratch,
            &mut budget,
        );
        if let Outcome::Incomplete(kind) = found.outcome {
            return Err(kind);
        }

        let mut findings = Findings {
            keywords: input.keywords.clone(),
            regexes: input.regexes.clone(),
            patterns: input.patterns.clone(),
            unescaped: input.unescaped.clone(),
        };
        if is_value {
            let of_name: Option<Findings> = name_findings.take();
            let merges = location == Location::UrlParam && !findings.keywords.is_empty();
            if let Some(name) = of_name.filter(|name| merges && !name.keywords.is_empty()) {
                merge(&mut findings, name);
            }
        } else {
            name_findings = Some(findings.clone());
        }
        let scored = if input.scored.is_some() {
            let name: &[u8] = &record.name;
            let filter_key = keys.of(location, name);
            let rule = match &policy {
                Some(policy) => policy.rule(location, name, &findings),
                None => FieldRule::default(),
            };
            // The type is about the body itself, not about what is in it.
            let wbxml = location == Location::Body
                && (*is_wbxml.get_or_init(|| detect::is_wbxml(&case.body()))
                    || (record.depth == 0 && has_wbxml_type));
            let hit = Hit {
                location,
                name,
                filter_key: &filter_key,
                findings: &findings,
                ignored: &rule.ignored_indicators,
                types: setup.learned.types(&filter_key),
                wbxml,
                any_score: record.rescan,
            };
            Some(score_field(
                &setup.model.scores,
                setup.learned,
                &setup.model.lists,
                &hit,
                &mut budget,
            )?)
        } else {
            None
        };
        replayed.push(Replayed {
            findings: found.findings,
            scored,
        });
    }
    Ok(replayed)
}

/// Adds what the scan of the name found and the one of the value did not.
pub(crate) fn merge(findings: &mut Findings, name: Findings) {
    let add = |list: &mut Vec<Vec<u8>>, more: Vec<Vec<u8>>| {
        for word in more {
            if !list.contains(&word) {
                list.push(word);
            }
        }
    };
    add(&mut findings.keywords, name.keywords);
    add(&mut findings.regexes, name.regexes);
    for (pattern, texts) in name.patterns {
        add(findings.patterns.entry(pattern).or_default(), texts);
    }
}

/// Inspects a request and compares it with the answer of C++, without exceptions and with nothing
/// learned.
pub fn compare_request(
    case: &RequestCase,
    cpp: &OracleRequest,
    allowed: &Allowed,
    model: &Model,
) -> RequestResult {
    compare_request_with(case, cpp, allowed, &Setup::new(model), Level::Verdict).result
}

/// What [`compare_request_with`] returns.
#[derive(Clone, Debug)]
pub struct Compared {
    pub result: RequestResult,
    /// The verdicts of the engine.
    pub verdicts: Verdicts,
    /// See [`has_joined_parts`].
    pub has_joined_parts: bool,
    /// See [`has_doubtful_parts`].
    pub has_doubtful_parts: bool,
}

/// Like [`compare_request`], with everything that can be chosen.
pub fn compare_request_with(
    case: &RequestCase,
    cpp: &OracleRequest,
    allowed: &Allowed,
    setup: &Setup<'_>,
    up_to: Level,
) -> Compared {
    let recorded = record(case, cpp, setup, &mut AssetState::new());
    compare_with(&recorded, case, cpp, allowed, setup, up_to)
}

fn compare_with(
    recorded: &Recorded,
    case: &RequestCase,
    cpp: &OracleRequest,
    allowed: &Allowed,
    setup: &Setup<'_>,
    up_to: Level,
) -> Compared {
    let replay = || replay(case, cpp, setup);
    let rules = Listed { allowed, setup };
    Compared {
        result: compare_recorded(case, cpp, recorded, up_to, &rules, &replay),
        verdicts: recorded.verdicts,
        has_joined_parts: has_joined_parts(cpp, recorded),
        has_doubtful_parts: has_doubtful_parts(cpp, recorded),
    }
}

/// Compares requests whose state goes on from one to the next. Only `critical` is compared: it
/// decides which requests are examined to the end.
///
/// After a listed difference the states can differ, and then later requests have other numbers. To
/// tell these from a difference of their own, there is a second state. It gets what C++ found in
/// each request, so it has to be the one of C++.
#[derive(Debug, Default)]
pub struct Sequence {
    ours: AssetState,
    of_cpp: AssetState,
}

impl Sequence {
    /// Like [`compare_request_with`], for the next request. `true`: the request differs only
    /// because the state does. The result is then the one with the state of C++, and the verdicts
    /// are those with our own.
    pub fn compare(
        &mut self,
        case: &RequestCase,
        cpp: &OracleRequest,
        allowed: &Allowed,
        setup: &Setup<'_>,
        up_to: Level,
    ) -> (Compared, bool) {
        let run = |state: &mut AssetState| {
            let mut recorded = record(case, cpp, setup, state);
            recorded.verdicts = Verdicts {
                critical: recorded.verdicts.critical,
                ..Verdicts::default()
            };
            compare_with(&recorded, case, cpp, allowed, setup, up_to)
        };
        let differs = |result: &RequestResult| {
            matches!(
                result,
                RequestResult::Differs { .. } | RequestResult::NearThreshold
            )
        };
        let mut compared = run(&mut self.ours);
        let mut follows = false;
        if differs(&compared.result) {
            let result = run(&mut self.of_cpp.clone()).result;
            follows = !differs(&result);
            compared.result = result;
        }
        if let Some(at) = follow(&mut self.of_cpp, case, cpp)
            && up_to >= Level::Stage2
        {
            let first = Level::Stage2;
            compared.result = RequestResult::Differs { first, at };
            follows = false;
        }
        (compared, follows)
    }
}

/// Judges what C++ found and changes the state. Returns the first verdict with other numbers than
/// in C++: 0 after the headers, 1 at the end.
fn follow(state: &mut AssetState, case: &RequestCase, cpp: &OracleRequest) -> Option<usize> {
    let uri = normalise_uri(&case.uri);
    let stages = [
        (&cpp.best.head, cpp.stage2.head, Phase::AfterHeaders),
        (&cpp.best.body, cpp.stage2.end, Phase::Final),
    ];
    let mut other = None;
    for (at, (best, stage2, phase)) in stages.into_iter().enumerate() {
        // C++ did not judge. After an exception that rejects, all its numbers are 0.
        let Some(cpp) = stage2.filter(|stage2| stage2.mean != 0.0) else {
            continue;
        };
        let best = best.as_ref().map(|best| Finding {
            location: location(&best.location).unwrap_or(Location::Header),
            name: best.param.clone(),
            text: best.sample.clone(),
            score: FieldScore {
                score: best.score,
                score_unfiltered: best.score,
                keywords: best.keywords.clone(),
                filtered: best.filtered.clone(),
                scored: best.after_filter.clone(),
                pairs: best.pairs.clone(),
                parts: best.parts.clone(),
            },
            patterns: BTreeMap::new(),
            attack_types: BTreeSet::new(),
        });
        let evidence = Evidence {
            source: case.client(),
            user_agent: case.header("user-agent").unwrap_or_default(),
            uri: &uri,
            best: best.as_ref(),
            complete: true,
            any_score: false,
        };
        let none = RequestExceptions::default();
        let rules = rules(Confidence::Critical);
        let (ours, effects) = evaluate(state, &evidence, &rules, &none, phase);
        commit(state, &effects);
        let numbers = [
            (cpp.final_score, ours.final_score),
            (cpp.reputation, ours.standing.relative),
            (cpp.fp_factor, ours.fp_factor),
            (cpp.mean, ours.mean),
            (cpp.variance, ours.variance),
        ];
        if !numbers.iter().all(|(cpp, ours)| is_close(*cpp, *ours)) {
            other = other.or(Some(at));
        }
    }
    other
}

/// Gives the inputs that C++ recorded to one step alone: `Level::Scans` or `Level::Scores`.
pub fn replay_request(
    case: &RequestCase,
    cpp: &OracleRequest,
    setup: &Setup<'_>,
    level: Level,
) -> RequestResult {
    compare_replayed(cpp, &replay(case, cpp, setup), level)
}

/// A number for each confidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerConfidence {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
}

impl PerConfidence {
    /// Counts the confidences for which `one` blocks and `other` does not.
    fn add(&mut self, one: &Verdicts, other: &Verdicts) {
        let counts = [&mut self.critical, &mut self.high, &mut self.medium];
        let verdicts = one.as_array().into_iter().zip(other.as_array());
        for (count, (one, other)) in counts.into_iter().zip(verdicts) {
            if one && !other {
                increase(count);
            }
        }
    }

    fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for PerConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "critical {}, high {}, medium {}",
            self.critical, self.high, self.medium
        )
    }
}

/// The results of all requests.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub requests: u64,
    pub equal: u64,
    /// See [`RequestResult::DoubtfulParts`]. These are not in `equal`.
    pub equal_but_doubtful: u64,
    /// How many requests each listed difference explains. A request can show several.
    pub explained: BTreeMap<&'static str, u64>,
    /// Explained requests with an entry that nobody has agreed to yet.
    pub consent_open: u64,
    pub differs: BTreeMap<Level, u64>,
    pub near_threshold: u64,
    /// By the name of the limit.
    pub over_a_limit: BTreeMap<String, u64>,
    pub unusable: u64,
    /// Requests in which records of C++ were joined to one value. They have a result as well.
    pub joined_parts: u64,
    /// The ones of them for which [`has_doubtful_parts`] holds, whatever their result is.
    pub doubtful_parts: u64,
    /// Requests that differ only because the state does, see [`Sequence`]. They have the result
    /// that they get with the state of C++.
    pub follows: u64,
    /// C++ blocks, and Rust hit a limit.
    pub old_blocks_over_a_limit: PerConfidence,
    /// Rust blocks and C++ does not, for each class.
    pub new_blocks_old_passes: BTreeMap<String, PerConfidence>,
    /// C++ blocks and Rust does not. Requests over a limit are not counted here.
    pub old_blocks_new_passes: PerConfidence,
    /// Why the run ended before the last request.
    pub stopped: Option<String>,
    differences: Vec<(u64, String, Level, usize)>,
    doubtful_ids: Vec<u64>,
    follow_ids: Vec<u64>,
}

impl Summary {
    /// Counts the result of one request. "Old" is C++ and "new" is Rust. `new` is `None` if the
    /// verdict was not compared. `open` has the entries that wait for a consent.
    pub fn add(
        &mut self,
        id: u64,
        class: &str,
        result: &RequestResult,
        old: &Verdicts,
        new: Option<&Verdicts>,
        open: &BTreeSet<String>,
    ) {
        increase(&mut self.requests);
        match result {
            RequestResult::Equal => increase(&mut self.equal),
            RequestResult::DoubtfulParts => increase(&mut self.equal_but_doubtful),
            RequestResult::Explained(ids) => {
                for id in ids {
                    increase(self.explained.entry(id).or_default());
                }
                if ids.iter().any(|id| open.contains(*id)) {
                    increase(&mut self.consent_open);
                }
            }
            RequestResult::Differs { first, at } => {
                increase(self.differs.entry(*first).or_default());
                if self.differences.len() < KEPT {
                    self.differences.push((id, class.to_owned(), *first, *at));
                }
            }
            RequestResult::NearThreshold => increase(&mut self.near_threshold),
            RequestResult::OverALimit(kind) => {
                increase(self.over_a_limit.entry(format!("{kind:?}")).or_default());
                self.old_blocks_over_a_limit.add(old, &Verdicts::all(false));
                return;
            }
            // Neither verdict says anything.
            RequestResult::Unusable => return increase(&mut self.unusable),
        }
        if let Some(new) = new {
            self.old_blocks_new_passes.add(old, new);
            let mut more = PerConfidence::default();
            more.add(new, old);
            if !more.is_zero() {
                let counts = self.new_blocks_old_passes.entry(class.to_owned());
                counts.or_default().add(new, old);
            }
        }
    }

    /// Counts a request for which [`has_joined_parts`] holds.
    pub fn add_joined_parts(&mut self) {
        increase(&mut self.joined_parts);
    }

    /// Counts a request for which [`has_doubtful_parts`] holds.
    pub fn add_doubtful_parts(&mut self, id: u64) {
        increase(&mut self.doubtful_parts);
        if self.doubtful_ids.len() < KEPT {
            self.doubtful_ids.push(id);
        }
    }

    /// Counts a request that differs only because the state does.
    pub fn add_follows(&mut self, id: u64) {
        increase(&mut self.follows);
        if self.follow_ids.len() < KEPT {
            self.follow_ids.push(id);
        }
    }

    /// The run got to its end, at most 1 in 10,000 requests has no usable answer, and at least one
    /// was compared.
    pub fn is_complete(&self) -> bool {
        let was_compared = self.equal > 0 || !self.explained.is_empty() || !self.differs.is_empty();
        self.stopped.is_none()
            && self.unusable.saturating_mul(10_000) <= self.requests
            && was_compared
    }

    /// The requests over a limit, those near a threshold, and those that are equal but for
    /// doubtful joins.
    fn not_compared(&self) -> [u64; 3] {
        let over_a_limit = self.over_a_limit.values().copied();
        [
            over_a_limit.fold(0, u64::saturating_add),
            self.near_threshold,
            self.equal_but_doubtful,
        ]
    }

    /// The exit code of the command.
    pub fn exit_code(&self) -> u8 {
        // It is no excuse that the state differs.
        let has_lost_one = self.follows > 0 && !self.old_blocks_new_passes.is_zero();
        if !self.is_complete() {
            2
        } else if !self.differs.is_empty() || has_lost_one {
            3
        } else if self.consent_open > 0 {
            4
        } else if self.not_compared() != [0; 3] {
            5
        } else {
            0
        }
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.is_complete() {
            "complete"
        } else {
            "incomplete"
        };
        writeln!(f, "The run is {state}.")?;
        writeln!(f, "{} requests", self.requests)?;
        writeln!(f, "equal: {}", self.equal)?;
        writeln!(
            f,
            "equal but for doubtful joins: {}",
            self.equal_but_doubtful
        )?;
        for (id, count) in &self.explained {
            writeln!(f, "{id}: {count}")?;
        }
        writeln!(f, "consent open: {}", self.consent_open)?;
        let [limit, near, doubtful] = self.not_compared();
        let all = limit.saturating_add(near).saturating_add(doubtful);
        writeln!(
            f,
            "not compared: {all} (over a limit {limit}, near a threshold {near}, \
             equal but for doubtful joins {doubtful})"
        )?;
        writeln!(f, "near a threshold: {}", self.near_threshold)?;
        for (kind, count) in &self.over_a_limit {
            writeln!(f, "over the limit {kind}: {count}")?;
        }
        writeln!(f, "unusable: {}", self.unusable)?;
        writeln!(f, "with joined parts of C++: {}", self.joined_parts)?;
        for (name, count, ids) in [
            (
                "with doubtful joins",
                self.doubtful_parts,
                &self.doubtful_ids,
            ),
            (
                "other only because of the state",
                self.follows,
                &self.follow_ids,
            ),
        ] {
            write!(f, "{name}: {count}")?;
            for (at, id) in ids.iter().enumerate() {
                let before = if at == 0 { ", first ids " } else { ", " };
                write!(f, "{before}{id}")?;
            }
            writeln!(f)?;
        }
        for (level, count) in &self.differs {
            writeln!(f, "first difference in {level:?}: {count}")?;
        }
        writeln!(f, "C++ blocks, Rust passes: {}", self.old_blocks_new_passes)?;
        writeln!(
            f,
            "C++ blocks, Rust hit a limit: {}",
            self.old_blocks_over_a_limit
        )?;
        for (class, counts) in &self.new_blocks_old_passes {
            writeln!(f, "Rust blocks, C++ passes, class \"{class}\": {counts}")?;
        }
        for (id, class, level, at) in &self.differences {
            writeln!(f, "id {id}: {level:?} at {at}, class \"{class}\"")?;
        }
        Ok(())
    }
}

/// Calls `each` with every request and its answer, until the end of both files or the first line
/// that does not fit. Then [`Summary::stopped`] says why.
pub fn compare_all<R: BufRead>(
    cases: impl BufRead,
    mut answers: Answers<R>,
    summary: &mut Summary,
    mut each: impl FnMut(&mut Summary, &RequestCase, &OracleRequest),
) {
    let run = || {
        let mut cases = JsonLines::new("cases", cases);
        while let Some(case) = cases.next::<RequestCase>()? {
            let Some(answer) = answers.next()? else {
                return Err(format!("the answers have no line for id {}", case.id));
            };
            if answer.id != case.id {
                return Err(format!(
                    "the answers have id {} where the cases have id {}",
                    answer.id, case.id
                ));
            }
            each(summary, &case, &answer);
        }
        if let Some(answer) = answers.next()? {
            return Err(format!("the cases have no line for id {}", answer.id));
        }
        if summary.requests == 0 {
            return Err("there are no cases".to_owned());
        }
        Ok(())
    };
    let stopped = run().err();
    summary.stopped = stopped;
}

/// The entries in the files of a folder that wait for a consent. [`Allowed::read`] checks the
/// files, this only looks for `Consent: open`.
pub fn open_consents(folder: &Path) -> io::Result<BTreeSet<String>> {
    let mut open = BTreeSet::new();
    for entry in folder.read_dir()? {
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "md") {
            continue;
        }
        let document = format!("\n{}", std::fs::read_to_string(path)?);
        for entry in document.split("\n## ").skip(1) {
            let mut lines = entry.lines();
            let id = lines.next().unwrap_or_default().trim();
            let mut consents = lines.filter_map(|line| line.strip_prefix("Consent:"));
            if consents.any(|consent| consent.trim() == "open") {
                open.insert(id.to_owned());
            }
        }
    }
    Ok(open)
}
