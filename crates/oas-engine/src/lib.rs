//! Finds attacks in a request and judges them. Pure functions: no clock, no state, no output.

mod best;
mod headers;
mod inspect;
mod keywords;
mod model;
mod names;
pub mod normalise;
mod sample_type;
mod scan;
mod scanner;
mod score;
pub mod signatures;
mod stage2;
mod switches;
mod trace;
mod types;
mod uri;
mod verdict;

pub use inspect::{Inspection, inspect};
pub use keywords::{FieldScore, Hit, KeywordLists, Learned, NothingLearned, score_field};
pub use model::{LoadError, Model};
pub use names::{filter_key, normalise_param, normalise_uri};
pub use normalise::unescape;
pub use scan::{Findings, Sample, Scan, Scratch, Stage, scan, scan_response};
pub use score::{ModelScore, Pool, ScoreModel};
pub use signatures::{Gate, List, Match, MatchSink, PatternId, Signatures, find, record};
pub use stage2::{
    Class, Entry, HistoryKey, Reputation, ReputationView, Standing, StateEvent, step,
};
pub use switches::{CleanHeaders, HeaderValues, Switches, ValueWork};
pub use trace::{NoTrace, ScanOf, SkipReason, Trace};
pub use types::{
    Engine, FieldExceptions, FieldRule, Finding, Gap, NoExceptions, Reason, Report, RequestHead,
    ScanEvent,
};
pub use uri::uri_parts;
pub use verdict::{
    Cause, Confidence, Effects, Evidence, Phase, RequestExceptions, Rules, Threat, Verdict,
    WhenIncomplete, evaluate,
};
