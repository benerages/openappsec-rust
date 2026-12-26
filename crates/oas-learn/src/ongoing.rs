//! One request whose parts arrive one after the other.

use std::marker::PhantomData;

use oas_decode::{LimitKind, Location};
use oas_engine::{
    Cause, Engine, Finding, Gap, Phase, Reason, Report, RequestExceptions, RequestHead, Rules,
    Standing, Threat, Trace, Verdict,
};

use crate::{AssetState, Client, CommitMode, Processed};

/// A request whose head was examined and judged. Many of them can be open at the same time: the
/// state is only borrowed for each step.
pub struct Ongoing<'a, T: Trace> {
    // Stub: task 08
    engine: PhantomData<(&'a Engine<'a>, T)>,
    after_head: Verdict,
}

impl<'a, T: Trace> Ongoing<'a, T> {
    /// At most so many bytes are held for each byte of the URI, the headers and the body.
    // Stub: task 08. The number is not measured yet.
    pub const HELD_PER_BYTE: u64 = u64::MAX;

    /// Examines and judges the head. `exceptions` is called once.
    // Stub: task 08
    #[allow(clippy::too_many_arguments)] // Each has another owner and another life.
    pub fn begin(
        _state: &mut AssetState,
        _engine: &'a Engine<'a>,
        _client: &Client<'_>,
        _head: &RequestHead<'_>,
        _rules: Rules,
        _commit: CommitMode,
        _exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
        _trace: T,
    ) -> Self {
        Self {
            engine: PhantomData,
            after_head: not_examined(),
        }
    }

    pub fn after_head(&self) -> &Verdict {
        &self.after_head
    }

    /// The best finding so far. `finish` is not needed for it, because it changes the state.
    // Stub: task 08
    pub fn best(&self) -> Option<&Finding> {
        None
    }

    /// What was not examined so far.
    // Stub: task 08
    pub fn gaps(&self) -> &[Gap] {
        &[]
    }

    /// Examines the next piece of the body. Has no effect if the head was blocked.
    // Stub: task 08
    pub fn body(&mut self, _part: &[u8]) {}

    /// Judges the whole request. `exceptions` is called once, unless the head was blocked.
    // Stub: task 08
    pub fn finish(
        self,
        _state: &mut AssetState,
        _exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
    ) -> Processed {
        Processed {
            report: Report {
                best_after_head: None,
                best: None,
                events: Vec::new(),
                gaps: vec![Gap {
                    location: Location::Body,
                    name: Vec::new(),
                    reason: Reason::Limit(LimitKind::Work),
                }],
            },
            after_head: self.after_head,
            last: Some(not_examined()),
        }
    }
}

// Stub: task 08
fn not_examined() -> Verdict {
    Verdict {
        block: false,
        threat: Threat::None,
        cause: Cause::Incomplete,
        final_score: 0.0,
        standing: Standing {
            relative: 0.0,
            absolute: 0.0,
        },
        fp_factor: 0.0,
        mean: 0.0,
        variance: 0.0,
        log: true,
        force_log: false,
        complete: false,
    }
}
