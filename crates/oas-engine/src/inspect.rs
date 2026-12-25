//! Examines a whole request.

use oas_decode::{LimitKind, Location};

use crate::{Engine, Finding, Gap, NoTrace, Reason, Report, RequestHead, Trace};

/// The inspection of one request. The body can arrive in any pieces.
pub struct Inspection<'a, T: Trace> {
    #[allow(dead_code)] // Stub: task 23
    engine: &'a Engine<'a>,
    #[allow(dead_code)] // Stub: task 23
    trace: &'a mut T,
    gaps: Vec<Gap>,
}

// Stub: task 23. It examines nothing and says so.
impl<'a, T: Trace> Inspection<'a, T> {
    /// Examines URL and headers.
    pub fn head(engine: &'a Engine<'a>, _head: &RequestHead<'_>, trace: &'a mut T) -> Self {
        Self {
            engine,
            trace,
            gaps: vec![Gap {
                location: Location::Url,
                name: Vec::new(),
                reason: Reason::Limit(LimitKind::Work),
            }],
        }
    }

    /// The best finding so far.
    pub fn best(&self) -> Option<&Finding> {
        None
    }

    /// What was not examined so far.
    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// Examines the next piece of the body.
    pub fn body(&mut self, _part: &[u8]) {}

    pub fn finish(self) -> Report {
        Report {
            best_after_head: None,
            best: None,
            events: Vec::new(),
            gaps: self.gaps,
        }
    }
}

/// Examines a request whose body is there as a whole.
pub fn inspect(engine: &Engine<'_>, head: &RequestHead<'_>, body: &[u8]) -> Report {
    let mut trace = NoTrace;
    let mut inspection = Inspection::head(engine, head, &mut trace);
    inspection.body(body);
    inspection.finish()
}
