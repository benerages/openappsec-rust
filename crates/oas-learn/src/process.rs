//! One request from its first byte to the last verdict.

use oas_engine::{
    Engine, Evidence, Inspection, Phase, Report, RequestExceptions, RequestHead, Rules, Trace,
    Verdict, evaluate,
};

use crate::{AssetState, commit};

/// How often a request changes the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitMode {
    /// After the headers and at the end.
    Twice,
    /// After the last verdict.
    Once,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client<'a> {
    pub source: &'a [u8],
    pub user_agent: &'a [u8],
}

#[derive(Clone, Debug, PartialEq)]
pub struct Processed {
    pub report: Report,
    pub after_head: Verdict,
    /// `None` if the request was blocked after the headers.
    pub last: Option<Verdict>,
}

/// Examines the head, judges, examines the body and judges again. A block after the head ends the
/// request.
#[allow(clippy::too_many_arguments)] // Each has another owner and another life.
pub fn process<T: Trace>(
    state: &mut AssetState,
    engine: &Engine<'_>,
    client: &Client<'_>,
    head: &RequestHead<'_>,
    _body: &[u8],
    rules: &Rules,
    exceptions: &RequestExceptions,
    _commit: CommitMode,
    trace: &mut T,
) -> Processed {
    // Stub: task 19. It ends after the head. The state gets no events yet.
    // Switch: task 32. `CommitMode::Once` acts like `Twice`.
    let inspection = Inspection::head(engine, head, trace);
    let evidence = Evidence {
        source: client.source,
        user_agent: client.user_agent,
        uri: head.uri,
        best: inspection.best(),
        complete: false,
    };
    let (after_head, effects) = evaluate(state, &evidence, rules, exceptions, Phase::AfterHeaders);
    commit(state, &effects);
    Processed {
        report: inspection.finish(),
        after_head,
        last: None,
    }
}
