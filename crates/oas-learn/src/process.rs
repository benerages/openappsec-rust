//! One request from its first byte to the last verdict.

use oas_engine::{
    Engine, Evidence, Finding, Gap, Inspection, Phase, Reason, Report, RequestExceptions,
    RequestHead, Rules, Trace, Verdict, evaluate, normalise_uri,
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
    body: &[u8],
    rules: &Rules,
    exceptions: &RequestExceptions,
    commit: CommitMode,
    trace: &mut T,
) -> Processed {
    let judge = Judge {
        client,
        uri: &normalise_uri(head.uri),
        rules,
        exceptions,
        commit,
    };
    in_order(state, &judge, Inspection::head(engine, head, trace), body)
}

/// What gives the findings: an inspection whose head was examined.
trait Examined {
    fn best(&self) -> Option<&Finding>;
    fn gaps(&self) -> &[Gap];
    fn body(&mut self, body: &[u8]);
    fn finish(self) -> Report;
}

impl<T: Trace> Examined for Inspection<'_, T> {
    fn best(&self) -> Option<&Finding> {
        self.best()
    }

    fn gaps(&self) -> &[Gap] {
        self.gaps()
    }

    fn body(&mut self, body: &[u8]) {
        self.body(body);
    }

    fn finish(self) -> Report {
        self.finish()
    }
}

fn in_order(
    state: &mut AssetState,
    judge: &Judge<'_>,
    mut examined: impl Examined,
    body: &[u8],
) -> Processed {
    let is_limit = |gap: &Gap| matches!(gap.reason, Reason::Limit(_));
    let complete = !examined.gaps().iter().any(is_limit);
    let after_head = judge.verdict(state, examined.best(), complete, Phase::AfterHeaders);
    if after_head.block {
        return Processed {
            report: examined.finish(),
            after_head,
            last: None,
        };
    }
    examined.body(body);
    let report = examined.finish();
    let best = report.best.as_ref();
    let last = judge.verdict(state, best, report.is_complete(), Phase::Final);
    Processed {
        report,
        after_head,
        last: Some(last),
    }
}

/// What stays the same for both verdicts of a request.
struct Judge<'a> {
    client: &'a Client<'a>,
    uri: &'a [u8],
    rules: &'a Rules,
    exceptions: &'a RequestExceptions,
    commit: CommitMode,
}

impl Judge<'_> {
    /// Judges and applies the events.
    fn verdict(
        &self,
        state: &mut AssetState,
        best: Option<&Finding>,
        complete: bool,
        phase: Phase,
    ) -> Verdict {
        let evidence = Evidence {
            source: self.client.source,
            user_agent: self.client.user_agent,
            uri: self.uri,
            best,
            complete,
        };
        let (verdict, effects) = evaluate(state, &evidence, self.rules, self.exceptions, phase);
        match self.commit {
            // Switch: task 32. `CommitMode::Once` acts like `Twice`.
            CommitMode::Twice | CommitMode::Once => commit(state, &effects),
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use oas_decode::{FileType, LimitKind, Location, Skipped};
    use oas_engine::{Confidence, FieldScore, Reputation, WhenIncomplete};

    use super::*;

    /// Findings written by hand, in place of an inspection.
    #[derive(Default)]
    struct ByHand<'a> {
        after_head: Option<Finding>,
        at_end: Option<Finding>,
        gaps: Vec<Gap>,
        gaps_of_body: Vec<Gap>,
        /// The bodies that were examined.
        bodies: Option<&'a mut Vec<Vec<u8>>>,
    }

    impl Examined for ByHand<'_> {
        fn best(&self) -> Option<&Finding> {
            self.after_head.as_ref()
        }

        fn gaps(&self) -> &[Gap] {
            &self.gaps
        }

        fn body(&mut self, body: &[u8]) {
            if let Some(bodies) = &mut self.bodies {
                bodies.push(body.to_vec());
            }
            self.gaps.append(&mut self.gaps_of_body);
        }

        fn finish(self) -> Report {
            Report {
                best_after_head: self.after_head,
                best: self.at_end,
                events: Vec::new(),
                gaps: self.gaps,
            }
        }
    }

    fn finding(score: f64) -> Finding {
        Finding {
            location: Location::UrlParam,
            name: b"p".to_vec(),
            text: Vec::new(),
            score: FieldScore {
                score,
                score_unfiltered: score,
                keywords: vec![b"a".to_vec()],
                scored: Vec::new(),
                filtered: Vec::new(),
                parts: Vec::new(),
                pairs: Vec::new(),
            },
            patterns: BTreeMap::new(),
            attack_types: BTreeSet::new(),
        }
    }

    fn gap(reason: Reason) -> Vec<Gap> {
        vec![Gap {
            location: Location::Body,
            name: Vec::new(),
            reason,
        }]
    }

    fn run(state: &mut AssetState, commit: CommitMode, examined: ByHand<'_>) -> Processed {
        let judge = Judge {
            client: &Client {
                source: b"1",
                user_agent: b"a",
            },
            uri: b"/",
            rules: &Rules {
                enabled: true,
                prevent: Some(Confidence::Critical),
                log_all: false,
                incomplete: WhenIncomplete::Report,
            },
            exceptions: &RequestExceptions::default(),
            commit,
        };
        in_order(state, &judge, examined, b"body")
    }

    #[test]
    fn a_block_after_the_head_ends_the_request() {
        let mut bodies = Vec::new();
        let mut state = AssetState::new();
        let examined = ByHand {
            after_head: Some(finding(10.0)),
            bodies: Some(&mut bodies),
            ..ByHand::default()
        };
        let processed = run(&mut state, CommitMode::Twice, examined);
        assert!(processed.after_head.block);
        assert_eq!(processed.last, None);
        assert_eq!(processed.report.best_after_head, Some(finding(10.0)));
        assert!(bodies.is_empty());
        // Its events were applied all the same.
        assert_eq!(state.view(b"1", b"a").both.missed, 1);
    }

    #[test]
    fn a_clean_request_counts_twice() {
        for commit in [CommitMode::Twice, CommitMode::Once] {
            let mut bodies = Vec::new();
            let mut state = AssetState::new();
            let examined = ByHand {
                bodies: Some(&mut bodies),
                ..ByHand::default()
            };
            let processed = run(&mut state, commit, examined);
            assert!(!processed.after_head.block);
            assert!(processed.last.is_some_and(|last| !last.block));
            assert_eq!(bodies, [b"body"]);
            let view = state.view(b"1", b"a");
            assert_eq!((view.both.legit, view.count), (2, 1002));
        }
    }

    #[test]
    fn the_last_verdict_is_about_the_whole_report() {
        let mut state = AssetState::new();
        let examined = ByHand {
            at_end: Some(finding(10.0)),
            ..ByHand::default()
        };
        let processed = run(&mut state, CommitMode::Twice, examined);
        assert!(!processed.after_head.block);
        assert!(processed.last.is_some_and(|last| last.block));
        let both = state.view(b"1", b"a").both;
        assert_eq!((both.legit, both.missed), (1, 1));
    }

    #[test]
    fn only_a_limit_makes_a_request_incomplete() {
        let limit = || gap(Reason::Limit(LimitKind::Work));
        let skipped = || gap(Reason::SkippedContent(Skipped::File(FileType::Png)));
        for (gaps, gaps_of_body, complete, legit) in [
            (Vec::new(), Vec::new(), (true, true), 2),
            (skipped(), skipped(), (true, true), 2),
            (Vec::new(), limit(), (true, false), 1),
            (limit(), Vec::new(), (false, false), 0),
        ] {
            let mut state = AssetState::new();
            let examined = ByHand {
                gaps,
                gaps_of_body,
                ..ByHand::default()
            };
            let processed = run(&mut state, CommitMode::Twice, examined);
            let last = processed.last.is_some_and(|last| last.complete);
            assert_eq!((processed.after_head.complete, last), complete);
            assert_eq!(state.view(b"1", b"a").both.legit, legit);
        }
    }
}
