//! One request from its first byte to the last verdict.

use oas_engine::{
    Effects, Engine, Evidence, Finding, Gap, Inspection, Phase, Reason, Report, RequestExceptions,
    RequestHead, Rules, Trace, Verdict, evaluate, normalise_uri,
};

use crate::AssetState;

/// How often a request changes the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitMode {
    /// After each verdict: after the headers and at the end.
    Twice,
    /// After the last verdict: at the end, or after the headers if the request is blocked there.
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
///
/// `exceptions` is called once before each of the two judgements. An exception can name a parameter
/// of the body, and these are only known the second time. If one accepts the request because of its
/// head, it also counts at the end.
#[allow(clippy::too_many_arguments)] // Each has another owner and another life.
pub fn process<T: Trace>(
    state: &mut AssetState,
    engine: &Engine<'_>,
    client: &Client<'_>,
    head: &RequestHead<'_>,
    body: &[u8],
    rules: &Rules,
    exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
    commit: CommitMode,
    trace: &mut T,
) -> Processed {
    let judge = Judge {
        client,
        uri: &normalise_uri(head.uri),
        rules,
        commit,
        any_score: engine.any_score,
    };
    let examined = Inspection::head(engine, head, trace);
    in_order(
        state,
        &judge,
        examined,
        body,
        exceptions,
        &mut crate::commit,
    )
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

/// `apply` gets the events that count.
fn in_order(
    state: &mut AssetState,
    judge: &Judge<'_>,
    mut examined: impl Examined,
    body: &[u8],
    exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
    apply: &mut dyn FnMut(&mut AssetState, &Effects),
) -> Processed {
    let is_limit = |gap: &Gap| matches!(gap.reason, Reason::Limit(_));
    let complete = !examined.gaps().iter().any(is_limit);
    let phase = Phase::AfterHeaders;
    let of_head = exceptions(phase);
    let (after_head, effects) = judge.verdict(state, examined.best(), complete, &of_head, phase);
    let applies = match judge.commit {
        CommitMode::Twice => true,
        // Only if it is the last verdict.
        CommitMode::Once => after_head.block,
    };
    if applies {
        apply(state, &effects);
    }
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
    let mut of_all = exceptions(Phase::Final);
    if of_head.accept {
        of_all.accept = true;
        of_all.ids.extend(of_head.ids);
    }
    let complete = report.is_complete();
    let (last, effects) = judge.verdict(state, best, complete, &of_all, Phase::Final);
    apply(state, &effects);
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
    commit: CommitMode,
    any_score: bool,
}

impl Judge<'_> {
    /// Judges without changing the state.
    fn verdict(
        &self,
        state: &AssetState,
        best: Option<&Finding>,
        complete: bool,
        exceptions: &RequestExceptions,
        phase: Phase,
    ) -> (Verdict, Effects) {
        let evidence = Evidence {
            source: self.client.source,
            user_agent: self.client.user_agent,
            uri: self.uri,
            best,
            complete,
            any_score: self.any_score,
        };
        evaluate(state, &evidence, self.rules, exceptions, phase)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use oas_decode::{FileType, LimitKind, Location, Skipped};
    use oas_engine::{
        Cause, Class, Confidence, FieldScore, Reputation, StateEvent, WhenIncomplete,
    };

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
        run_with(state, commit, examined, &mut |_| {
            RequestExceptions::default()
        })
    }

    fn run_with(
        state: &mut AssetState,
        commit: CommitMode,
        examined: ByHand<'_>,
        exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
    ) -> Processed {
        run_seen(state, commit, examined, exceptions, &mut Vec::new())
    }

    /// `applied` gets the events of each change of the state.
    fn run_seen(
        state: &mut AssetState,
        commit: CommitMode,
        examined: ByHand<'_>,
        exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
        applied: &mut Vec<Effects>,
    ) -> Processed {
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
            commit,
            any_score: false,
        };
        let mut apply = |state: &mut AssetState, effects: &Effects| {
            applied.push(effects.clone());
            crate::commit(state, effects);
        };
        in_order(state, &judge, examined, b"body", exceptions, &mut apply)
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
    fn a_clean_request_counts_for_each_change() {
        for (commit, times) in [(CommitMode::Twice, 2), (CommitMode::Once, 1)] {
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
            let counted = (view.both.legit, view.count);
            assert_eq!(counted, (times, 1000 + u64::from(times)));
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

    /// Exceptions with this id.
    fn exceptions(accept: bool, reject: bool, id: &str) -> RequestExceptions {
        RequestExceptions {
            accept,
            reject,
            no_log: false,
            ids: BTreeSet::from([id.to_owned()]),
        }
    }

    #[test]
    fn a_request_exception_can_name_a_parameter_of_the_body() {
        for (accept, score) in [(false, None), (true, Some(10.0))] {
            // Without the exception the verdict is the other one.
            let examined = |bodies| ByHand {
                at_end: score.map(finding),
                bodies,
                ..ByHand::default()
            };
            let mut state = AssetState::new();
            let without = run(&mut state, CommitMode::Twice, examined(None));
            assert_eq!(without.last.map(|last| last.block), Some(accept));

            let mut state = AssetState::new();
            let mut phases = Vec::new();
            let mut of_phase = |phase| {
                phases.push(phase);
                // The parameter is known only after the body was examined.
                match phase {
                    Phase::AfterHeaders => RequestExceptions::default(),
                    Phase::Final => exceptions(accept, !accept, "body"),
                }
            };
            let mut bodies = Vec::new();
            let examined = examined(Some(&mut bodies));
            let processed = run_with(&mut state, CommitMode::Twice, examined, &mut of_phase);
            assert_eq!(phases, [Phase::AfterHeaders, Phase::Final]);
            assert_eq!(bodies, [b"body"]);
            assert_eq!(processed.after_head.cause, Cause::Score);
            let last = processed.last.map(|last| (last.block, last.cause));
            let cause = if accept {
                Cause::Accepted
            } else {
                Cause::Rejected
            };
            assert_eq!(last, Some((!accept, cause)));
        }
    }

    #[test]
    fn an_exception_that_accepts_the_head_counts_at_the_end_too() {
        let examined = || ByHand {
            at_end: Some(finding(10.0)),
            ..ByHand::default()
        };
        let mut state = AssetState::new();
        let mut of_phase = |phase| match phase {
            Phase::AfterHeaders => exceptions(true, false, "head"),
            Phase::Final => RequestExceptions::default(),
        };
        let processed = run_with(&mut state, CommitMode::Twice, examined(), &mut of_phase);
        assert_eq!(processed.after_head.cause, Cause::Accepted);
        let last = processed.last.map(|last| (last.block, last.cause));
        assert_eq!(last, Some((false, Cause::Accepted)));
        // One that rejects at the end is stronger.
        let mut of_phase = |phase| match phase {
            Phase::AfterHeaders => exceptions(true, false, "head"),
            Phase::Final => exceptions(false, true, "body"),
        };
        let processed = run_with(&mut state, CommitMode::Twice, examined(), &mut of_phase);
        let last = processed.last.map(|last| (last.block, last.cause));
        assert_eq!(last, Some((true, Cause::Rejected)));
    }

    #[test]
    fn the_exceptions_are_asked_once_if_the_head_is_blocked() {
        let mut state = AssetState::new();
        let examined = ByHand {
            after_head: Some(finding(10.0)),
            ..ByHand::default()
        };
        let mut calls = 0;
        let mut of_phase = |_| {
            calls += 1;
            RequestExceptions::default()
        };
        let processed = run_with(&mut state, CommitMode::Twice, examined, &mut of_phase);
        assert_eq!((processed.last, calls), (None, 1));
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

    fn none(_: Phase) -> RequestExceptions {
        RequestExceptions::default()
    }

    fn classes(effects: &Effects) -> Vec<Class> {
        let classes = effects.events.iter().filter_map(|event| match event {
            StateEvent::Classified { class, .. } => Some(*class),
            _ => None,
        });
        classes.collect()
    }

    fn learned(effects: &Effects) -> Option<Class> {
        effects.events.iter().find_map(|event| match event {
            StateEvent::LearnScore { class, .. } => Some(*class),
            _ => None,
        })
    }

    #[test]
    fn an_attack_in_a_header_is_classified_at_the_end() {
        use Class::{TruePositive, Unknown};
        // Too low to block after the headers.
        let in_header = || Finding {
            location: Location::Header,
            ..finding(2.0)
        };
        let in_body = || Finding {
            location: Location::Body,
            ..finding(10.0)
        };
        let run = |attacks, commit, at_end| {
            let mut state = AssetState::new();
            for _ in 0..attacks {
                let attack = StateEvent::Attack {
                    source: b"1".to_vec(),
                    user_agent: b"a".to_vec(),
                    strength: 5.0,
                    punish: true,
                };
                let events = vec![attack];
                crate::commit(&mut state, &Effects { events });
            }
            let examined = ByHand {
                after_head: Some(in_header()),
                at_end: Some(at_end),
                ..ByHand::default()
            };
            let mut applied = Vec::new();
            let processed = run_seen(&mut state, commit, examined, &mut none, &mut applied);
            assert!(!processed.after_head.block);
            let classes: Vec<_> = applied.iter().map(classes).collect();
            (classes, applied.iter().map(learned).collect::<Vec<_>>())
        };
        // The client is known for attacks. With `Twice` the first event takes the class away from
        // the last one, and only that one is learned.
        assert_eq!(
            run(3, CommitMode::Twice, in_header()),
            (
                vec![vec![TruePositive], vec![Unknown]],
                vec![None, Some(Unknown)]
            )
        );
        assert_eq!(
            run(3, CommitMode::Once, in_header()),
            (vec![vec![TruePositive]], vec![Some(TruePositive)])
        );
        // A new client: with `Twice` the class of the first event is not the final one.
        let (of_twice, _) = run(0, CommitMode::Twice, in_body());
        assert_eq!(of_twice.first(), Some(&vec![Unknown]));
        assert_eq!(
            run(0, CommitMode::Once, in_body()),
            (vec![vec![TruePositive]], vec![Some(TruePositive)])
        );
    }

    /// Random numbers with a fixed start (xorshift).
    struct Random(u64);

    impl Random {
        fn below(&mut self, end: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 33) % end
        }

        fn finding(&mut self) -> Option<Finding> {
            let scores = [None, Some(1.0), Some(3.0), Some(5.0), Some(7.0), Some(10.0)];
            let locations = [Location::Url, Location::Body, Location::Header];
            let score = scores[usize::try_from(self.below(6)).unwrap()]?;
            Some(Finding {
                location: locations[usize::try_from(self.below(3)).unwrap()],
                name: vec![b'p', u8::try_from(self.below(3)).unwrap()],
                ..finding(score)
            })
        }

        fn gaps(&mut self) -> Vec<Gap> {
            if self.below(5) == 0 {
                gap(Reason::Limit(LimitKind::Work))
            } else {
                Vec::new()
            }
        }

        fn exceptions(&mut self) -> RequestExceptions {
            match self.below(8) {
                0 => exceptions(true, false, "a"),
                1 => exceptions(false, true, "b"),
                2 => exceptions(true, true, "c"),
                _ => RequestExceptions::default(),
            }
        }
    }

    #[test]
    fn the_verdict_after_the_head_is_the_same_with_both() {
        let mut random = Random(1);
        let (mut blocked, mut passed) = (0, 0);
        for _ in 0..500 {
            // The same events for both.
            let mut states = [AssetState::new(), AssetState::new()];
            for _ in 0..random.below(20) {
                let at_end = random.finding();
                for state in &mut states {
                    let examined = ByHand {
                        at_end: at_end.clone(),
                        ..ByHand::default()
                    };
                    let _ = run(state, CommitMode::Twice, examined);
                }
            }
            let (after_head, at_end) = (random.finding(), random.finding());
            let (gaps, gaps_of_body) = (random.gaps(), random.gaps());
            let of_phases = [random.exceptions(), random.exceptions()];
            let [twice, once] = &mut states;
            let of_mode = [(twice, CommitMode::Twice), (once, CommitMode::Once)];
            let [twice, once] = of_mode.map(|(state, commit)| {
                let examined = ByHand {
                    after_head: after_head.clone(),
                    at_end: at_end.clone(),
                    gaps: gaps.clone(),
                    gaps_of_body: gaps_of_body.clone(),
                    bodies: None,
                };
                let mut of_phase = |phase| match phase {
                    Phase::AfterHeaders => of_phases[0].clone(),
                    Phase::Final => of_phases[1].clone(),
                };
                run_with(state, commit, examined, &mut of_phase)
            });
            assert_eq!(twice.after_head, once.after_head);
            assert_eq!(twice.last.is_none(), once.last.is_none());
            if once.after_head.block {
                blocked += 1;
            } else {
                passed += 1;
            }
        }
        assert!(blocked > 50 && passed > 50, "{blocked} {passed}");
    }

    #[test]
    fn once_visits_fewer_entries_for_a_clean_request() {
        let visits = |commit| {
            let mut state = AssetState::new();
            let _ = run(&mut state, commit, ByHand::default());
            // The entries are there now, as for most requests.
            let before = state.visits();
            let _ = run(&mut state, commit, ByHand::default());
            state.visits() - before
        };
        // A verdict visits 3 entries, and an event 7.
        assert_eq!(visits(CommitMode::Twice), 2 * (3 + 7));
        assert_eq!(visits(CommitMode::Once), 2 * 3 + 7);
    }
}
