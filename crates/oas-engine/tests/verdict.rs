//! The steps of the decision, with a state that is written by hand.
#![allow(clippy::panic, clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::Location;
use oas_engine::{
    Cause, Class, Confidence, Effects, Evidence, FieldScore, Finding, HistoryKey, Phase,
    Reputation, ReputationView, RequestExceptions, Rules, Standing, StateEvent, Threat, Verdict,
    WhenIncomplete, evaluate,
};

struct State {
    view: ReputationView,
    fp_scores: (f64, f64),
    seen: bool,
}

const NEW: State = State {
    view: ReputationView {
        source: ENTRY,
        user_agent: ENTRY,
        both: ENTRY,
        mean: 40.0,
        variance: 100.0,
        count: 1000,
        avg_count: 20.0,
    },
    fp_scores: (10.0, 10.0),
    seen: false,
};

const ENTRY: oas_engine::Entry = oas_engine::Entry {
    legit: 0,
    attacks: 0.0,
    missed: 0,
    to_remove: false,
};

impl Reputation for State {
    fn view(&self, _source: &[u8], _user_agent: &[u8]) -> ReputationView {
        self.view
    }

    fn fp_scores(&self, uri: &[u8], name: &[u8]) -> (f64, f64) {
        assert_eq!((uri, name), (&b"/a"[..], &b"p"[..]));
        self.fp_scores
    }

    fn seen(&self, key: &HistoryKey<'_>) -> bool {
        match key {
            HistoryKey::UriParam(uri, name) => assert_eq!((*uri, *name), (&b"/a"[..], &b"p"[..])),
            HistoryKey::Client(source, agent) => {
                assert_eq!((*source, *agent), (&b"192.0.2.1"[..], &b"agent/1.0"[..]));
            }
        }
        self.seen
    }
}

#[track_caller]
fn near(ours: f64, expected: f64) {
    let distance = (ours - expected).abs();
    assert!(distance <= 1e-9 * expected.abs(), "{ours} != {expected}");
}

fn finding(score: f64, location: Location, keywords: &[&str]) -> Finding {
    Finding {
        location,
        name: b"p".to_vec(),
        text: b"text".to_vec(),
        score: FieldScore {
            score,
            score_unfiltered: score,
            keywords: keywords.iter().map(|k| k.as_bytes().to_vec()).collect(),
            scored: Vec::new(),
            filtered: Vec::new(),
            parts: Vec::new(),
            pairs: vec![b"a b".to_vec()],
        },
        patterns: BTreeMap::new(),
        attack_types: BTreeSet::new(),
    }
}

fn evidence(best: Option<&Finding>) -> Evidence<'_> {
    Evidence {
        source: b"192.0.2.1",
        user_agent: b"agent/1.0",
        uri: b"/a",
        best,
        complete: true,
        any_score: false,
    }
}

const RULES: Rules = Rules {
    enabled: true,
    prevent: Some(Confidence::Critical),
    log_all: false,
    incomplete: WhenIncomplete::Report,
};

fn plain(best: Option<&Finding>, phase: Phase) -> (Verdict, Effects) {
    let none = RequestExceptions::default();
    evaluate(&NEW, &evidence(best), &RULES, &none, phase)
}

fn with(exceptions: &RequestExceptions, best: Option<&Finding>) -> (Verdict, Effects) {
    evaluate(&NEW, &evidence(best), &RULES, exceptions, Phase::Final)
}

fn exceptions(accept: bool, reject: bool, no_log: bool) -> RequestExceptions {
    RequestExceptions {
        accept,
        reject,
        no_log,
        ids: BTreeSet::from(["one".to_owned()]),
    }
}

fn names(effects: &Effects) -> Vec<&'static str> {
    let name = |event: &StateEvent| match event {
        StateEvent::Clean { .. } => "Clean",
        StateEvent::Attack { .. } => "Attack",
        StateEvent::Observed { .. } => "Observed",
        StateEvent::Classified { .. } => "Classified",
        StateEvent::LearnScore { .. } => "LearnScore",
    };
    effects.events.iter().map(name).collect()
}

#[track_caller]
fn all_numbers_are_0(verdict: &Verdict) {
    let zero = Standing {
        relative: 0.0,
        absolute: 0.0,
    };
    assert_eq!(verdict.standing, zero);
    let numbers = [verdict.final_score, verdict.fp_factor];
    assert_eq!(numbers, [0.0; 2]);
    assert_eq!([verdict.mean, verdict.variance], [0.0; 2]);
}

#[test]
fn a_new_client_with_one_word_in_a_header() {
    use Threat::{High, Low, Medium};
    // Stage 1, final score, threat, and whether it blocks with critical, high and medium.
    for (score, last, threat, blocks) in [
        (1.5, 1.68759288, Low, [false, false, true]),
        (2.0, 2.25012384, Low, [false, false, true]),
        (2.5, 2.8126548, Low, [false, false, true]),
        (3.0, 3.37518576, Medium, [false, true, true]),
        (5.0, 5.6253096, Medium, [false, true, true]),
        (8.0, 9.00049536, High, [true, true, true]),
        (10.0, 10.0, High, [true, true, true]),
    ] {
        let best = finding(score, Location::Header, &["a"]);
        let all = [Confidence::Critical, Confidence::High, Confidence::Medium];
        for (confidence, block) in all.into_iter().zip(blocks) {
            let rules = Rules {
                prevent: Some(confidence),
                ..RULES
            };
            let none = RequestExceptions::default();
            let judged = evaluate(&NEW, &evidence(Some(&best)), &rules, &none, Phase::Final);
            let verdict = judged.0;
            near(verdict.final_score, last);
            assert_eq!((verdict.threat, verdict.block), (threat, block), "{score}");
            assert_eq!(verdict.cause, Cause::Score);
        }
        let rules = Rules {
            prevent: None,
            ..RULES
        };
        let none = RequestExceptions::default();
        let judged = evaluate(&NEW, &evidence(Some(&best)), &rules, &none, Phase::Final);
        assert!(!judged.0.block);
        assert_eq!(judged.0.threat, threat);
    }
}

#[test]
fn a_low_score_never_blocks() {
    let rules = Rules {
        prevent: Some(Confidence::Medium),
        ..RULES
    };
    for (score, threat) in [(0.0, Threat::None), (0.5, Threat::Info)] {
        let best = finding(score, Location::Header, &["a"]);
        let none = RequestExceptions::default();
        let judged = evaluate(&NEW, &evidence(Some(&best)), &rules, &none, Phase::Final);
        assert_eq!((judged.0.threat, judged.0.block), (threat, false));
    }
}

#[test]
fn the_factor_uses_the_stored_scores() {
    let best = finding(5.0, Location::UrlParam, &["a"]);
    // 510 / 251 after 20 false positives, 510 / 451 after 40.
    for (stored, factor) in [
        (10.0, 8.649),
        (510.0 / 251.0, 1.8489999999999998),
        (510.0 / 451.0, 1.089),
    ] {
        let state = State {
            fp_scores: (stored, stored),
            ..NEW
        };
        let none = RequestExceptions::default();
        let judged = evaluate(&state, &evidence(Some(&best)), &RULES, &none, Phase::Final);
        near(judged.0.fp_factor, factor);
    }
}

#[test]
fn keywords_choose_the_event() {
    for (keywords, name) in [
        (&["a"][..], "Attack"),
        (&["a", "b"], "Attack"),
        (&["probing"], "Observed"),
        (&["a", "probing"], "Observed"),
        (&["a", "b", "probing"], "Attack"),
    ] {
        let best = finding(5.0, Location::UrlParam, keywords);
        let (_, effects) = plain(Some(&best), Phase::AfterHeaders);
        assert_eq!(names(&effects)[..2], [name, "Classified"], "{keywords:?}");
    }
    // A finding without keywords is as good as none.
    let best = finding(5.0, Location::UrlParam, &[]);
    let (verdict, effects) = plain(Some(&best), Phase::AfterHeaders);
    assert_eq!(names(&effects), ["Clean"]);
    assert_eq!((verdict.final_score, verdict.fp_factor), (0.0, 0.0));
}

#[test]
fn only_some_locations_and_strengths_are_punished() {
    // A score of 1.1 has the strength 0.95139.
    for (location, score, expected) in [
        (Location::Url, 5.0, true),
        (Location::UrlParam, 5.0, true),
        (Location::Body, 5.0, true),
        (Location::Header, 5.0, false),
        (Location::Cookie, 5.0, false),
        (Location::Referer, 5.0, false),
        (Location::RefererParam, 5.0, false),
        (Location::Body, 1.1, false),
        (Location::Body, 1.2, true),
    ] {
        let best = finding(score, location, &["a"]);
        let (_, effects) = plain(Some(&best), Phase::Final);
        let StateEvent::Attack {
            punish, strength, ..
        } = &effects.events[0]
        else {
            panic!("{effects:?}");
        };
        assert_eq!(*punish, expected, "{location:?} {score}");
        near(*strength, score * 0.8649);
    }
}

#[test]
fn a_class_is_given_once_for_each_pair() {
    let class = |state: &State, best: &Finding| {
        let none = RequestExceptions::default();
        let judged = evaluate(state, &evidence(Some(best)), &RULES, &none, Phase::Final);
        let StateEvent::Classified { class, count, .. } = judged.1.events[1] else {
            panic!("{:?}", judged.1);
        };
        (class, count)
    };
    // `rel` is 1.42 for a new client.
    let best = finding(9.5, Location::Body, &["a", "b", "probing"]);
    assert_eq!(class(&NEW, &best), (Class::TruePositive, true));
    assert_eq!(
        class(&State { seen: true, ..NEW }, &best),
        (Class::Unknown, false)
    );
    // With a low mean, `rel` is above 5.
    let mut good = State { seen: false, ..NEW };
    good.view.mean = 5.0;
    let best = finding(2.0, Location::Header, &["a"]);
    assert_eq!(class(&good, &best), (Class::FalsePositive, true));
    // More than 3 keywords with `probing` do not count.
    let best = finding(2.0, Location::Header, &["a", "b", "c", "probing"]);
    assert_eq!(class(&good, &best), (Class::FalsePositive, false));
    let best = finding(2.0, Location::Header, &["a", "b", "c", "d"]);
    assert_eq!(class(&good, &best), (Class::FalsePositive, true));
    good.seen = true;
    assert_eq!(class(&good, &best), (Class::Unknown, false));
    // 4.37 is neither.
    let best = finding(2.0, Location::Header, &["a"]);
    assert_eq!(class(&NEW, &best), (Class::Unknown, false));
}

#[test]
fn evaluate_twice_gives_the_same() {
    let best = finding(9.5, Location::Body, &["a", "b"]);
    for phase in [Phase::AfterHeaders, Phase::Final] {
        assert_eq!(plain(Some(&best), phase), plain(Some(&best), phase));
        assert_eq!(plain(None, phase), plain(None, phase));
    }
}

#[test]
fn off_gives_no_events() {
    let best = finding(10.0, Location::Body, &["a"]);
    for log_all in [false, true] {
        let rules = Rules {
            enabled: false,
            log_all,
            ..RULES
        };
        let rejects = exceptions(false, true, false);
        let (verdict, effects) =
            evaluate(&NEW, &evidence(Some(&best)), &rules, &rejects, Phase::Final);
        assert_eq!(effects, Effects::default());
        assert_eq!((verdict.block, verdict.cause), (false, Cause::Off));
        assert_eq!(verdict.threat, Threat::None);
        assert!(!verdict.log && !verdict.force_log);
        assert!(verdict.complete);
        all_numbers_are_0(&verdict);
    }
}

#[test]
fn reject_wins_over_accept() {
    let best = finding(10.0, Location::Body, &["a"]);
    let (verdict, effects) = with(&exceptions(true, true, false), Some(&best));
    assert_eq!((verdict.block, verdict.cause), (true, Cause::Rejected));
    assert_eq!(verdict.threat, Threat::Info);
    assert!(verdict.force_log);
    // The steps are left out as soon as one exception accepts.
    assert_eq!(effects, Effects::default());
    all_numbers_are_0(&verdict);
}

#[test]
fn accept_leaves_the_steps_out() {
    let best = finding(10.0, Location::Body, &["a"]);
    let (verdict, effects) = with(&exceptions(true, false, false), Some(&best));
    assert_eq!((verdict.block, verdict.cause), (false, Cause::Accepted));
    assert_eq!(verdict.threat, Threat::None);
    assert!(verdict.force_log && !verdict.log);
    assert_eq!(effects, Effects::default());
    all_numbers_are_0(&verdict);
}

#[test]
fn a_reject_without_a_threat_is_info() {
    let rejects = exceptions(false, true, false);
    let (verdict, effects) = with(&rejects, None);
    assert_eq!((verdict.block, verdict.cause), (true, Cause::Rejected));
    assert_eq!(verdict.threat, Threat::Info);
    assert!(!verdict.log && verdict.force_log);
    assert_eq!(names(&effects), ["Clean", "LearnScore"]);
    // A threat that is there stays. It also blocks if nothing is prevented.
    let best = finding(10.0, Location::Header, &["a"]);
    let rules = Rules {
        prevent: None,
        ..RULES
    };
    let judged = evaluate(&NEW, &evidence(Some(&best)), &rules, &rejects, Phase::Final);
    assert_eq!(judged.0.threat, Threat::High);
    assert_eq!((judged.0.block, judged.0.cause), (true, Cause::Rejected));
}

#[test]
fn log_and_force_log() {
    let low = finding(1.5, Location::Header, &["a"]);
    let info = finding(0.5, Location::Header, &["a"]);
    for (best, log_all, log) in [
        (Some(&low), false, true),
        (Some(&info), false, false),
        (None, false, false),
        (Some(&info), true, true),
        (None, true, true),
    ] {
        let rules = Rules { log_all, ..RULES };
        let none = RequestExceptions::default();
        let (verdict, _) = evaluate(&NEW, &evidence(best), &rules, &none, Phase::Final);
        assert_eq!((verdict.log, verdict.force_log), (log, false));
    }
    // An exception that matched is enough, unless one suppresses the log.
    assert!(with(&exceptions(false, false, false), None).0.force_log);
    assert!(!with(&exceptions(false, false, true), None).0.force_log);
    assert!(!with(&exceptions(true, false, true), None).0.force_log);
    assert!(!with(&exceptions(false, true, true), None).0.force_log);
    // Accepting and rejecting is enough without an id too.
    for (accept, reject) in [(true, false), (false, true)] {
        let no_ids = RequestExceptions {
            accept,
            reject,
            ..RequestExceptions::default()
        };
        assert!(with(&no_ids, None).0.force_log);
    }
}

#[test]
fn a_request_over_a_limit_is_never_clean() {
    for incomplete in BOTH {
        let none = RequestExceptions::default();
        let (verdict, effects) = over_a_limit(None, incomplete, &none, Phase::AfterHeaders);
        assert_eq!(names(&effects), ["Observed"]);
        assert!(!verdict.complete);
        let best = finding(10.0, Location::Body, &["a"]);
        let (verdict, effects) = over_a_limit(Some(&best), incomplete, &none, Phase::AfterHeaders);
        assert_eq!(names(&effects), ["Attack", "Classified", "LearnScore"]);
        assert!(!verdict.complete && verdict.block);
    }
    let accepts = exceptions(true, false, false);
    let judged = over_a_limit(None, WhenIncomplete::Report, &accepts, Phase::Final);
    assert!(!judged.0.complete);
}

const BOTH: [WhenIncomplete; 2] = [WhenIncomplete::Report, WhenIncomplete::Block];
const PHASES: [Phase; 2] = [Phase::AfterHeaders, Phase::Final];

/// Judges evidence that is not complete.
fn over_a_limit(
    best: Option<&Finding>,
    incomplete: WhenIncomplete,
    exceptions: &RequestExceptions,
    phase: Phase,
) -> (Verdict, Effects) {
    let over = Evidence {
        complete: false,
        ..evidence(best)
    };
    let rules = Rules {
        incomplete,
        ..RULES
    };
    evaluate(&NEW, &over, &rules, exceptions, phase)
}

#[test]
fn prevent_blocks_an_incomplete_request() {
    let none = RequestExceptions::default();
    for phase in PHASES {
        for confidence in [Confidence::Critical, Confidence::High, Confidence::Medium] {
            for complete in [false, true] {
                let evidence = Evidence {
                    complete,
                    ..evidence(None)
                };
                let judge = |incomplete| {
                    let rules = Rules {
                        prevent: Some(confidence),
                        incomplete,
                        ..RULES
                    };
                    evaluate(&NEW, &evidence, &rules, &none, phase)
                };
                let (report, block) = (judge(BOTH[0]), judge(BOTH[1]));
                assert_eq!((report.0.block, report.0.cause), (false, Cause::Score));
                // The verdict says that it is not complete with both values.
                assert_eq!((report.0.complete, report.0.log), (complete, !complete));
                if complete {
                    assert_eq!(block, report);
                    continue;
                }
                assert_eq!((block.0.block, block.0.cause), (true, Cause::Incomplete));
                assert_eq!(block.0.threat, Threat::None);
                // The limit itself teaches nothing: the events are the same.
                assert_eq!(block.1, report.1);
                let expected = Verdict {
                    block: true,
                    cause: Cause::Incomplete,
                    ..report.0
                };
                assert_eq!(block.0, expected);
            }
        }
    }
}

#[test]
fn detect_only_logs_it() {
    let best = finding(10.0, Location::Body, &["a"]);
    let none = RequestExceptions::default();
    for incomplete in BOTH {
        for phase in PHASES {
            for best in [None, Some(&best)] {
                let over = Evidence {
                    complete: false,
                    ..evidence(best)
                };
                let rules = Rules {
                    prevent: None,
                    incomplete,
                    ..RULES
                };
                let (verdict, _) = evaluate(&NEW, &over, &rules, &none, phase);
                assert_eq!((verdict.block, verdict.cause), (false, Cause::Score));
                assert!(verdict.log && !verdict.complete && !verdict.force_log);
            }
        }
    }
}

#[test]
fn accept_wins_over_incomplete() {
    let accepts = exceptions(true, false, false);
    for incomplete in BOTH {
        for phase in PHASES {
            let (verdict, effects) = over_a_limit(None, incomplete, &accepts, phase);
            assert_eq!((verdict.block, verdict.cause), (false, Cause::Accepted));
            assert!(verdict.log && !verdict.complete);
            assert_eq!(effects, Effects::default());
            all_numbers_are_0(&verdict);
        }
    }
}

#[test]
fn reject_stays_rejected() {
    for accept in [false, true] {
        let rejects = exceptions(accept, true, false);
        for phase in PHASES {
            let report = over_a_limit(None, WhenIncomplete::Report, &rejects, phase);
            let block = over_a_limit(None, WhenIncomplete::Block, &rejects, phase);
            assert_eq!((block.0.block, block.0.cause), (true, Cause::Rejected));
            assert_eq!(block.0.threat, Threat::Info);
            assert_eq!(block, report);
        }
    }
}

#[test]
fn a_block_by_score_keeps_its_cause() {
    let best = finding(10.0, Location::Header, &["a"]);
    let none = RequestExceptions::default();
    for phase in PHASES {
        let report = over_a_limit(Some(&best), WhenIncomplete::Report, &none, phase);
        let block = over_a_limit(Some(&best), WhenIncomplete::Block, &none, phase);
        assert_eq!((block.0.block, block.0.cause), (true, Cause::Score));
        assert_eq!(block, report);
    }
}

#[test]
fn a_finding_from_an_incomplete_scan_keeps_its_score() {
    // Too low to block with `Critical`.
    let best = finding(2.0, Location::Header, &["a"]);
    let none = RequestExceptions::default();
    for phase in PHASES {
        let complete = plain(Some(&best), phase);
        for incomplete in BOTH {
            let (verdict, effects) = over_a_limit(Some(&best), incomplete, &none, phase);
            near(verdict.final_score, 2.25012384);
            assert_eq!(verdict.threat, Threat::Low);
            assert_eq!(verdict.block, incomplete == WhenIncomplete::Block);
            let expected = Verdict {
                block: verdict.block,
                cause: verdict.cause,
                complete: false,
                ..complete.0.clone()
            };
            assert_eq!(verdict, expected);
            assert_eq!(effects, complete.1);
        }
    }
}

#[test]
fn an_incomplete_request_is_not_judged_if_protection_is_off() {
    for incomplete in BOTH {
        let over = Evidence {
            complete: false,
            ..evidence(None)
        };
        let rules = Rules {
            enabled: false,
            incomplete,
            ..RULES
        };
        let none = RequestExceptions::default();
        let (verdict, effects) = evaluate(&NEW, &over, &rules, &none, Phase::Final);
        assert_eq!((verdict.block, verdict.cause), (false, Cause::Off));
        assert!(!verdict.log && !verdict.complete);
        assert_eq!(effects, Effects::default());
    }
}

#[test]
fn learn_score_comes_at_the_end_or_with_a_block() {
    let high = finding(10.0, Location::Header, &["a"]);
    let low = finding(2.0, Location::Header, &["a"]);
    let has = |best, phase| names(&plain(best, phase).1).contains(&"LearnScore");
    assert!(has(Some(&high), Phase::AfterHeaders));
    assert!(!has(Some(&low), Phase::AfterHeaders));
    assert!(!has(None, Phase::AfterHeaders));
    for best in [Some(&high), Some(&low), None] {
        assert!(has(best, Phase::Final));
    }
}

#[test]
fn learn_score_says_what_the_text_lists() {
    let learned = |best: Option<&Finding>| plain(best, Phase::Final).1.events.pop().unwrap();
    let best = finding(2.0, Location::Header, &["a", "b"]);
    let StateEvent::LearnScore {
        class,
        headers_pool,
        keywords,
        pairs,
        html,
        reputation,
    } = learned(Some(&best))
    else {
        panic!("no LearnScore");
    };
    assert_eq!((class, headers_pool, html), (Class::Unknown, true, false));
    assert_eq!(keywords, [b"a", b"b"]);
    assert_eq!(pairs, [b"a b"]);
    near(reputation, 4.37);

    let StateEvent::LearnScore {
        headers_pool,
        keywords,
        pairs,
        ..
    } = learned(None)
    else {
        panic!("no LearnScore");
    };
    assert!(!headers_pool && keywords.is_empty() && pairs.is_empty());

    for (text, expected) in [
        ("</</</", false),
        ("</</</</", true),
        ("<p<p<p<p<p                      ", false),
        ("<p<p<p<p<p<p                    ", true),
        ("<html<p<div<img<ul<li<body<a", false),
        ("<html<p<div<img<ul<li<body<a   ", true),
        ("<P<P<P<P<P<P                    ", false),
        ("", false),
    ] {
        let best = Finding {
            text: text.as_bytes().to_vec(),
            ..finding(2.0, Location::Body, &["a"])
        };
        let StateEvent::LearnScore {
            html, headers_pool, ..
        } = learned(Some(&best))
        else {
            panic!("no LearnScore");
        };
        assert_eq!((html, headers_pool), (expected, false), "{text}");
    }
}

#[test]
fn any_score_teaches_with_reputation_10() {
    let best = finding(2.0, Location::UrlParam, &["a"]);
    for best in [Some(&best), None] {
        let judge = |any_score| {
            let evidence = Evidence {
                any_score,
                ..evidence(best)
            };
            let none = RequestExceptions::default();
            evaluate(&NEW, &evidence, &RULES, &none, Phase::Final)
        };
        let learned = |effects: &Effects| match effects.events.last() {
            Some(StateEvent::LearnScore { reputation, .. }) => *reputation,
            _ => panic!("no LearnScore"),
        };
        let (relative, any) = (judge(false), judge(true));
        // Without it, the relative reputation.
        near(learned(&relative.1), relative.0.standing.relative);
        assert_ne!(learned(&relative.1), 10.0);
        assert_eq!(learned(&any.1), 10.0);
        // Nothing else changes.
        assert_eq!(any.0, relative.0);
        let before = |effects: &Effects| effects.events.split_last().unwrap().1.to_vec();
        assert_eq!(before(&any.1), before(&relative.1));
    }
}
