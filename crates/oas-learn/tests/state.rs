//! The state after the events of whole requests.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::Location;
use oas_engine::{
    Class, Confidence, Effects, Entry, Evidence, FieldScore, Finding, HistoryKey, Phase,
    Reputation, ReputationView, RequestExceptions, Rules, StateEvent, Verdict, WhenIncomplete,
    evaluate,
};
use oas_learn::{AssetState, commit};

const MAX: u32 = 100_000;

#[track_caller]
fn near(ours: f64, expected: f64) {
    let distance = (ours - expected).abs();
    assert!(distance <= 1e-9 * expected.abs(), "{ours} != {expected}");
}

fn finding(score: f64, location: Location, name: &[u8], keywords: &[&str]) -> Finding {
    Finding {
        location,
        name: name.to_vec(),
        text: Vec::new(),
        score: FieldScore {
            score,
            score_unfiltered: score,
            keywords: keywords.iter().map(|k| k.as_bytes().to_vec()).collect(),
            scored: Vec::new(),
            filtered: Vec::new(),
            parts: Vec::new(),
            pairs: Vec::new(),
        },
        patterns: BTreeMap::new(),
        attack_types: BTreeSet::new(),
    }
}

struct Request {
    source: Vec<u8>,
    user_agent: Vec<u8>,
    uri: Vec<u8>,
    best: Option<Finding>,
}

fn request(best: Option<Finding>) -> Request {
    Request {
        source: b"192.0.2.1".to_vec(),
        user_agent: b"agent/1.0".to_vec(),
        uri: b"/a".to_vec(),
        best,
    }
}

fn judge(state: &AssetState, request: &Request) -> (Verdict, Effects) {
    let evidence = Evidence {
        source: &request.source,
        user_agent: &request.user_agent,
        uri: &request.uri,
        best: request.best.as_ref(),
        complete: true,
        any_score: false,
    };
    let rules = Rules {
        enabled: true,
        prevent: Some(Confidence::Critical),
        log_all: false,
        incomplete: WhenIncomplete::Report,
    };
    let none = RequestExceptions::default();
    evaluate(state, &evidence, &rules, &none, Phase::Final)
}

fn run(state: &mut AssetState, request: &Request) -> (Verdict, Class) {
    let (verdict, effects) = judge(state, request);
    commit(state, &effects);
    let class = effects.events.iter().find_map(|event| match event {
        StateEvent::Classified { class, .. } => Some(*class),
        _ => None,
    });
    (verdict, class.unwrap_or(Class::Unknown))
}

fn view(state: &AssetState, request: &Request) -> ReputationView {
    state.view(&request.source, &request.user_agent)
}

fn one(event: StateEvent) -> Effects {
    Effects {
        events: vec![event],
    }
}

fn clean(source: &[u8], user_agent: &[u8]) -> Effects {
    one(StateEvent::Clean {
        source: source.to_vec(),
        user_agent: user_agent.to_vec(),
    })
}

fn classified(class: Class, uri: &[u8], name: &[u8], count: bool) -> Effects {
    one(StateEvent::Classified {
        class,
        uri: uri.to_vec(),
        name: name.to_vec(),
        source: b"192.0.2.1".to_vec(),
        user_agent: b"agent/1.0".to_vec(),
        count,
    })
}

/// Random numbers with a fixed start (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap() % end
    }

    fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }

    fn request(&mut self) -> Request {
        let words = ["a", "b", "c", "probing", "select"];
        let keywords = &words[self.below(5)..];
        let score = self.pick(&[0.0, 1.0, 1.5, 3.0, 5.0, 8.0, 10.0]);
        let location = self.pick(&[
            Location::Url,
            Location::UrlParam,
            Location::Body,
            Location::Header,
            Location::Cookie,
        ]);
        let name = self.pick(&[b"p", b"q"]);
        let best = finding(score, location, name, keywords);
        Request {
            source: self.pick(&[b"1", b"2", b"3"]).to_vec(),
            user_agent: self.pick(&[b"x", b"y"]).to_vec(),
            uri: self.pick(&[b"/a", b"/b"]).to_vec(),
            best: (self.below(3) > 0).then_some(best),
        }
    }
}

#[test]
fn clean_requests_of_a_new_client() {
    let mut state = AssetState::new();
    for number in 1..=200 {
        let (verdict, class) = run(&mut state, &request(None));
        assert_eq!((verdict.final_score, verdict.fp_factor), (0.0, 0.0));
        assert_eq!(class, Class::Unknown);
        let (relative, absolute, mean, variance) = match number {
            1 => (4.37, 61.992, 40.02197002997003, 100.3827821169839),
            2 => (4.37, 61.992, 40.04389620758483, 100.76383772176204),
            200 => (4.43, 63.0, 43.804773333333294, 155.72814436195583),
            _ => continue,
        };
        near(verdict.standing.relative, relative);
        near(verdict.standing.absolute, absolute);
        let after = view(&state, &request(None));
        for (ours, expected) in [
            (verdict.mean, mean),
            (verdict.variance, variance),
            (after.mean, mean),
            (after.variance, variance),
        ] {
            near(ours, expected);
        }
    }
}

#[test]
fn the_same_attack_several_times() {
    use Class::{TruePositive, Unknown};
    let attack = request(Some(finding(5.0, Location::UrlParam, b"p", &["a", "b"])));
    let mut state = AssetState::new();
    for (relative, absolute, class, last) in [
        (1.58, 19.07712, Unknown, 7.5557664),
        (1.3, 12.4488, TruePositive, 7.749504),
        (1.2, 9.29152, Unknown, 7.818696),
        (1.15, 7.424, Unknown, 7.853292),
        (1.13, 6.38848, Unknown, 7.8671304),
        (1.12, 5.4432, Unknown, 7.8740496),
    ] {
        let (verdict, found) = run(&mut state, &attack);
        near(verdict.standing.relative, relative);
        near(verdict.standing.absolute, absolute);
        near(verdict.final_score, last);
        assert_eq!(found, class);
    }
}

#[test]
fn one_request_of_a_new_client() {
    use Class::{TruePositive, Unknown};
    use Location::{Body, Header};
    let three = &["a", "b", "probing"][..];
    for (score, location, keywords, relative, absolute, class, last) in [
        (2.0, Header, &three[..1], 4.37, 61.992, Unknown, 2.25012384),
        (9.5, Body, &three[1..], 4.37, 61.992, Unknown, 10.0),
        (9.5, Body, three, 1.42, 15.50016, TruePositive, 10.0),
    ] {
        let best = finding(score, location, b"p", keywords);
        let (verdict, found) = run(&mut AssetState::new(), &request(Some(best)));
        near(verdict.standing.relative, relative);
        near(verdict.standing.absolute, absolute);
        near(verdict.final_score, last);
        assert_eq!(found, class);
    }
}

#[test]
fn an_attack_after_100_clean_requests() {
    let mut state = AssetState::new();
    for _ in 0..100 {
        let _ = run(&mut state, &request(None));
    }
    let best = finding(4.0, Location::UrlParam, b"p", &["a"]);
    let (verdict, class) = run(&mut state, &request(Some(best)));
    near(verdict.standing.relative, 2.51);
    near(verdict.standing.absolute, 32.19264);
    near(verdict.final_score, 5.52982464);
    assert_eq!(class, Class::Unknown);
}

#[test]
fn evaluate_and_commit_have_the_same_numbers() {
    for seed in 1..=50 {
        let mut random = Random(seed);
        let mut state = AssetState::new();
        for _ in 0..300 {
            let request = random.request();
            let judged = judge(&state, &request);
            assert_eq!(judged, judge(&state, &request));
            commit(&mut state, &judged.1);
            let after = view(&state, &request);
            let numbers = (judged.0.mean, judged.0.variance);
            assert_eq!((after.mean, after.variance), numbers);
        }
        assert!(state.view(b"1", b"x").count > 1300);
    }
}

/// The scores as they are after the next computation, so they show the counters.
fn scores_of_counters(state: &mut AssetState) -> Vec<(f64, f64)> {
    for _ in 0..20 {
        let other = classified(Class::TruePositive, b"/other", b"other", true);
        commit(state, &other);
    }
    let pages = [(b"/a", b"p"), (b"/b", b"q")];
    pages.map(|(uri, name)| state.fp_scores(uri, name)).to_vec()
}

#[test]
fn effects_of_two_requests_can_be_applied_in_any_order() {
    let mut strangers = 0;
    for seed in 1..=400 {
        let mut random = Random(seed);
        let before: Vec<_> = (0..random.below(60)).map(|_| random.request()).collect();
        let pair = [random.request(), random.request()];
        let [mut one, mut other] = [[0, 1], [1, 0]].map(|order| {
            let mut state = AssetState::new();
            for request in &before {
                let _ = run(&mut state, request);
            }
            let effects = [&pair[0], &pair[1]].map(|request| judge(&state, request).1);
            for number in order {
                commit(&mut state, &effects[number]);
            }
            state
        });
        let share = pair[0].source == pair[1].source || pair[0].user_agent == pair[1].user_agent;
        for request in &pair {
            let (a, b) = (view(&one, request), view(&other, request));
            for (a, b) in [
                (a.source, b.source),
                (a.user_agent, b.user_agent),
                (a.both, b.both),
            ] {
                assert_eq!((a.legit, a.missed), (b.legit, b.missed));
                near(a.attacks, b.attacks);
            }
            assert_eq!(a.count, b.count);
            if !share {
                strangers += 1;
                near(a.mean, b.mean);
                near(a.variance, b.variance);
            }
        }
        assert_eq!(scores_of_counters(&mut one), scores_of_counters(&mut other));
    }
    assert!(strangers > 100);
}

/// The counter starts at 1000, and each clean request adds 1.
#[test]
fn an_entry_is_removed_at_the_second_cleanup() {
    let (first, other) = (clean(b"1", b"a"), clean(b"2", b"b"));
    let marked = |legit| Entry {
        legit,
        to_remove: true,
        ..Entry::default()
    };
    let mut state = AssetState::new();
    commit(&mut state, &first);
    for _ in 0..198_998 {
        commit(&mut state, &other);
    }
    let before = state.view(b"1", b"a");
    assert_eq!((before.count, before.avg_count), (199_999, 20.0));
    assert!(!before.both.to_remove);
    commit(&mut state, &other);
    // The view is already the one after the cleanup.
    let at = state.view(b"1", b"a");
    assert_eq!((at.count, at.avg_count), (200_000, 99_500.0));
    assert_eq!([at.source, at.user_agent, at.both], [marked(1); 3]);
    // Use does not help.
    commit(&mut state, &first);
    let after = state.view(b"1", b"a");
    assert_eq!((after.count, after.avg_count), (200_001, 99_500.0));
    assert_eq!([after.source, after.user_agent, after.both], [marked(2); 3]);
    // One that is made now stays at the next cleanup.
    commit(&mut state, &clean(b"3", b"a"));
    for _ in 0..199_997 {
        commit(&mut state, &other);
    }
    assert_eq!(state.view(b"1", b"a").both, marked(2));
    commit(&mut state, &other);
    let at = state.view(b"1", b"a");
    let mean = f64::from(2 + 1 + 198_999 + 199_998) / 3.0;
    assert_eq!((at.count, at.avg_count), (400_000, mean));
    assert_eq!([at.source, at.user_agent, at.both], [Entry::default(); 3]);
    let third = state.view(b"3", b"a");
    assert_eq!([third.source, third.both], [marked(1); 2]);
    // It is made again, with a new life.
    commit(&mut state, &first);
    let again = Entry {
        legit: 1,
        ..Entry::default()
    };
    assert_eq!(state.view(b"1", b"a").both, again);
    for _ in 0..199_999 {
        commit(&mut state, &other);
    }
    let at = state.view(b"1", b"a");
    // The client `2` was made again too. The third one goes now, but still counts for the mean.
    let mean = f64::from(1 + 199_999 + 1) / 3.0;
    assert_eq!((at.count, at.avg_count), (600_000, mean));
    assert_eq!(at.both, marked(1));
    assert_eq!(state.view(b"3", b"a").both, Entry::default());
}

#[test]
fn view_shows_the_state_after_a_cleanup() {
    let mut state = AssetState::new();
    for _ in 0..199_000 {
        commit(&mut state, &clean(b"1", b"a"));
    }
    let (verdict, effects) = judge(&state, &request(None));
    commit(&mut state, &effects);
    let after = view(&state, &request(None));
    assert_eq!((after.count, after.avg_count), (200_001, 199_000.0));
    let numbers = (verdict.mean, verdict.variance);
    assert_eq!((after.mean, after.variance), numbers);
    assert!(!after.both.to_remove);
    assert!(state.view(b"1", b"a").both.to_remove);
}

/// The first update of an attack reaches the multiple, the second one passes it.
#[test]
fn an_attack_can_pass_a_multiple_without_a_cleanup() {
    let mut state = AssetState::new();
    for _ in 0..198_999 {
        commit(&mut state, &clean(b"1", b"a"));
    }
    let best = finding(5.0, Location::UrlParam, b"p", &["a"]);
    let _ = run(&mut state, &request(Some(best)));
    let after = state.view(b"1", b"a");
    assert_eq!((after.count, after.avg_count), (200_001, 20.0));
    assert!(!after.both.to_remove);
}

/// The entry `one-cleanup-per-count`. An event with an absolute reputation of at most 1 does not
/// raise the counter.
#[test]
fn a_cleanup_is_not_repeated_at_the_same_count() {
    let attack = one(StateEvent::Attack {
        source: b"2".to_vec(),
        user_agent: b"b".to_vec(),
        strength: 10.0,
        punish: true,
    });
    let mut state = AssetState::new();
    for _ in 0..500 {
        commit(&mut state, &clean(b"1", b"a"));
    }
    for _ in 0..100 {
        commit(&mut state, &attack);
    }
    let raise = |state: &mut AssetState, end| {
        while state.view(b"", b"").count < end {
            commit(state, &clean(b"3", b"c"));
        }
    };
    raise(&mut state, 200_000);
    let due = state.view(b"1", b"a");
    let marked = Entry {
        legit: 500,
        to_remove: true,
        ..Entry::default()
    };
    assert_eq!(due.both, marked);
    for _ in 0..3 {
        commit(&mut state, &attack);
        let after = state.view(b"1", b"a");
        assert_eq!((after.count, after.avg_count), (200_000, due.avg_count));
        assert_eq!([after.source, after.user_agent, after.both], [marked; 3]);
    }
    // The next multiple has its own cleanup.
    raise(&mut state, 400_000);
    assert_eq!(state.view(b"1", b"a").both, Entry::default());
}

/// The entry `mark-without-text`.
#[test]
fn the_mark_does_not_depend_on_the_text() {
    let agent = b"to_remove";
    let mut state = AssetState::new();
    commit(&mut state, &clean(b"1", agent));
    for _ in 0..198_999 {
        commit(&mut state, &clean(b"2", b"b"));
    }
    // This one runs the cleanup and uses the entry after it.
    commit(&mut state, &clean(b"1", agent));
    let after = state.view(b"1", agent);
    assert!(after.source.to_remove && after.user_agent.to_remove && after.both.to_remove);
    while state.view(b"", b"").count < 400_000 {
        commit(&mut state, &clean(b"2", b"b"));
    }
    let after = state.view(b"1", agent);
    assert_eq!([after.user_agent, after.both], [Entry::default(); 2]);
}

/// The text says nothing else about such events: they have no effect, but there is an entry.
#[test]
fn every_event_of_a_client_makes_its_entries() {
    let mut state = AssetState::new();
    let observed = StateEvent::Observed {
        source: b"1".to_vec(),
        user_agent: b"a".to_vec(),
    };
    commit(&mut state, &one(observed));
    for _ in 0..198_999 {
        commit(&mut state, &clean(b"2", b"b"));
    }
    let at = state.view(b"1", b"a");
    assert_eq!((at.count, at.avg_count), (200_000, 198_999.0 / 2.0));
    assert!(at.source.to_remove && at.both.to_remove);
}

#[test]
fn pairs_are_no_joined_texts() {
    let mut state = AssetState::new();
    commit(&mut state, &clean(b"a", b"bc"));
    assert_eq!(state.view(b"a", b"bc").both.legit, 1);
    let other = state.view(b"ab", b"c");
    assert_eq!(
        [other.source, other.user_agent, other.both],
        [Entry::default(); 3]
    );
    assert_eq!(state.view(b"bc", b"a").both.legit, 0);

    commit(
        &mut state,
        &classified(Class::TruePositive, b"a", b"bc", true),
    );
    assert!(state.seen(&HistoryKey::UriParam(b"a", b"bc")));
    assert!(!state.seen(&HistoryKey::UriParam(b"ab", b"c")));
    assert!(!state.seen(&HistoryKey::Client(b"a", b"bc")));

    // Any bytes can stand in a key.
    let strange: [&[u8]; 5] = [b"", b"\0", b"\0\0", b"\xff\xfe", b"a\0b"];
    let all = (0..25).map(|number| (strange[number / 5], strange[number % 5]));
    let mut state = AssetState::new();
    for ((source, agent), times) in all.clone().zip(1..) {
        for _ in 0..times {
            commit(&mut state, &clean(source, agent));
        }
    }
    for ((source, agent), times) in all.zip(1..) {
        assert_eq!(state.view(source, agent).both.legit, times);
    }
}

#[test]
fn classes_are_remembered() {
    let mut state = AssetState::new();
    let page = HistoryKey::UriParam(b"/a", b"p");
    let client = HistoryKey::Client(b"192.0.2.1", b"agent/1.0");
    for (class, seen) in [
        (Class::Unknown, (false, false)),
        (Class::FalsePositive, (false, true)),
        (Class::TruePositive, (true, true)),
    ] {
        commit(&mut state, &classified(class, b"/a", b"p", false));
        assert_eq!((state.seen(&page), state.seen(&client)), seen);
    }
}

#[test]
fn the_factor_changes_at_every_20th_count() {
    let attack = request(Some(finding(5.0, Location::Header, b"p", &["a"])));
    let mut state = AssetState::new();
    for number in 1..=40 {
        commit(
            &mut state,
            &classified(Class::FalsePositive, b"/a", b"p", true),
        );
        // Without `count` nothing changes.
        commit(
            &mut state,
            &classified(Class::FalsePositive, b"/a", b"p", false),
        );
        let (score, factor) = match number {
            1..20 => (10.0, 8.649),
            20..40 => (510.0 / 251.0, 1.8489999999999998),
            _ => (510.0 / 451.0, 1.089),
        };
        assert_eq!(state.fp_scores(b"/a", b"p"), (score, score));
        near(judge(&state, &attack).0.fp_factor, factor);
    }
    assert_eq!(state.fp_scores(b"/b", b"q"), (10.0, 10.0));
}

/// Beside the state, this computes every score again at each 20th count, as the text says.
#[test]
fn stored_scores_are_those_of_a_full_computation() {
    let compute = |counts: &[(u32, u32)]| -> Vec<f64> {
        let score = |(tp, fp): &(u32, u32)| {
            let tp = f64::from(*tp) + 51.0;
            10.0 * tp / (10.0 * f64::from(*fp) + tp)
        };
        counts.iter().map(score).collect()
    };
    let mut random = Random(7);
    let mut state = AssetState::new();
    let (mut uris, mut names) = ([(0, 0); 9], [(0, 0); 5]);
    let (mut uri_scores, mut name_scores) = (vec![10.0; 9], vec![10.0; 5]);
    for number in 1..=5000 {
        let (uri, name, is_true) = (random.below(9), random.below(5), random.below(2) == 0);
        let class = if is_true {
            Class::TruePositive
        } else {
            Class::FalsePositive
        };
        let key = |number: usize| number.to_be_bytes();
        commit(&mut state, &classified(class, &key(uri), &key(name), true));
        for counts in [&mut uris[uri], &mut names[name]] {
            counts.0 += u32::from(is_true);
            counts.1 += u32::from(!is_true);
        }
        if number % 20 == 0 {
            (uri_scores, name_scores) = (compute(&uris), compute(&names));
        }
        for (uri, of_uri) in uri_scores.iter().enumerate() {
            for (name, of_name) in name_scores.iter().enumerate() {
                let ours = state.fp_scores(&key(uri), &key(name));
                assert_eq!(ours, (*of_uri, *of_name));
            }
        }
    }
}

/// The entry `bounded-state`.
#[test]
fn the_maps_hold_at_most_100000_entries() {
    let key = |number: u32| number.to_be_bytes();
    let mut state = AssetState::new();
    for number in 0..MAX {
        commit(&mut state, &clean(&key(number), &key(number)));
    }
    // Use does not make an entry younger.
    commit(&mut state, &clean(&key(0), &key(0)));
    let legit = |state: &AssetState, number: u32| {
        let view = state.view(&key(number), &key(number));
        [view.source, view.user_agent, view.both].map(|entry| entry.legit)
    };
    assert_eq!([0, 1].map(|n| legit(&state, n)), [[2; 3], [1; 3]]);
    commit(&mut state, &clean(&key(MAX), &key(MAX)));
    assert_eq!(
        [0, 1, MAX].map(|n| legit(&state, n)),
        [[0; 3], [1; 3], [1; 3]]
    );
    // The mean of the counts knows only the 100,000 entries that are there.
    while state.view(b"", b"").count < 200_000 {
        commit(&mut state, &clean(&key(MAX), &key(MAX)));
    }
    let [_, _, last] = legit(&state, MAX);
    let mean = f64::from(MAX - 1 + last) / f64::from(MAX);
    assert_eq!(state.view(b"", b"").avg_count, mean);
}

/// The entry `bounded-state`.
#[test]
fn counters_and_pairs_hold_at_most_100000_entries() {
    let key = |number: u32| number.to_be_bytes();
    let event = |class, number| {
        one(StateEvent::Classified {
            class,
            uri: key(number).to_vec(),
            name: key(number).to_vec(),
            source: key(number).to_vec(),
            user_agent: Vec::new(),
            count: true,
        })
    };
    let mut state = AssetState::new();
    for number in 0..MAX {
        commit(&mut state, &event(Class::TruePositive, number));
        commit(&mut state, &event(Class::FalsePositive, number));
    }
    let seen = |state: &AssetState, number| {
        let of_page = state.seen(&HistoryKey::UriParam(&key(number), &key(number)));
        (of_page, state.seen(&HistoryKey::Client(&key(number), b"")))
    };
    let known = 520.0 / 62.0;
    assert_eq!(state.fp_scores(&key(0), &key(0)), (known, known));
    assert_eq!(seen(&state, 0), (true, true));
    commit(&mut state, &event(Class::TruePositive, MAX));
    commit(&mut state, &event(Class::FalsePositive, MAX));
    assert_eq!(state.fp_scores(&key(0), &key(0)), (10.0, 10.0));
    assert_eq!(state.fp_scores(&key(1), &key(1)), (known, known));
    let all = [0, 1, MAX].map(|number| seen(&state, number));
    assert_eq!(all, [(false, false), (true, true), (true, true)]);
}

#[test]
fn learn_score_is_returned_and_not_applied() {
    let mut state = AssetState::new();
    let attack = request(Some(finding(5.0, Location::UrlParam, b"p", &["a"])));
    let _ = run(&mut state, &attack);
    let (_, effects) = judge(&state, &attack);
    let learn = effects.events.last().unwrap();
    assert!(matches!(learn, StateEvent::LearnScore { .. }));
    let before = format!("{state:?}");
    commit(&mut state, &one(learn.clone()));
    assert_eq!(format!("{state:?}"), before);
}
