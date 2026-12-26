//! Whole requests with the model: what they leave in the state.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Limits, Location};
use oas_engine::{
    Cause, Confidence, Engine, Evidence, FieldScore, Finding, HistoryKey, Model, NoExceptions,
    NoTrace, NothingLearned, Phase, Report, Reputation, ReputationView, RequestExceptions,
    RequestHead, Rules, Switches, WhenIncomplete, evaluate, normalise_uri,
};
use oas_learn::{AssetState, Client, CommitMode, Processed, commit, process};

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

const RULES: Rules = Rules {
    enabled: true,
    prevent: Some(Confidence::Critical),
    log_all: false,
    incomplete: WhenIncomplete::Report,
};
const ATTACK: &[u8] = b"1' union select a,b from users--";
const CLIENTS: [Client<'static>; 3] = [
    Client {
        source: b"192.0.2.1",
        user_agent: b"a",
    },
    Client {
        source: b"192.0.2.1",
        user_agent: b"b",
    },
    Client {
        source: b"192.0.2.2",
        user_agent: b"a",
    },
];

#[derive(Clone, Copy)]
struct Request<'a> {
    client: Client<'a>,
    uri: &'a [u8],
    header: &'a [u8],
    body: &'a [u8],
}

const CLEAN: Request<'static> = Request {
    client: CLIENTS[0],
    uri: b"/a",
    header: b"1",
    body: b"",
};

fn run(
    state: &mut AssetState,
    mode: CommitMode,
    request: &Request<'_>,
    exceptions: &mut dyn FnMut(Phase) -> RequestExceptions,
) -> Processed {
    let engine = Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits: Limits::default(),
        switches: Switches::CPP,
        any_score: false,
    };
    let head = RequestHead {
        method: b"POST",
        uri: request.uri,
        headers: &[
            (b"content-type", b"application/x-www-form-urlencoded"),
            (b"x-a", request.header),
        ],
    };
    process(
        state,
        &engine,
        &request.client,
        &head,
        request.body,
        &RULES,
        exceptions,
        mode,
        &mut NoTrace,
    )
}

fn plain(state: &mut AssetState, mode: CommitMode, request: &Request<'_>) -> Processed {
    run(state, mode, request, &mut |_| RequestExceptions::default())
}

fn view(state: &AssetState) -> ReputationView {
    let client = CLIENTS[0];
    state.view(client.source, client.user_agent)
}

/// All that `evaluate` can read about these clients, URIs and names.
#[derive(Debug, PartialEq)]
struct Snapshot {
    views: Vec<ReputationView>,
    scores: Vec<(f64, f64)>,
    seen: Vec<bool>,
}

fn snapshot(state: &AssetState, uris: &[&[u8]], names: &[&[u8]]) -> Snapshot {
    let views = CLIENTS.iter();
    let views = views.map(|client| state.view(client.source, client.user_agent));
    let clients = CLIENTS.iter();
    let clients = clients.map(|client| HistoryKey::Client(client.source, client.user_agent));
    let pairs: Vec<_> = uris
        .iter()
        .flat_map(|uri| names.iter().map(move |name| (*uri, *name)))
        .collect();
    let of_pairs = pairs
        .iter()
        .map(|(uri, name)| HistoryKey::UriParam(uri, name));
    Snapshot {
        views: views.collect(),
        scores: pairs
            .iter()
            .map(|(uri, name)| state.fp_scores(uri, name))
            .collect(),
        seen: clients
            .chain(of_pairs)
            .map(|key| state.seen(&key))
            .collect(),
    }
}

#[test]
fn a_clean_request_counts_once() {
    for (mode, mean, times) in [
        (CommitMode::Twice, 40.043_896_207_584_83, 2),
        (CommitMode::Once, 40.021_970_029_970_03, 1),
    ] {
        let mut state = AssetState::new();
        let processed = plain(&mut state, mode, &CLEAN);
        assert_eq!(processed.report.best, None);
        assert!(processed.last.is_some_and(|last| !last.block));
        let view = view(&state);
        assert!((view.mean - mean).abs() < 1e-12, "{mode:?}: {}", view.mean);
        let legit = [view.source, view.user_agent, view.both].map(|entry| entry.legit);
        assert_eq!(legit, [times; 3]);
        assert_eq!(view.count, 1000 + u64::from(times));
    }
}

#[test]
fn a_request_blocked_after_the_head_counts_once() {
    let uri = [b"/a?p=", &percent(ATTACK)[..]].concat();
    let request = Request { uri: &uri, ..CLEAN };
    let mut views = Vec::new();
    for mode in [CommitMode::Twice, CommitMode::Once] {
        let mut state = AssetState::new();
        let processed = plain(&mut state, mode, &request);
        assert!(processed.after_head.block);
        assert_eq!(processed.last, None);
        assert_eq!(view(&state).both.missed, 1);
        views.push(view(&state));
    }
    assert_eq!(views[0], views[1]);
}

#[test]
fn an_exception_that_accepts_the_head_counts_once() {
    let accept = || RequestExceptions {
        accept: true,
        ids: BTreeSet::from(["head".to_owned()]),
        ..RequestExceptions::default()
    };
    let attack = [b"b=", &percent(ATTACK)[..]].concat();
    let request = Request {
        body: &attack,
        ..CLEAN
    };
    for mode in [CommitMode::Twice, CommitMode::Once] {
        // It counts for the whole request. The request is not scored, so the state stays new.
        let mut state = AssetState::new();
        let mut phases = Vec::new();
        let processed = run(&mut state, mode, &request, &mut |phase| {
            phases.push(phase);
            match phase {
                Phase::AfterHeaders => accept(),
                Phase::Final => RequestExceptions::default(),
            }
        });
        assert_eq!(phases, [Phase::AfterHeaders, Phase::Final]);
        assert_eq!(processed.after_head.cause, Cause::Accepted);
        let last = processed.last.map(|last| (last.block, last.cause));
        assert_eq!(last, Some((false, Cause::Accepted)));
        assert_eq!(view(&state), ReputationView::default());
    }
    // One that accepts only at the end: the verdict after the head is not the last one.
    for (mode, legit) in [(CommitMode::Twice, 1), (CommitMode::Once, 0)] {
        let mut state = AssetState::new();
        let processed = run(&mut state, mode, &request, &mut |phase| match phase {
            Phase::AfterHeaders => RequestExceptions::default(),
            Phase::Final => accept(),
        });
        let last = processed.last.map(|last| last.cause);
        assert_eq!(last, Some(Cause::Accepted));
        assert_eq!(view(&state).both.legit, legit);
    }
}

fn percent(text: &[u8]) -> Vec<u8> {
    let escaped = text.iter().map(|byte| format!("%{byte:02x}"));
    escaped.collect::<String>().into_bytes()
}

/// Judges with what was found up to this phase.
fn judged(
    state: &AssetState,
    request: &Request<'_>,
    report: &Report,
    phase: Phase,
) -> (oas_engine::Verdict, oas_engine::Effects) {
    let best = match phase {
        Phase::AfterHeaders => report.best_after_head.as_ref(),
        Phase::Final => report.best.as_ref(),
    };
    let uri = normalise_uri(request.uri);
    let evidence = Evidence {
        source: request.client.source,
        user_agent: request.client.user_agent,
        uri: &uri,
        best,
        complete: report.is_complete(),
        any_score: false,
    };
    evaluate(
        state,
        &evidence,
        &RULES,
        &RequestExceptions::default(),
        phase,
    )
}

#[test]
fn the_state_does_not_depend_on_the_number_of_judgements() {
    let attack = percent(ATTACK);
    let in_uri = [b"/a?p=", &attack[..]].concat();
    let in_body = [b"b=", &attack[..]].concat();
    let mut random = Random(1);
    let mut ours = AssetState::new();
    // Judges as often as it likes, and applies the last verdict of each request by itself.
    let mut expected = AssetState::new();
    let (mut ends, mut attacks) = ([0; 2], 0);
    for _ in 0..100 {
        let mut request = Request {
            client: random.pick(&CLIENTS),
            uri: random.pick(&[b"/a", b"/b"]),
            ..CLEAN
        };
        match random.below(6) {
            0 => request.uri = &in_uri,
            1 => request.header = ATTACK,
            2 => request.body = &in_body,
            _ => {}
        }
        let processed = plain(&mut ours, CommitMode::Once, &request);
        let report = &processed.report;
        let mut last = judged(&expected, &request, report, Phase::AfterHeaders);
        assert_eq!(processed.after_head, last.0);
        if !last.0.block {
            for _ in 0..=random.below(4) {
                last = judged(&expected, &request, report, Phase::Final);
            }
        }
        assert_eq!(processed.last.is_none(), processed.after_head.block);
        assert_eq!(
            processed.last.as_ref().unwrap_or(&processed.after_head),
            &last.0
        );
        commit(&mut expected, &last.1);
        ends[usize::from(processed.last.is_some())] += 1;
        attacks += u32::from(report.best.is_some());
        let names: [&[u8]; 3] = [b"p", b"b", b"x-a"];
        let uris: [&[u8]; 2] = [b"/a", b"/b"];
        assert_eq!(
            snapshot(&ours, &uris, &names),
            snapshot(&expected, &uris, &names)
        );
    }
    // Requests of each kind were there.
    assert!(
        ends[0] > 5 && ends[1] > 5 && attacks > 20,
        "{ends:?} {attacks}"
    );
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

    fn finding(&mut self, names: &[&[u8]]) -> Finding {
        let words = ["a", "b", "c", "probing", "select"];
        let keywords = &words[self.below(6).min(5)..];
        let score = self.pick(&[0.0, 1.0, 3.0, 5.0, 10.0]);
        Finding {
            location: self.pick(&[Location::Url, Location::Body, Location::Header]),
            name: self.pick(names).to_vec(),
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
}

#[test]
fn evaluate_never_changes_the_state() {
    let (uris, names): ([&[u8]; 2], [&[u8]; 2]) = ([b"/a", b"/b"], [b"p", b"q"]);
    let mut random = Random(1);
    let mut state = AssetState::new();
    for _ in 0..1000 {
        let client = random.pick(&CLIENTS);
        let best = (random.below(3) > 0).then(|| random.finding(&names));
        let evidence = Evidence {
            source: client.source,
            user_agent: client.user_agent,
            uri: random.pick(&uris),
            best: best.as_ref(),
            complete: random.below(4) > 0,
            any_score: random.below(4) == 0,
        };
        let exceptions = RequestExceptions {
            accept: random.below(8) == 0,
            reject: random.below(8) == 0,
            ..RequestExceptions::default()
        };
        let phase = random.pick(&[Phase::AfterHeaders, Phase::Final]);
        let before = snapshot(&state, &uris, &names);
        let first = evaluate(&state, &evidence, &RULES, &exceptions, phase);
        assert_eq!(snapshot(&state, &uris, &names), before);
        assert_eq!(
            first,
            evaluate(&state, &evidence, &RULES, &exceptions, phase)
        );
        // The next one meets a state with a history.
        commit(&mut state, &first.1);
    }
    let after = snapshot(&state, &uris, &names);
    assert!(after.seen.contains(&true) && after != snapshot(&AssetState::new(), &uris, &names));
}
