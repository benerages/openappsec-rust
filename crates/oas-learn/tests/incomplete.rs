//! Real requests that hit a limit, from the first byte to the verdict.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{FileType, Leaf, LimitKind, Limits, Location, Outcome, Skipped};
use oas_engine::{
    Cause, Confidence, Engine, Gap, Model, NoExceptions, NothingLearned, Reason, Reputation,
    RequestExceptions, RequestHead, Rules, Scan, ScanOf, Switches, Threat, Trace, Verdict,
    WhenIncomplete,
};
use oas_learn::{AssetState, Client, CommitMode, Processed, process};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR0123456789012345678901234567890123456789\
                     0123456789012345678901234567890123456789IEND\xaeB`\x82";
const BOTH: [WhenIncomplete; 2] = [WhenIncomplete::Report, WhenIncomplete::Block];
const CLIENT: Client<'_> = Client {
    source: b"192.0.2.1",
    user_agent: b"agent/1.0",
};

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

/// What was examined.
#[derive(Default)]
struct Seen {
    locations: Vec<Location>,
    /// The first scan that ended at a limit.
    first_over: Option<ScanOf>,
}

impl Trace for Seen {
    fn value(&mut self, leaf: &Leaf<'_>, _rescan: bool) {
        self.locations.push(leaf.location);
    }

    fn scan(&mut self, of: ScanOf, _input: &[u8], result: &Scan) {
        if matches!(result.outcome, Outcome::Incomplete(_)) {
            self.first_over.get_or_insert(of);
        }
    }
}

struct Run {
    processed: Processed,
    seen: Seen,
    state: AssetState,
}

impl Run {
    fn last(&self) -> &Verdict {
        self.processed.last.as_ref().unwrap()
    }

    fn legit(&self) -> u64 {
        let view = self.state.view(CLIENT.source, CLIENT.user_agent);
        u64::from(view.both.legit)
    }
}

/// One request of a new client.
fn run(limits: Limits, incomplete: WhenIncomplete, uri: &[u8], body: &[u8]) -> Run {
    run_with(CommitMode::Twice, limits, incomplete, uri, body)
}

fn run_with(
    commit: CommitMode,
    limits: Limits,
    incomplete: WhenIncomplete,
    uri: &[u8],
    body: &[u8],
) -> Run {
    let engine = Engine {
        model: &MODEL,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits,
        switches: Switches::CPP,
        any_score: false,
    };
    let head = RequestHead {
        method: b"POST",
        uri,
        headers: &[],
    };
    let rules = Rules {
        enabled: true,
        prevent: Some(Confidence::Critical),
        log_all: false,
        incomplete,
    };
    let mut state = AssetState::new();
    let mut seen = Seen::default();
    let processed = process(
        &mut state,
        &engine,
        &CLIENT,
        &head,
        body,
        &rules,
        &mut |_| RequestExceptions::default(),
        commit,
        &mut seen,
    );
    Run {
        processed,
        seen,
        state,
    }
}

fn decision(verdict: &Verdict) -> (bool, Cause, bool, bool) {
    (verdict.block, verdict.cause, verdict.complete, verdict.log)
}

const PASSED: (bool, Cause, bool, bool) = (false, Cause::Score, true, false);
const LOGGED: (bool, Cause, bool, bool) = (false, Cause::Score, false, true);
const BLOCKED: (bool, Cause, bool, bool) = (true, Cause::Incomplete, false, true);

#[test]
fn a_limit_in_a_parameter_name_reaches_the_verdict() {
    let name = b"Abc.def~".repeat(500);
    let uri = [b"/?", &*name, b"=1"].concat();
    let complete = run(Limits::default(), WhenIncomplete::Block, &uri, b"");
    assert_eq!(decision(complete.last()), PASSED);
    // Enough to divide the query, too little to scan the name.
    let limits = Limits {
        work_bytes: 28_000,
        ..Limits::default()
    };
    let over = run(limits, WhenIncomplete::Block, &uri, b"");
    assert_eq!(over.seen.first_over, Some(ScanOf::Name));
    let gap = Gap {
        location: Location::UrlParam,
        name,
        reason: Reason::Limit(LimitKind::Work),
    };
    assert!(over.processed.report.gaps.contains(&gap));
    assert_eq!(decision(&over.processed.after_head), BLOCKED);
    let report = run(limits, WhenIncomplete::Report, &uri, b"");
    assert_eq!(decision(report.last()), LOGGED);
}

/// A body that hits this limit, and the limits for it.
fn over(kind: LimitKind) -> (Limits, String) {
    let mut limits = Limits::default();
    let text = "abcdefghij".repeat(20);
    let body = match kind {
        LimitKind::Body => {
            limits.body_bytes = 10;
            "a=12345&b=67890".to_owned()
        }
        LimitKind::Depth => {
            limits.depth = 2;
            "{\"a\":{\"b\":{\"c\":\"1\"}}}".to_owned()
        }
        LimitKind::Fields => {
            limits.fields = 2;
            "a=1&b=2&c=3&d=4".to_owned()
        }
        LimitKind::Layers => {
            limits.layers = 2;
            "a=b%3Dc%253D1%2526d%253D1%26e%3D2&f=1".to_owned()
        }
        LimitKind::Output => {
            limits.output_bytes = 100;
            format!("a={text}&b=1")
        }
        LimitKind::Ratio => {
            limits.ratio = 0;
            format!("a=1&c={}", text.repeat(400))
        }
        LimitKind::Work => {
            limits.work_bytes = 2_000;
            format!("a={text}&c={}", text.repeat(20))
        }
    };
    (limits, body)
}

#[test]
fn every_limit_kind_reaches_the_verdict() {
    for kind in [
        LimitKind::Body,
        LimitKind::Depth,
        LimitKind::Fields,
        LimitKind::Layers,
        LimitKind::Output,
        LimitKind::Ratio,
        LimitKind::Work,
    ] {
        let (limits, body) = over(kind);
        for incomplete in BOTH {
            // A normal request has the same verdict with both values.
            let complete = run(Limits::default(), incomplete, b"", body.as_bytes());
            assert_eq!(decision(complete.last()), PASSED, "{kind:?}");

            let over = run(limits, incomplete, b"", body.as_bytes());
            let first = over.processed.report.gaps.first().map(|gap| gap.reason);
            assert_eq!(first, Some(Reason::Limit(kind)));
            assert_eq!(decision(&over.processed.after_head), PASSED, "{kind:?}");
            let expected = match incomplete {
                WhenIncomplete::Report => LOGGED,
                WhenIncomplete::Block => BLOCKED,
            };
            assert_eq!(decision(over.last()), expected, "{kind:?}");
        }
    }
}

#[test]
fn a_skipped_file_does_not_block() {
    let sensor = b"{\"sensor_data\":\"abc\"}";
    for (body, what) in [
        (PNG, Skipped::File(FileType::Png)),
        (sensor, Skipped::SensorData),
    ] {
        let run = run(Limits::default(), WhenIncomplete::Block, b"/", body);
        let gaps: Vec<_> = run.processed.report.gaps.iter().collect();
        assert!(matches!(&*gaps, [gap] if gap.reason == Reason::SkippedContent(what)));
        assert_eq!(decision(run.last()), PASSED);
        assert_eq!(run.legit(), 2);
    }
}

#[test]
fn a_limit_in_the_head_blocks_after_the_headers() {
    let limits = Limits {
        body_bytes: 10,
        ..Limits::default()
    };
    let uri = b"/a?a-long-text-here";
    let block = run(limits, WhenIncomplete::Block, uri, b"body");
    assert_eq!(decision(&block.processed.after_head), BLOCKED);
    assert_eq!(block.processed.after_head.threat, Threat::None);
    assert_eq!(block.processed.last, None);
    // The body is not read.
    assert!(!block.seen.locations.is_empty());
    assert!(!block.seen.locations.contains(&Location::Body));

    let report = run(limits, WhenIncomplete::Report, uri, b"body");
    assert_eq!(decision(&report.processed.after_head), LOGGED);
    assert_eq!(decision(report.last()), LOGGED);
    assert!(report.seen.locations.contains(&Location::Body));
}

#[test]
fn the_event_of_a_blocked_request_does_not_say_clean() {
    let limits = Limits {
        work_bytes: 2_000,
        ..Limits::default()
    };
    let body = &*b"some-text-".repeat(400);
    let uri = &*[b"/?", body].concat();
    // The limit is hit in the head, in the body or nowhere.
    for (limits, uri, body, legit) in [
        (limits, uri, &b""[..], 0),
        (limits, b"", body, 1),
        (Limits::default(), uri, body, 2),
    ] {
        let run = run(limits, WhenIncomplete::Block, uri, body);
        // Nothing was found, and only a complete verdict counts as clean.
        assert_eq!(run.processed.report.best, None);
        assert_eq!(run.legit(), legit);
        // Every verdict leaves a trace in the state all the same.
        let events = 1 + u64::from(run.processed.last.is_some());
        let view = run.state.view(CLIENT.source, CLIENT.user_agent);
        assert_eq!(view.count, 1000 + events);
        let last = run.processed.last.as_ref();
        let last = last.unwrap_or(&run.processed.after_head);
        assert_eq!(last.block, legit < 2);
        // The clean head before a limit in the body counts the same if nothing is blocked.
        let reported = self::run(limits, WhenIncomplete::Report, uri, body);
        assert_eq!(reported.legit(), legit);
    }
}

/// With `Once` the verdict on the head counts only if it blocks.
#[test]
fn a_limit_in_the_body_leaves_no_clean_event_with_once() {
    let limits = Limits {
        work_bytes: 2_000,
        ..Limits::default()
    };
    let body = &*b"some-text-".repeat(400);
    for incomplete in BOTH {
        let run = run_with(CommitMode::Once, limits, incomplete, b"", body);
        assert!(!run.last().complete);
        assert_eq!(run.legit(), 0);
        let view = run.state.view(CLIENT.source, CLIENT.user_agent);
        assert_eq!(view.count, 1001);
    }
}
