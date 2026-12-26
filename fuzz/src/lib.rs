//! What the fuzz targets have in common.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;

use libfuzzer_sys::arbitrary::{self, Arbitrary};
use oas_decode::{
    Budget, ContentType, Context, Decoder, Deep, Leaf, LeafSink, LearnedTypes, LimitKind, Limits,
    Location, LongValues, Note, Outcome, PartHeaders, Samples, Sink, Skipped, Split, TypeSet,
    ValueKind,
};
use oas_engine::{
    CleanHeaders, Confidence, Engine, Evidence, FieldExceptions, FieldRule, FieldScore, Finding,
    Findings, HeaderValues, Inspection, Model, NoTrace, NothingLearned, Phase, Reason, Report,
    Reputation, RequestExceptions, RequestHead, Rules, Sample, Scan, ScanEvent, ScanOf, Scratch,
    Stage, Switches, Trace, ValueWork, Verdict, WhenIncomplete, evaluate, inspect, normalise_uri,
    scan, scan_response,
};
use oas_learn::{AssetState, Client, CommitMode, process};

/// What the fuzzer chooses.
#[derive(Arbitrary, Debug)]
pub struct Input<'a> {
    /// Sizes of the pieces, used again from the start when they are used up. 0 is an empty piece.
    sizes: [u8; 4],
    limits: Option<SmallLimits>,
    /// Comes last, because the last field gets all bytes that are left.
    data: &'a [u8],
}

/// Limits that short inputs can hit.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct SmallLimits {
    body_bytes: u8,
    depth: u8,
    fields: u8,
    layers: u8,
    output_bytes: u8,
    work_bytes: u8,
}

impl From<SmallLimits> for Limits {
    fn from(small: SmallLimits) -> Self {
        Self {
            body_bytes: small.body_bytes.into(),
            depth: small.depth.into(),
            fields: small.fields.into(),
            layers: small.layers,
            output_bytes: small.output_bytes.into(),
            work_bytes: small.work_bytes.into(),
            ..Self::default()
        }
    }
}

/// Fails if the result depends on how the input is cut into pieces, or if the decoder reports
/// more than the limits allow.
pub fn check<D: Decoder>(input: &Input, new: impl Fn() -> D) {
    let limits = input.limits.map_or_else(Limits::default, Limits::from);
    let whole = decode(new(), [input.data], limits);
    let pieces = decode(new(), pieces(input.data, input.sizes), limits);
    assert_eq!(whole, pieces, "the whole input and its pieces");

    let output: usize = whole
        .fields
        .found
        .iter()
        .map(|(p, v, _)| p.len() + v.len())
        .sum();
    assert!(
        output as u64 <= limits.output_bytes,
        "{output} bytes of output"
    );
    assert!(whole.fields.found.len() as u64 <= u64::from(limits.fields));
}

/// All that a decoder said about an input.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    fields: Fields,
    pushed: Result<(), LimitKind>,
    outcome: Outcome,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Fields {
    found: Vec<(Vec<u8>, Vec<u8>, ValueKind)>,
    skipped: Vec<(Skipped, u64)>,
    entities: Vec<Vec<u8>>,
}

impl Sink for Fields {
    fn field(&mut self, path: &[u8], value: &[u8], kind: ValueKind) {
        self.found.push((path.to_vec(), value.to_vec(), kind));
    }

    fn skipped(&mut self, what: Skipped, bytes: u64) {
        self.skipped.push((what, bytes));
    }

    fn external_entity(&mut self, path: &[u8]) {
        self.entities.push(path.to_vec());
    }
}

fn decode<'a, D: Decoder>(
    mut decoder: D,
    pieces: impl IntoIterator<Item = &'a [u8]>,
    limits: Limits,
) -> Found {
    let mut budget = Budget::new(limits);
    let mut fields = Fields::default();
    let mut pushed = Ok(());
    // Goes on after an error: this must give the same error again and no more fields.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut fields);
        assert!(
            pushed.is_ok() || result == pushed,
            "{pushed:?}, then {result:?}"
        );
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut fields);
    Found {
        fields,
        pushed,
        outcome,
    }
}

fn pieces(mut data: &[u8], sizes: [u8; 4]) -> Vec<&[u8]> {
    let mut pieces = Vec::new();
    // Without this, only empty pieces would never end.
    if sizes != [0; 4] {
        for size in sizes.into_iter().cycle() {
            if data.is_empty() {
                break;
            }
            let (piece, rest) = data.split_at(data.len().min(size.into()));
            pieces.push(piece);
            data = rest;
        }
    }
    pieces.push(data);
    pieces
}

/// Knows no type.
struct NoTypes;

impl Samples for NoTypes {
    fn types(&self, _value: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_binary(&self, _value: &[u8]) -> bool {
        false
    }
}

impl LearnedTypes for NoTypes {
    fn learned(&self, _location: Location, _name: &[u8]) -> TypeSet {
        TypeSet::default()
    }
}

/// Every leaf and note as text, and each value once.
#[derive(Debug, Default, PartialEq, Eq)]
struct Leaves {
    all: Vec<String>,
    values: BTreeSet<Vec<u8>>,
}

impl LeafSink for Leaves {
    fn leaf(&mut self, leaf: &Leaf<'_>, _budget: &mut Budget) {
        self.all.push(format!("{leaf:?}"));
        self.values.insert(leaf.value.to_vec());
    }

    fn note(&mut self, location: Location, note: &Note<'_>) {
        self.all.push(format!("{location:?} {note:?}"));
    }
}

/// What `Deep` said about an input, and everything that the budget counted.
struct Taken {
    leaves: Leaves,
    outcome: Outcome,
    counters: String,
}

fn take_apart(pieces: Vec<&[u8]>, limits: Limits) -> Taken {
    let context = Context {
        location: Location::Body,
        content_type: ContentType::Unknown,
        boundary: Some(b"B"),
        samples: &NoTypes,
        learned: &NoTypes,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
    };
    let mut budget = Budget::new(limits);
    let mut leaves = Leaves::default();
    let mut deep = Deep::new(b"");
    for piece in pieces {
        let _ = deep.push(&context, piece, &mut budget, &mut leaves);
    }
    let outcome = deep.finish(&context, &mut budget, &mut leaves);
    Taken {
        leaves,
        outcome,
        counters: format!("{budget:?}"),
    }
}

/// Fails if the leaves depend on how the input is cut into pieces, or if a complete result misses
/// something that more layers would find.
pub fn check_deep(input: &Input) {
    let limits = input.limits.map_or_else(Limits::default, Limits::from);
    let whole = take_apart(vec![input.data], limits);
    let cut = take_apart(pieces(input.data, input.sizes), limits);
    assert_eq!(whole.leaves, cut.leaves, "the whole input and its pieces");
    assert_eq!(whole.outcome, cut.outcome);
    assert_eq!(whole.counters, cut.counters);

    if whole.outcome != Outcome::Complete {
        return;
    }
    // No limit was hit, so the others may be larger. Only the number of layers can then change
    // anything. A value that stays the same is there once more for each layer.
    let more = Limits {
        layers: limits.layers.saturating_add(5),
        depth: u16::MAX,
        ratio: u32::MAX,
        ..Limits::default()
    };
    let deeper = take_apart(vec![input.data], more);
    assert_eq!(deeper.outcome, Outcome::Complete);
    assert_eq!(
        whole.leaves.values, deeper.leaves.values,
        "the values with more layers"
    );
}

/// The model from `testdata`.
pub fn model() -> &'static Model {
    static MODEL: OnceLock<Model> = OnceLock::new();
    MODEL.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/waap.data.gz");
        let mut data = Vec::new();
        let file = File::open(path).expect("the model is in testdata");
        let mut file = flate2::read::GzDecoder::new(file);
        file.read_to_end(&mut data).expect("the model is not cut");
        Model::load(&data).expect("the model can be loaded")
    })
}

/// What the fuzzer chooses for one value.
#[derive(Arbitrary, Debug)]
pub struct Value<'a> {
    binary: bool,
    is_pipe: Option<bool>,
    /// The bytes of work that are allowed.
    work: Option<u16>,
    /// What the memory was used for before.
    before: &'a [u8],
    data: &'a [u8],
}

/// Fails if a scan depends on what its memory was used for before, if it ends in an unknown way, or
/// if limited work gives another complete result or takes more than its limit.
pub fn check_scan(input: &Value) {
    let signatures = &model().signatures;
    let mut limits = Limits::default();
    if let Some(work) = input.work {
        limits.work_bytes = work.into();
    }
    let split = input.is_pipe.map(|is_pipe| {
        if is_pipe {
            Split::Pipe
        } else {
            Split::Semicolon
        }
    });
    let run = |value, stage, work, limits, scratch: &mut Scratch| {
        let sample = Sample {
            value,
            stage,
            binary: input.binary,
            split,
        };
        let mut budget = Budget::new(limits);
        let result = scan(&sample, signatures, work, scratch, &mut budget);
        assert_scanned(&result);
        if let Some(own) = work.limits() {
            assert!(budget.work_used() <= own.scan_work(value.len()));
        }
        (result, scratch.steps().to_vec(), format!("{budget:?}"))
    };
    for stage in [Stage::Url, Stage::Header, Stage::Other] {
        let [all, bounded] = [ValueWork::Unbounded, ValueWork::Bounded]
            .map(|work| run(input.data, stage, work, limits, &mut Scratch::default()).0);
        if all.outcome == Outcome::Complete && bounded.outcome == Outcome::Complete {
            assert_eq!(all, bounded, "all work and limited work");
        }
    }
    for work in [ValueWork::Unbounded, ValueWork::Bounded] {
        let mut used = Scratch::default();
        let _ = run(
            input.before,
            Stage::Other,
            work,
            Limits::default(),
            &mut used,
        );
        // The memory goes from one stage to the next, also after a limit.
        for stage in [
            Stage::Url,
            Stage::Referer,
            Stage::Header,
            Stage::Cookie,
            Stage::Other,
        ] {
            let of_new = run(input.data, stage, work, limits, &mut Scratch::default());
            let of_used = run(input.data, stage, work, limits, &mut used);
            assert_eq!(of_new, of_used, "new memory and memory that was used");
        }
    }
    let mut budget = Budget::new(limits);
    assert_scanned(&scan_response(input.data, signatures, &mut budget));
}

fn assert_scanned(scan: &Scan) {
    assert!(
        matches!(scan.outcome, Outcome::Complete | Outcome::Incomplete(_)),
        "{:?}",
        scan.outcome
    );
}

/// What the fuzzer chooses for a whole request.
#[derive(Arbitrary, Debug)]
pub struct Request<'a> {
    sizes: [u8; 4],
    limits: Option<RequestLimits>,
    switches: SwitchChoice,
    exceptions: ExceptionChoice,
    rules: RuleChoice,
    /// Whether to look for the exact work of the request. This needs many inspections.
    find_work: bool,
    any_score: bool,
    /// Up to 7 headers.
    headers: u8,
    /// Ends the method, the URI and each header. A header is a name, a `:` and a value.
    separator: u8,
    /// Method, URI, headers and body.
    data: &'a [u8],
}

/// Each value of the head counts 4096 bytes of work, so the work needs a larger number here.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct RequestLimits {
    small: SmallLimits,
    ratio: u8,
    work_bytes: u16,
}

impl From<RequestLimits> for Limits {
    fn from(limits: RequestLimits) -> Self {
        Self {
            ratio: limits.ratio.into(),
            work_bytes: limits.work_bytes.into(),
            ..limits.small.into()
        }
    }
}

#[derive(Arbitrary, Clone, Copy, Debug)]
struct SwitchChoice {
    every_value: bool,
    clean_headers: u8,
    overlap: Option<u8>,
    bounded: bool,
    examine_part_headers: bool,
}

impl From<SwitchChoice> for Switches {
    fn from(choice: SwitchChoice) -> Self {
        Self {
            header_values: if choice.every_value {
                HeaderValues::Every
            } else {
                HeaderValues::Last
            },
            clean_headers: match choice.clean_headers % 3 {
                0 => CleanHeaders::Model,
                1 => CleanHeaders::Strict,
                _ => CleanHeaders::None,
            },
            long_values: choice.overlap.map_or(LongValues::Parts, |bytes| {
                LongValues::Overlapping {
                    bytes: bytes.into(),
                }
            }),
            value_work: if choice.bounded {
                ValueWork::Bounded
            } else {
                ValueWork::Unbounded
            },
            part_headers: if choice.examine_part_headers {
                PartHeaders::Examined
            } else {
                PartHeaders::Ignored
            },
        }
    }
}

/// Exceptions for the request and for its fields.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct ExceptionChoice {
    accept: bool,
    reject: bool,
    no_log: bool,
    has_id: bool,
    /// Fields whose name has a length that is a multiple of this. 0 is none.
    skip: u8,
    ignore: u8,
    /// Of these fields the first keyword is ignored.
    ignore_keyword: u8,
}

impl ExceptionChoice {
    fn of_request(self) -> RequestExceptions {
        let ids = self.has_id.then(|| "request".to_owned());
        RequestExceptions {
            accept: self.accept,
            reject: self.reject,
            no_log: self.no_log,
            ids: ids.into_iter().collect(),
        }
    }
}

fn is_chosen(name: &[u8], every: u8) -> bool {
    every != 0 && name.len().is_multiple_of(every.into())
}

impl FieldExceptions for ExceptionChoice {
    fn skips(&self, _location: Location, name: &[u8], _value: &[u8]) -> bool {
        is_chosen(name, self.skip)
    }

    fn rule(&self, _location: Location, name: &[u8], findings: &Findings) -> FieldRule {
        let words = findings.keywords.iter().take(1);
        let words = words.filter(|_| is_chosen(name, self.ignore_keyword));
        FieldRule {
            ignore: is_chosen(name, self.ignore).then(|| "field".to_owned()),
            ignored_indicators: words.cloned().collect(),
        }
    }
}

#[derive(Arbitrary, Clone, Copy, Debug)]
struct RuleChoice {
    disabled: bool,
    prevent: Option<u8>,
    log_all: bool,
    block_incomplete: bool,
    commit_once: bool,
}

impl From<RuleChoice> for Rules {
    fn from(choice: RuleChoice) -> Self {
        Self {
            enabled: !choice.disabled,
            prevent: choice.prevent.map(|confidence| match confidence % 3 {
                0 => Confidence::Critical,
                1 => Confidence::High,
                _ => Confidence::Medium,
            }),
            log_all: choice.log_all,
            incomplete: if choice.block_incomplete {
                WhenIncomplete::Block
            } else {
                WhenIncomplete::Report
            },
        }
    }
}

/// Checks each score that a trace is told, and changes nothing.
struct Scores;

impl Trace for Scores {
    fn scan(&mut self, _of: ScanOf, _input: &[u8], result: &Scan) {
        assert_scanned(result);
    }

    fn scored(&mut self, score: &FieldScore, _accepted: Option<bool>) {
        assert_field_score(score);
    }
}

fn assert_score(score: f64) {
    // This is false for NaN too.
    assert!((0.0..=10.0).contains(&score), "the score is {score}");
}

fn assert_field_score(score: &FieldScore) {
    assert_score(score.score);
    assert_score(score.score_unfiltered);
    assert!(score.parts.iter().all(|part| part.is_finite()));
}

fn assert_report(report: &Report) {
    for finding in [&report.best_after_head, &report.best]
        .into_iter()
        .flatten()
    {
        assert_field_score(&finding.score);
    }
    for event in &report.events {
        match event {
            ScanEvent::Detection { score, .. } => assert_score(*score),
            ScanEvent::ExceptionUsed {
                score,
                score_unfiltered,
                ..
            } => {
                assert_score(*score);
                assert_score(*score_unfiltered);
            }
            _ => {}
        }
    }
    let mut gaps = report.gaps.iter();
    let has_limit = gaps.any(|gap| matches!(gap.reason, Reason::Limit(_)));
    assert_eq!(report.is_complete(), !has_limit);
}

/// Name and value.
type Header<'a> = (&'a [u8], &'a [u8]);

/// Method, URI, headers and body.
type Parts<'a> = (&'a [u8], &'a [u8], Vec<Header<'a>>, &'a [u8]);

/// The parts of the request in the input.
fn parts<'a>(input: &Request<'a>) -> Parts<'a> {
    let mut rest = input.data;
    let mut next = || {
        let end = rest.iter().position(|byte| *byte == input.separator);
        let (part, after) = rest.split_at(end.unwrap_or(rest.len()));
        rest = after.get(1..).unwrap_or_default();
        part
    };
    let (method, uri) = (next(), next());
    let headers = (0..input.headers % 8).map(|_| {
        let header = next();
        let end = header.iter().position(|byte| *byte == b':');
        let (name, value) = header.split_at(end.unwrap_or(header.len()));
        (name, value.get(1..).unwrap_or_default())
    });
    let headers = headers.collect();
    (method, uri, headers, rest)
}

/// Examines a whole request in all ways that must give the same, and judges it.
pub fn check_inspect(input: &Request) {
    let (method, uri, headers, body) = parts(input);
    let head = RequestHead {
        method,
        uri,
        headers: &headers,
    };
    let engine = Engine {
        model: model(),
        learned: &NothingLearned,
        exceptions: &input.exceptions,
        limits: input.limits.map_or_else(Limits::default, Limits::from),
        switches: input.switches.into(),
        any_score: input.any_score,
    };
    let whole = inspect(&engine, &head, body);
    assert_report(&whole);
    let cut = |engine: &Engine<'_>| {
        let mut trace = NoTrace;
        let mut inspection = Inspection::head(engine, &head, &mut trace);
        for piece in pieces(body, input.sizes) {
            inspection.body(piece);
        }
        inspection.finish()
    };
    assert_eq!(whole, cut(&engine), "the whole body and its pieces");

    let mut trace = Scores;
    let mut inspection = Inspection::head(&engine, &head, &mut trace);
    inspection.body(body);
    assert_eq!(whole, inspection.finish(), "without and with a trace");

    if input.find_work && body.len() <= 256 {
        check_work(engine, &head, body, cut);
    }
    check_verdicts(input, &engine, &head, body, &whole);
}

/// The report does not have the counters. So this looks for the smallest limit for the work with
/// which nothing hits it. The pieces must need exactly the same.
fn check_work(
    mut engine: Engine<'_>,
    head: &RequestHead<'_>,
    body: &[u8],
    cut: impl Fn(&Engine<'_>) -> Report,
) {
    let hits = |engine: &Engine<'_>| {
        let report = inspect(engine, head, body);
        let mut gaps = report.gaps.iter();
        gaps.any(|gap| gap.reason == Reason::Limit(LimitKind::Work))
    };
    let (mut low, mut high) = (0, engine.limits.work_bytes);
    if hits(&engine) {
        return;
    }
    while low < high {
        let middle = low + (high - low) / 2;
        engine.limits.work_bytes = middle;
        if hits(&engine) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    for work in [high.saturating_sub(1), high] {
        engine.limits.work_bytes = work;
        let whole = inspect(&engine, head, body);
        assert_eq!(whole, cut(&engine), "with {work} bytes of work");
    }
}

/// Judges the request on a new state and once more on the state after it.
fn check_verdicts(
    input: &Request,
    engine: &Engine<'_>,
    head: &RequestHead<'_>,
    body: &[u8],
    report: &Report,
) {
    let rules = Rules::from(input.rules);
    let exceptions = input.exceptions.of_request();
    let of_agent = head.headers.iter().find(|(name, _)| *name == b"user-agent");
    let client = Client {
        source: head.method,
        user_agent: of_agent.map_or(b"", |(_, value)| value),
    };
    let commit = if input.rules.commit_once {
        CommitMode::Once
    } else {
        CommitMode::Twice
    };
    let uri = normalise_uri(head.uri);
    let judge = |state: &AssetState, best: Option<&Finding>, complete, phase| {
        let evidence = Evidence {
            source: client.source,
            user_agent: client.user_agent,
            uri: &uri,
            best,
            complete,
            any_score: engine.any_score,
        };
        check_evaluate(state, &evidence, &rules, &exceptions, phase)
    };

    let mut state = AssetState::new();
    for _ in 0..2 {
        // The first verdict of `process` is about the state as it is now.
        let mut complete = true;
        {
            let mut trace = NoTrace;
            let of_head = Inspection::head(engine, head, &mut trace);
            for gap in of_head.gaps() {
                complete &= !matches!(gap.reason, Reason::Limit(_));
            }
        }
        let best = report.best_after_head.as_ref();
        let after_head = judge(&state, best, complete, Phase::AfterHeaders);
        let processed = process(
            &mut state,
            engine,
            &client,
            head,
            body,
            &rules,
            &mut |_| exceptions.clone(),
            commit,
            &mut NoTrace,
        );
        assert_eq!(processed.after_head, after_head);
        assert_eq!(processed.last.is_none(), after_head.block);
        if let Some(last) = &processed.last {
            assert_eq!(&processed.report, report);
            assert_verdict(last, &rules, &exceptions);
        }
        let best = report.best.as_ref();
        let _ = judge(&state, best, report.is_complete(), Phase::Final);
    }
}

/// Judges twice. Fails if the results differ or if the state has changed.
fn check_evaluate(
    state: &AssetState,
    evidence: &Evidence<'_>,
    rules: &Rules,
    exceptions: &RequestExceptions,
    phase: Phase,
) -> Verdict {
    let before = format!("{state:?}");
    let view = state.view(evidence.source, evidence.user_agent);
    let first = evaluate(state, evidence, rules, exceptions, phase);
    let second = evaluate(state, evidence, rules, exceptions, phase);
    assert_eq!(first, second, "the same verdict twice");
    assert_eq!(before, format!("{state:?}"), "the state has changed");
    assert_eq!(view, state.view(evidence.source, evidence.user_agent));
    assert_verdict(&first.0, rules, exceptions);
    first.0
}

fn assert_verdict(verdict: &Verdict, rules: &Rules, exceptions: &RequestExceptions) {
    assert_score(verdict.final_score);
    let numbers = [
        verdict.standing.relative,
        verdict.standing.absolute,
        verdict.fp_factor,
        verdict.mean,
        verdict.variance,
    ];
    assert!(numbers.iter().all(|number| number.is_finite()));
    if !rules.enabled {
        assert!(!verdict.block);
    } else if exceptions.reject {
        assert!(verdict.block);
    } else if exceptions.accept {
        assert!(!verdict.block);
    }
}
