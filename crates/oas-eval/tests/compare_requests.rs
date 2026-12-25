//! Comparing whole requests. The answers of C++ and the results of Rust are written by hand, so
//! that these tests need no engine.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{oas_eval, scratch};
use oas_decode::LimitKind;
use oas_decode::{Location, Window};
use oas_engine::{
    Cause, FieldScore, Finding, Findings, RequestHead, ScanOf, Standing, Threat, Verdict,
};
use oas_eval::compare_requests::{
    Explain, Level, Numbers, PerConfidence, Recorded, RecordedScan, RecordedValue, Replayed,
    RequestDifference, RequestResult, Summary, apply_user_limits, compare_all, compare_recorded,
    compare_replayed, has_doubtful_parts, has_joined_parts, open_consents, verdicts,
};
use oas_eval::oracle::{OracleRequest, Verdicts};
use oas_eval::policy::TestPolicy;
use oas_eval::requests::RequestCase;
use serde_json::{Value, json};

const PASS: Verdicts = Verdicts {
    critical: false,
    high: false,
    medium: false,
};
const BLOCK: Verdicts = Verdicts {
    critical: true,
    high: true,
    medium: true,
};

fn b64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

fn case(id: u64) -> Value {
    json!({"id": id, "method": b64("GET"), "uri": b64("/?q=1"), "headers": [], "chunks": []})
}

fn request_case() -> RequestCase {
    serde_json::from_value(case(1)).unwrap()
}

/// The score of the only suspicious value, and the final score that follows from it here.
const SCORE: f64 = 5.0;

fn scored(score: f64) -> Value {
    let words = json!([b64("a"), b64("b"), b64("b")]);
    json!({"keywords": words, "filtered": [], "after_filter": words, "pairs": [b64("a b")],
        "parts": [score], "coefs": [0], "score": score, "score_unfiltered": score,
        "ignored": false, "reported": true, "accepted": true})
}

fn value(name: &str, value: &str, scan: Value) -> Value {
    json!({"stage": "head", "rescan": false, "kind": "scanned", "location": "url_param",
        "name": b64(name), "depth": 0, "binary": false, "split": null, "flags": null,
        "value": b64(value), "skipped": false, "scans": [scan]})
}

fn quiet(input: &str) -> Value {
    json!({"of": "value", "input": b64(input), "suspicious": false, "keywords": [],
        "regexes": [], "patterns": {}, "unescaped": "", "scored": null})
}

fn numbers(threat: u8, last: f64) -> Value {
    json!({"threat": threat, "final": last, "reputation": 4.37, "fp_factor": 8.649,
        "mean": 40.02, "variance": 100.38})
}

/// Two values, the second one suspicious, with this final score.
fn answer(threat: u8, last: f64) -> Value {
    let words = json!([b64("a"), b64("b"), b64("b")]);
    let scan = json!({"of": "value", "input": b64("x"), "suspicious": true, "keywords": words,
        "regexes": [b64("r")], "patterns": {"p": [b64("t")]}, "unescaped": b64("x"),
        "scored": scored(SCORE)});
    let best = json!({"location": "url_param", "param": b64("q"), "sample": b64("x"),
        "score": SCORE, "keywords": words, "filtered": [], "after_filter": words,
        "pairs": [b64("a b")], "parts": [SCORE], "attack_types": ["General"], "origin": 1});
    let blocks = |from: u8| if threat >= from { "block" } else { "pass" };
    let place = |from: u8| if threat >= from { Some("head") } else { None };
    json!({"id": 1, "values": [value("p", "1", quiet("1")), value("q", "x", scan)],
        "best": {"head": best, "body": best},
        "stage2": {"head": numbers(threat, last), "end": numbers(threat, last)},
        "limits": {"head": "inspect", "body": "inspect", "which": null},
        "verdict": {"critical": blocks(4), "high": blocks(3), "medium": blocks(2)},
        "blocked_at": {"critical": place(4), "high": place(3), "medium": place(2)},
        "notes": [], "regex_errors": 0, "error": null})
}

fn oracle(answer: &Value) -> OracleRequest {
    serde_json::from_value(answer.clone()).unwrap()
}

fn words(words: &[&str]) -> Vec<Vec<u8>> {
    words.iter().map(|word| word.as_bytes().to_vec()).collect()
}

fn findings() -> Findings {
    Findings {
        // In another order than C++ writes them.
        keywords: words(&["b", "a", "b"]),
        regexes: words(&["r"]),
        patterns: BTreeMap::from([("p".to_owned(), words(&["t"]))]),
        unescaped: b"x".to_vec(),
    }
}

fn field_score() -> FieldScore {
    FieldScore {
        score: SCORE,
        score_unfiltered: SCORE,
        keywords: words(&["b", "a", "b"]),
        scored: words(&["a", "b", "b"]),
        filtered: Vec::new(),
        parts: vec![SCORE],
        pairs: words(&["a b"]),
    }
}

fn recorded_value(name: &str, value: &str, scan: RecordedScan) -> RecordedValue {
    RecordedValue {
        location: Location::UrlParam,
        name: name.into(),
        value: value.into(),
        window: Window::Only,
        rescan: false,
        skipped: None,
        scans: vec![scan],
    }
}

fn recorded_scan(findings: Option<Findings>, scored: Option<FieldScore>) -> RecordedScan {
    RecordedScan {
        of: ScanOf::Value,
        findings,
        scored,
    }
}

/// What Rust records if it is equal to `answer(threat, last)`.
fn ours(threat: Threat, last: f64) -> Recorded {
    let finding = Finding {
        location: Location::UrlParam,
        name: b"q".to_vec(),
        text: b"x".to_vec(),
        score: field_score(),
        patterns: BTreeMap::new(),
        attack_types: BTreeSet::new(),
    };
    let numbers = Numbers {
        threat,
        final_score: last,
        reputation: 4.37,
        fp_factor: 8.649,
    };
    Recorded {
        values: vec![
            recorded_value("p", "1", recorded_scan(None, None)),
            recorded_value(
                "q",
                "x",
                recorded_scan(Some(findings()), Some(field_score())),
            ),
        ],
        best_head: Some(finding.clone()),
        best_end: Some(finding),
        head: Some(numbers),
        end: Some(numbers),
        verdicts: Verdicts {
            critical: threat >= Threat::High,
            high: threat >= Threat::Medium,
            medium: threat >= Threat::Low,
        },
        limit: None,
    }
}

/// Explains every difference with these entries.
struct Listed(&'static [&'static str]);

impl Explain for Listed {
    fn explain(&self, _difference: &RequestDifference<'_>) -> BTreeSet<&'static str> {
        let ids = self.0.iter().copied();
        ids.filter(|id| *id != "score-key-nul").collect()
    }

    fn allows(&self, id: &str) -> bool {
        self.0.contains(&id)
    }
}

const NOTHING: Listed = Listed(&[]);

/// The inputs of C++ give the same result.
fn same() -> Result<Vec<Replayed>, LimitKind> {
    Ok(vec![
        Replayed {
            findings: None,
            scored: None,
        },
        Replayed {
            findings: Some(findings()),
            scored: Some(field_score()),
        },
    ])
}

fn compare_with(
    answer: &Value,
    ours: &Recorded,
    rules: &Listed,
    replay: &dyn Fn() -> Result<Vec<Replayed>, LimitKind>,
) -> RequestResult {
    compare_recorded(
        &request_case(),
        &oracle(answer),
        ours,
        Level::Verdict,
        rules,
        replay,
    )
}

fn compare(answer: &Value, ours: &Recorded) -> RequestResult {
    compare_with(answer, ours, &NOTHING, &same)
}

fn differs(first: Level, at: usize) -> RequestResult {
    RequestResult::Differs { first, at }
}

fn explained(ids: &[&'static str]) -> RequestResult {
    RequestResult::Explained(ids.iter().copied().collect())
}

#[test]
fn the_first_level_that_differs_is_named() {
    let cpp = answer(3, 4.0);
    let same = || ours(Threat::Medium, 4.0);
    assert_eq!(compare(&cpp, &same()), RequestResult::Equal);

    // From the last level to the first. All faults stay, so each one has to hide those before.
    #[allow(clippy::type_complexity)]
    let faults: [(fn(&mut Recorded), Level, usize); 9] = [
        (|ours| ours.verdicts.high = false, Level::Verdict, 1),
        (
            |ours| ours.end.as_mut().unwrap().fp_factor = 8.0,
            Level::Stage2,
            1,
        ),
        (
            |ours| ours.head.as_mut().unwrap().reputation = 4.0,
            Level::Stage2,
            0,
        ),
        (|ours| ours.best_end = None, Level::Best, 1),
        (
            |ours| ours.best_head.as_mut().unwrap().text = b"y".to_vec(),
            Level::Best,
            0,
        ),
        (
            |ours| ours.values[1].scans[0].scored.as_mut().unwrap().score = 5.1,
            Level::Scores,
            1,
        ),
        (
            |ours| ours.values[1].scans[0].findings = None,
            Level::Scans,
            1,
        ),
        (|ours| ours.values[1].name = b"z".to_vec(), Level::Values, 1),
        (|ours| ours.values.swap(0, 1), Level::Values, 0),
    ];
    let mut faulty = same();
    for (fault, first, at) in faults {
        fault(&mut faulty);
        assert_eq!(compare(&cpp, &faulty), differs(first, at));
    }
    let mut short = same();
    short.values.pop();
    assert_eq!(compare(&cpp, &short), differs(Level::Values, 1));
    let mut long = same();
    let last = long.values[1].clone();
    long.values.push(last);
    assert_eq!(compare(&cpp, &long), differs(Level::Values, 2));
}

#[test]
fn a_stage_ends_the_comparison() {
    let cpp = answer(3, 4.0);
    let mut faulty = ours(Threat::Medium, 4.0);
    faulty.values[1].scans[0].findings = None;
    let up_to = |level| {
        compare_recorded(
            &request_case(),
            &oracle(&cpp),
            &faulty,
            level,
            &NOTHING,
            &same,
        )
    };
    assert_eq!(up_to(Level::Values), RequestResult::Equal);
    assert_eq!(up_to(Level::Scans), differs(Level::Scans, 1));
}

#[test]
fn keywords_are_compared_without_order_but_with_repeats() {
    let cpp = answer(3, 4.0);
    // The lists of `ours` have another order already.
    let mut ours = ours(Threat::Medium, 4.0);
    assert_eq!(compare(&cpp, &ours), RequestResult::Equal);

    let scan = &mut ours.values[1].scans[0];
    scan.findings.as_mut().unwrap().keywords = words(&["a", "b"]);
    assert_eq!(compare(&cpp, &ours), differs(Level::Scans, 1));

    let scan = &mut ours.values[1].scans[0];
    scan.findings.as_mut().unwrap().keywords = words(&["b", "b", "a"]);
    let scored = scan.scored.as_mut().unwrap();
    scored.scored = words(&["b", "b", "a"]);
    scored.filtered = words(&["c"]);
    assert_eq!(compare(&cpp, &ours), differs(Level::Scores, 1));
}

#[test]
fn pairs_are_compared_in_order() {
    let mut cpp = answer(3, 4.0);
    cpp["values"][1]["scans"][0]["scored"]["pairs"] = json!([b64("a b"), b64("b b")]);
    let mut ours = ours(Threat::Medium, 4.0);
    ours.values[1].scans[0].scored.as_mut().unwrap().pairs = words(&["a b", "b b"]);
    assert_eq!(compare(&cpp, &ours), RequestResult::Equal);
    ours.values[1].scans[0].scored.as_mut().unwrap().pairs = words(&["b b", "a b"]);
    assert_eq!(compare(&cpp, &ours), differs(Level::Scores, 1));
}

#[test]
fn scores_within_1e_9_are_equal() {
    let cpp = answer(3, 4.0);
    for (factor, expected) in [
        (1.0 + 0.9e-9, RequestResult::Equal),
        (1.0 - 0.9e-9, RequestResult::Equal),
        (1.0 + 1.2e-9, differs(Level::Scores, 1)),
        (f64::NAN, differs(Level::Scores, 1)),
        (f64::INFINITY, differs(Level::Scores, 1)),
    ] {
        let mut ours = ours(Threat::Medium, 4.0);
        ours.values[1].scans[0].scored.as_mut().unwrap().score *= factor;
        assert_eq!(compare(&cpp, &ours), expected, "{factor}");
    }
    let mut other = ours(Threat::Medium, 4.0 * (1.0 + 1.2e-9));
    assert_eq!(compare(&cpp, &other), differs(Level::Stage2, 0));
    other.head = ours(Threat::Medium, f64::INFINITY).head;
    assert_eq!(compare(&cpp, &other), differs(Level::Stage2, 0));
}

#[test]
fn a_final_score_next_to_3_is_near_a_threshold() {
    for (limit, below, above) in [
        (1.0, Threat::Info, 2),
        (3.0, Threat::Low, 3),
        (6.0, Threat::Medium, 4),
    ] {
        let cpp = answer(above, limit);
        let near = ours(below, limit * (1.0 - 0.9e-9));
        assert_eq!(compare(&cpp, &near), RequestResult::NearThreshold);
        let far = ours(below, limit * (1.0 - 1.2e-9));
        assert_eq!(compare(&cpp, &far), differs(Level::Stage2, 0));
    }
    // No limit is near.
    let cpp = answer(4, 4.0);
    assert_eq!(
        compare(&cpp, &ours(Threat::Medium, 4.0)),
        differs(Level::Stage2, 0)
    );
    // Something else differs too.
    let mut ours = ours(Threat::Low, 3.0 - 1e-9);
    ours.head.as_mut().unwrap().reputation = 5.0;
    assert_eq!(compare(&answer(3, 3.0), &ours), differs(Level::Stage2, 0));
}

#[test]
fn rounding_decides_nothing_if_the_threats_are_equal() {
    // The final scores are 1.8e-9 apart, each next to 3.
    let cpp = answer(2, 3.0 * (1.0 - 0.9e-9));
    let other = ours(Threat::Low, 3.0 * (1.0 + 0.9e-9));
    assert_eq!(compare(&cpp, &other), differs(Level::Stage2, 0));

    let cpp = answer(2, 1.0);
    let mut other = ours(Threat::Low, 1.0);
    assert_eq!(compare(&cpp, &other), RequestResult::Equal);
    other.verdicts = PASS;
    assert_eq!(compare(&cpp, &other), differs(Level::Verdict, 2));
}

#[test]
fn a_request_that_ended_after_the_head_on_one_side_can_be_near_a_threshold() {
    let mut cpp = answer(4, 6.0);
    cpp["stage2"]["end"] = Value::Null;
    cpp["best"]["body"] = Value::Null;
    cpp["limits"]["body"] = Value::Null;
    let mut ours = ours(Threat::Medium, 6.0 - 1e-9);
    ours.values.push(RecordedValue {
        location: Location::Body,
        ..recorded_value("b", "1", recorded_scan(None, None))
    });
    // What only one side did after the headers is not compared, so no level is equal.
    for level in [
        Level::Values,
        Level::Scans,
        Level::Scores,
        Level::Best,
        Level::Stage2,
        Level::Verdict,
    ] {
        let case = request_case();
        let result = compare_recorded(&case, &oracle(&cpp), &ours, level, &NOTHING, &same);
        assert_eq!(result, RequestResult::NearThreshold, "{level:?}");
    }
    // The head still has to be equal.
    ours.values[0].value = b"2".to_vec();
    assert_eq!(compare(&cpp, &ours), differs(Level::Values, 0));
}

#[test]
fn an_oracle_error_is_unusable_never_equal() {
    let ours = ours(Threat::Medium, 4.0);
    let mut cpp = answer(3, 4.0);
    cpp["error"] = json!("timeout");
    assert_eq!(compare(&cpp, &ours), RequestResult::Unusable);
    let mut cpp = answer(3, 4.0);
    cpp["regex_errors"] = json!(1);
    assert_eq!(compare(&cpp, &ours), RequestResult::Unusable);
}

#[test]
fn errors_in_header_checks_do_not_make_a_request_unusable() {
    let mut cpp = answer(3, 4.0);
    cpp["header_errors"] = json!(1);
    cpp["notes"] = json!([b64("a note")]);
    assert_eq!(
        compare(&cpp, &ours(Threat::Medium, 4.0)),
        RequestResult::Equal
    );
}

#[test]
fn a_limit_is_never_equal() {
    let cpp = answer(3, 4.0);
    let mut ours = ours(Threat::Medium, 4.0);
    ours.limit = Some(LimitKind::Depth);
    let limit = RequestResult::OverALimit(LimitKind::Depth);
    assert_eq!(compare(&cpp, &ours), limit);
    // It is not explained either.
    ours.values.pop();
    let rules = Listed(&["listed"]);
    assert_eq!(compare_with(&cpp, &ours, &rules, &same), limit);
    // A limit while the inputs of C++ are examined again.
    ours.limit = None;
    let hit = || Err(LimitKind::Work);
    let limit = RequestResult::OverALimit(LimitKind::Work);
    assert_eq!(compare_with(&cpp, &ours, &rules, &hit), limit);
}

#[test]
fn an_explained_difference_needs_the_same_result_for_the_inputs_of_cpp() {
    let cpp = answer(3, 4.0);
    let mut ours = ours(Threat::Medium, 4.0);
    ours.values[0].name = b"z".to_vec();
    let rules = Listed(&["listed"]);
    assert_eq!(compare(&cpp, &ours), differs(Level::Values, 0));
    assert_eq!(
        compare_with(&cpp, &ours, &rules, &same),
        explained(&["listed"])
    );

    let changed = |change: fn(&mut Vec<Replayed>)| {
        move || {
            let mut scans = same()?;
            change(&mut scans);
            Ok(scans)
        }
    };
    let faults: [fn(&mut Vec<Replayed>); 4] = [
        |scans| scans[1].findings = None,
        |scans| scans[0].findings = Some(findings()),
        |scans| scans[1].scored.as_mut().unwrap().score = 5.1,
        |scans| drop(scans.pop()),
    ];
    for fault in faults {
        assert_eq!(
            compare_with(&cpp, &ours, &rules, &changed(fault)),
            differs(Level::Values, 0)
        );
    }
}

#[test]
fn an_explained_difference_with_a_changed_verdict_is_not_explained() {
    let rules = Listed(&["listed"]);
    let mut lost = ours(Threat::Low, 2.0);
    lost.values[0].name = b"z".to_vec();
    assert_eq!(
        compare_with(&answer(3, 4.0), &lost, &rules, &same),
        differs(Level::Values, 0)
    );
    // Rust may block more than C++.
    let mut more = ours(Threat::High, 7.0);
    more.values[0].name = b"z".to_vec();
    assert_eq!(
        compare_with(&answer(3, 4.0), &more, &rules, &same),
        explained(&["listed"])
    );
}

#[test]
fn only_a_key_with_a_nul_byte_may_have_a_higher_score() {
    let with_key = |key: &[u8], score: f64| {
        let mut cpp = answer(3, 4.0);
        let keys = json!([b64(key)]);
        cpp["values"][1]["scans"][0]["scored"]["after_filter"] = keys;
        let higher = move || {
            let mut scans = same()?;
            let scored = scans[1].scored.as_mut().unwrap();
            scored.scored = vec![key.to_vec()];
            scored.score = score;
            scored.score_unfiltered = score;
            scored.parts = vec![score];
            Ok(scans)
        };
        let mut ours = ours(Threat::Medium, 4.0);
        ours.values[1].scans[0].scored = higher().unwrap()[1].scored.clone();
        let rules = Listed(&["score-key-nul"]);
        let with_rule = compare_with(&cpp, &ours, &rules, &higher);
        (with_rule, compare_with(&cpp, &ours, &NOTHING, &higher))
    };
    let not = differs(Level::Scores, 1);
    let yes = explained(&["score-key-nul"]);
    assert_eq!(with_key(b"\0", 6.0), (yes, not.clone()));
    assert_eq!(with_key(b"\0", 4.0), (not.clone(), not.clone()));
    assert_eq!(with_key(b"a", 6.0), (not.clone(), not));
}

#[test]
fn a_space_in_a_keyword_is_no_empty_key() {
    // Only the name of a pair has two words with a space between them.
    let with_keyword = |keyword: &str, pair: &str| {
        let mut cpp = answer(3, 4.0);
        let list = json!([b64(keyword)]);
        let scored = &mut cpp["values"][1]["scans"][0]["scored"];
        scored["keywords"] = list.clone();
        scored["filtered"] = list;
        scored["pairs"] = json!([b64(pair)]);
        scored["after_filter"] = json!([]);
        let higher = move || {
            let mut scans = same()?;
            let scored = scans[1].scored.as_mut().unwrap();
            scored.keywords = words(&[keyword]);
            scored.filtered = words(&[keyword]);
            scored.pairs = words(&[pair]);
            scored.scored = Vec::new();
            scored.score = 6.0;
            Ok(scans)
        };
        let mut ours = ours(Threat::Medium, 4.0);
        ours.values[1].scans[0].scored = higher().unwrap()[1].scored.clone();
        compare_with(&cpp, &ours, &Listed(&["score-key-nul"]), &higher)
    };
    for keyword in [" x", "x ", "x  y", " "] {
        let result = with_keyword(keyword, "a b");
        assert_eq!(result, differs(Level::Scores, 1), "{keyword:?}");
    }
    for keyword in ["", "\0", " \0"] {
        let result = with_keyword(keyword, "a b");
        assert_eq!(result, explained(&["score-key-nul"]), "{keyword:?}");
    }
}

#[test]
fn a_part_of_a_score_can_only_be_higher_with_a_higher_score_and_a_nul_byte() {
    // The parts belong to the keys `\0` and `a`, and to the pair of them.
    let with = |score: f64, parts: [f64; 3]| {
        let mut cpp = answer(3, 4.0);
        let scored = &mut cpp["values"][1]["scans"][0]["scored"];
        scored["after_filter"] = json!([b64("\0"), b64("a")]);
        scored["pairs"] = json!([b64("\0 a")]);
        scored["parts"] = json!([5.0, 5.0, 1.0]);
        let replay = move || {
            let mut scans = same()?;
            let scored = scans[1].scored.as_mut().unwrap();
            scored.scored = words(&["\0", "a"]);
            scored.pairs = words(&["\0 a"]);
            scored.parts = parts.to_vec();
            scored.score = score;
            Ok(scans)
        };
        let mut ours = ours(Threat::Medium, 4.0);
        ours.values[1].scans[0].scored = replay().unwrap()[1].scored.clone();
        compare_with(&cpp, &ours, &Listed(&["score-key-nul"]), &replay)
    };
    let yes = explained(&["score-key-nul"]);
    let not = differs(Level::Scores, 1);
    assert_eq!(with(6.0, [9.0, 5.0, 1.0]), yes);
    assert_eq!(with(6.0, [9.0, 5.0, 2.0]), yes);
    // No score is higher.
    assert_eq!(with(5.0, [9.0, 5.0, 1.0]), not);
    // A part is lower.
    assert_eq!(with(5.0, [0.1, 5.0, 1.0]), not);
    assert_eq!(with(6.0, [0.1, 5.0, 1.0]), not);
    // The key of the part has no NUL byte.
    assert_eq!(with(6.0, [5.0, 9.0, 1.0]), not);
}

#[test]
fn parts_of_a_long_value_are_joined() {
    let long = "a".repeat(70_000);
    let with_values = |parts: &[(&str, usize, usize)]| {
        let mut cpp = answer(0, 0.0);
        let values: Vec<_> = parts
            .iter()
            .map(|(name, from, to)| value(name, &long[*from..*to], quiet(&long[*from..*to])))
            .collect();
        cpp["values"] = json!(values);
        cpp
    };
    let of = |parts: &[(&str, usize, usize)]| {
        let mut ours = ours(Threat::None, 0.0);
        ours.values = parts
            .iter()
            .map(|(name, from, to)| {
                recorded_value(name, &long[*from..*to], recorded_scan(None, None))
            })
            .collect();
        ours.values[0].window = Window::First;
        ours.values[1].window = Window::Last;
        ours
    };
    let whole = of(&[("q", 0, 65_536), ("q", 65_536, 70_000)]);
    for parts in [
        &[("q", 0, 65_536), ("q", 65_536, 70_000)][..],
        &[("q", 0, 50_000), ("q", 50_000, 70_000)],
    ] {
        assert_eq!(compare(&with_values(parts), &whole), RequestResult::Equal);
    }
    // Two records are enough for this value, so the last one can be another value.
    let three = [
        ("q", 0, 16_384),
        ("q", 16_384, 50_000),
        ("q", 50_000, 70_000),
    ];
    let result = compare(&with_values(&three), &whole);
    assert_eq!(result, RequestResult::DoubtfulParts);
    // A byte is missing, the name changes, or the first part is too short for a part.
    for (parts, at) in [
        (&[("q", 0, 50_000), ("q", 50_001, 70_000)][..], 0),
        (&[("q", 0, 65_536), ("r", 65_536, 70_000)], 0),
        (&[("q", 0, 16_383), ("q", 16_383, 70_000)], 0),
    ] {
        let expected = differs(Level::Values, at);
        assert_eq!(compare(&with_values(parts), &whole), expected);
    }
}

/// Values with the name `q` on both sides that nothing was found in. All of Rust are whole.
fn quiet_values(cpp: &[&str], rust: &[&str]) -> (Value, Recorded) {
    let mut answer = answer(0, 0.0);
    let values = cpp.iter().map(|text| value("q", text, quiet(text)));
    answer["values"] = values.collect();
    let mut recorded = ours(Threat::None, 0.0);
    let values = rust.iter();
    let values = values.map(|text| recorded_value("q", text, recorded_scan(None, None)));
    recorded.values = values.collect();
    (answer, recorded)
}

#[test]
fn a_value_after_a_long_one_is_not_lost() {
    let long = "a".repeat(20_000);
    let longer = "a".repeat(20_001);
    let compare = |cpp: &[&str], rust: &[&str]| {
        let (cpp, rust) = quiet_values(cpp, rust);
        compare(&cpp, &rust)
    };
    for text in ["", "a"] {
        assert_eq!(
            compare(&[&long, text], &[&long, text]),
            RequestResult::Equal
        );
        assert_eq!(
            compare(&[&long, text], &[&long, text, text]),
            differs(Level::Values, 2)
        );
        assert_eq!(compare(&[&long], &[&long, text]), differs(Level::Values, 1));
    }
    assert_eq!(compare(&[&long, "a"], &[&long]), differs(Level::Values, 1));
    assert_eq!(
        compare(&[&longer], &[&long, "a"]),
        differs(Level::Values, 0)
    );
    // A short part is the last one.
    assert_eq!(
        compare(&[&long, "a", "a"], &[&longer]),
        differs(Level::Values, 1)
    );
}

#[test]
fn a_long_value_of_cpp_can_end_with_an_empty_part() {
    // As in the golden request 3082, where the value has 16,384 bytes.
    let long = "a".repeat(16_384);
    // Nothing in the answer says that this is one value, so it is not called equal.
    let (cpp, rust) = quiet_values(&[&long, "", "b"], &[&long, "b"]);
    assert_eq!(compare(&cpp, &rust), RequestResult::DoubtfulParts);
    assert!(has_joined_parts(&oracle(&cpp), &rust));
    let (cpp, rust) = quiet_values(&[&long, ""], &[&long, ""]);
    assert_eq!(compare(&cpp, &rust), RequestResult::Equal);
    assert!(!has_joined_parts(&oracle(&cpp), &rust));
    let mut summary = Summary::default();
    summary.add_joined_parts();
    assert!(summary.to_string().contains("joined parts of C++: 1"));

    let (cpp, rust) = quiet_values(&[&long, "", ""], &[&long]);
    assert_eq!(compare(&cpp, &rust), differs(Level::Values, 1));
}

#[test]
fn an_empty_last_part_can_stand_before_an_empty_value() {
    let long = "a".repeat(16_384);
    let compare = |cpp: &[&str], rust: &[&str]| {
        let (cpp, rust) = quiet_values(cpp, rust);
        compare(&cpp, &rust)
    };
    for (cpp, rust) in [
        (&[&long, "", ""][..], &[&long, ""][..]),
        (&[&long, "", "", "b"], &[&long, "", "b"]),
        (&[&long, "", "", ""], &[&long, "", ""]),
        (&[&long, "", &long, ""], &[&long, &long, ""]),
    ] {
        assert_eq!(compare(cpp, rust), RequestResult::DoubtfulParts);
    }
    assert_eq!(
        compare(&[&long, "", ""], &[&long, "", ""]),
        RequestResult::Equal
    );
    // At most one empty record belongs to the long value.
    assert_eq!(
        compare(&[&long, "", "", ""], &[&long, ""]),
        differs(Level::Values, 2)
    );
    assert_eq!(
        compare(&[&long, ""], &[&long, "", ""]),
        differs(Level::Values, 2)
    );
}

#[test]
fn a_join_is_doubtful_if_fewer_records_are_enough() {
    let long = "a".repeat(140_000);
    let is_doubtful = |lengths: &[usize]| {
        let parts: Vec<_> = lengths.iter().map(|length| &long[..*length]).collect();
        let whole = &long[..lengths.iter().sum()];
        let (cpp, rust) = quiet_values(&parts, &[whole]);
        let doubtful = has_doubtful_parts(&oracle(&cpp), &rust);
        let result = compare(&cpp, &rust);
        assert_eq!(result == RequestResult::DoubtfulParts, doubtful);
        assert_eq!(result == RequestResult::Equal, !doubtful);
        doubtful
    };
    assert!(!is_doubtful(&[20_000]));
    assert!(!is_doubtful(&[65_536, 1]));
    assert!(!is_doubtful(&[50_000, 15_537]));
    assert!(!is_doubtful(&[65_536, 65_536, 1]));
    assert!(is_doubtful(&[20_000, 1]));
    assert!(is_doubtful(&[65_535, 1]));
    assert!(is_doubtful(&[65_536, 0]));
    assert!(is_doubtful(&[65_536, 36_864, 0]));
    assert!(is_doubtful(&[65_536, 36_864, 1]));
}

#[test]
fn doubtful_joins_are_counted_with_the_first_ids() {
    let mut summary = Summary::default();
    let result = RequestResult::DoubtfulParts;
    summary.add(7, "a", &result, &PASS, Some(&PASS), &BTreeSet::new());
    summary.add_doubtful_parts(7);
    // The result can also be another one.
    summary.add(9, "a", &explained(&["x"]), &PASS, None, &BTreeSet::new());
    summary.add_doubtful_parts(9);
    assert_eq!((summary.equal, summary.equal_but_doubtful), (0, 1));
    assert_eq!((summary.doubtful_parts, summary.exit_code()), (2, 5));
    let text = summary.to_string();
    assert!(text.contains("equal: 0\n"), "{text}");
    assert!(text.contains("equal but for doubtful joins: 1\n"), "{text}");
    assert!(
        text.contains("with doubtful joins: 2, first ids 7, 9\n"),
        "{text}"
    );
    for id in 10..100 {
        summary.add_doubtful_parts(id);
    }
    let text = summary.to_string();
    assert!(text.contains("doubtful joins: 92, first ids 7, 9, 10,"));
    assert!(text.contains(" 27\n") && !text.contains(" 28"), "{text}");
}

#[test]
fn each_part_needs_the_same_kinds_of_scans() {
    let long = "a".repeat(70_000);
    let (first, last) = long.split_at(65_536);
    let of = |last: &str| {
        let (cpp, mut rust) = quiet_values(&[first, last], &[first, last]);
        rust.values[0].window = Window::First;
        rust.values[1].window = Window::Last;
        (cpp, rust)
    };
    let (cpp, rust) = of(last);
    assert_eq!(compare(&cpp, &rust), RequestResult::Equal);
    for at in [0, 1] {
        let mut missing = rust.clone();
        missing.values[at].scans.clear();
        assert_eq!(compare(&cpp, &missing), differs(Level::Scans, 0));
        let mut name = rust.clone();
        name.values[at].scans[0].of = ScanOf::Name;
        assert_eq!(compare(&cpp, &name), differs(Level::Scans, 0));
        // The same for C++: then only Rust scanned these bytes.
        let mut missing = cpp.clone();
        missing["values"][at]["scans"] = json!([]);
        assert_eq!(compare(&missing, &rust), differs(Level::Scans, 0));
    }
    // A part without bytes needs no scan.
    let (cpp, mut rust) = of("");
    rust.values[1].scans.clear();
    assert_eq!(compare(&cpp, &rust), RequestResult::DoubtfulParts);
}

#[test]
fn a_long_value_needs_the_same_kinds_of_scans() {
    let long = "a".repeat(20_000);
    let (mut cpp, mut rust) = quiet_values(&[&long], &[&long]);
    let scan = rust.values[0].scans.clone();
    rust.values[0].scans.clear();
    assert_eq!(compare(&cpp, &rust), differs(Level::Scans, 0));
    rust.values[0].scans = scan;
    assert_eq!(compare(&cpp, &rust), RequestResult::Equal);
    // The scan of the name is missing.
    let mut name = quiet("q");
    name["of"] = json!("name");
    cpp["values"][0]["scans"] = json!([name, quiet(&long)]);
    assert_eq!(compare(&cpp, &rust), differs(Level::Scans, 0));
    // The number of scans follows from the borders of the parts.
    let mut name = recorded_scan(None, None);
    name.of = ScanOf::Name;
    rust.values[0].scans.insert(0, name.clone());
    rust.values[0].scans.insert(0, name);
    assert_eq!(compare(&cpp, &rust), RequestResult::Equal);
}

#[test]
fn values_that_are_not_scanned_are_compared_by_kind() {
    let mut cpp = answer(3, 4.0);
    cpp["values"][0]["kind"] = json!("cookie-skipped");
    cpp["values"][0]["scans"] = json!([]);
    let mut ours = ours(Threat::Medium, 4.0);
    assert_eq!(compare(&cpp, &ours), differs(Level::Scans, 0));
    ours.values[0].skipped = Some(oas_engine::SkipReason::AnalyticsCookie);
    ours.values[0].scans.clear();
    assert_eq!(compare(&cpp, &ours), RequestResult::Equal);
    // C++ records a scan for a fixed finding, Rust has none.
    cpp["values"][0]["kind"] = json!("fixed");
    cpp["values"][0]["scans"] = json!([quiet("1")]);
    assert_eq!(compare(&cpp, &ours), differs(Level::Scans, 0));
    ours.values[0].skipped = Some(oas_engine::SkipReason::FixedFinding);
    assert_eq!(compare(&cpp, &ours), RequestResult::Equal);
}

#[test]
fn replayed_inputs_are_compared_on_their_own() {
    let cpp = oracle(&answer(3, 4.0));
    let mut scans = same().unwrap();
    for level in [Level::Scans, Level::Scores] {
        let result = compare_replayed(&cpp, &Ok(scans.clone()), level);
        assert_eq!(result, RequestResult::Equal);
    }
    scans[1].scored.as_mut().unwrap().score = 5.1;
    let compare = |scans: &Vec<Replayed>, level| compare_replayed(&cpp, &Ok(scans.clone()), level);
    assert_eq!(compare(&scans, Level::Scans), RequestResult::Equal);
    assert_eq!(compare(&scans, Level::Scores), differs(Level::Scores, 1));
    scans[0].findings = Some(findings());
    assert_eq!(compare(&scans, Level::Scans), differs(Level::Scans, 0));
    assert_eq!(
        compare_replayed(&cpp, &Err(LimitKind::Work), Level::Scans),
        RequestResult::OverALimit(LimitKind::Work)
    );
}

fn add(summary: &mut Summary, class: &str, result: &RequestResult, old: Verdicts, new: Verdicts) {
    summary.add(1, class, result, &old, Some(&new), &BTreeSet::new());
}

fn per(critical: u64, high: u64, medium: u64) -> PerConfidence {
    PerConfidence {
        critical,
        high,
        medium,
    }
}

#[test]
fn old_blocks_and_a_limit_is_counted_on_its_own() {
    let mut summary = Summary::default();
    let limit = RequestResult::OverALimit(LimitKind::Depth);
    add(&mut summary, "a", &limit, BLOCK, PASS);
    add(&mut summary, "a", &limit, PASS, PASS);
    assert_eq!(summary.over_a_limit.values().sum::<u64>(), 2);
    assert_eq!(summary.old_blocks_over_a_limit, per(1, 1, 1));
    assert_eq!(summary.old_blocks_new_passes, per(0, 0, 0));
    assert_eq!(summary.equal, 0);
}

#[test]
fn new_blocks_old_passes_is_counted_for_each_class() {
    let high = Verdicts {
        critical: false,
        ..BLOCK
    };
    let mut summary = Summary::default();
    let result = differs(Level::Values, 0);
    add(&mut summary, "a", &result, PASS, BLOCK);
    add(&mut summary, "a", &result, PASS, high);
    add(&mut summary, "b", &result, high, BLOCK);
    add(&mut summary, "c", &result, BLOCK, PASS);
    let counts: Vec<_> = summary.new_blocks_old_passes.into_iter().collect();
    assert_eq!(
        counts,
        [
            ("a".to_owned(), per(1, 2, 2)),
            ("b".to_owned(), per(1, 0, 0))
        ]
    );
}

#[test]
fn old_blocks_new_passes_is_counted_for_each_confidence() {
    let high = Verdicts {
        critical: false,
        ..BLOCK
    };
    let mut summary = Summary::default();
    let result = differs(Level::Values, 0);
    add(&mut summary, "a", &result, BLOCK, PASS);
    add(&mut summary, "b", &result, BLOCK, high);
    add(&mut summary, "b", &result, PASS, BLOCK);
    assert_eq!(summary.old_blocks_new_passes, per(2, 1, 1));
    assert_eq!(summary.differs[&Level::Values], 3);
}

#[test]
fn a_difference_that_follows_from_the_state_may_not_let_an_attack_pass() {
    let with = |old, new| {
        let mut summary = Summary::default();
        add(&mut summary, "a", &RequestResult::Equal, old, new);
        summary.add_follows(1);
        let text = summary.to_string();
        assert!(
            text.contains("other only because of the state: 1, first ids 1\n"),
            "{text}"
        );
        summary.exit_code()
    };
    assert_eq!(with(PASS, PASS), 0);
    assert_eq!(with(PASS, BLOCK), 0);
    assert_eq!(with(BLOCK, PASS), 3);
}

#[test]
fn more_than_1_in_10000_unusable_fails_the_run() {
    let with = |unusable: u64, equal: u64| {
        let mut summary = Summary::default();
        for _ in 0..unusable {
            add(&mut summary, "a", &RequestResult::Unusable, BLOCK, PASS);
        }
        for _ in 0..equal {
            add(&mut summary, "a", &RequestResult::Equal, PASS, PASS);
        }
        assert_eq!((summary.unusable, summary.equal), (unusable, equal));
        assert_eq!(summary.old_blocks_new_passes, per(0, 0, 0));
        summary
    };
    assert_eq!(with(1, 9_999).exit_code(), 0);
    assert_eq!(with(1, 9_998).exit_code(), 2);
    assert_eq!(with(2, 9_998).exit_code(), 2);
    assert_eq!(with(0, 1).exit_code(), 0);
}

#[test]
fn the_exit_code_names_what_is_worst() {
    let open = BTreeSet::from(["listed".to_owned()]);
    let mut summary = Summary::default();
    summary.add(1, "a", &RequestResult::NearThreshold, &PASS, None, &open);
    let limit = RequestResult::OverALimit(LimitKind::Work);
    summary.add(2, "a", &limit, &PASS, None, &open);
    summary.add(3, "a", &explained(&["other"]), &PASS, None, &open);
    // Everything was compared but 1 and 2.
    assert_eq!(summary.exit_code(), 5);
    let text = summary.to_string();
    let expected = "not compared: 2 (over a limit 1, near a threshold 1, \
                    equal but for doubtful joins 0)\n";
    assert!(text.contains(expected), "{text}");
    summary.add(4, "a", &explained(&["listed", "other"]), &PASS, None, &open);
    assert_eq!((summary.consent_open, summary.explained["other"]), (1, 2));
    assert_eq!(summary.exit_code(), 4);
    summary.add(5, "a", &differs(Level::Best, 1), &PASS, None, &open);
    assert_eq!(summary.exit_code(), 3);
    assert!(summary.to_string().contains("id 5: Best at 1"), "{summary}");
    summary.stopped = Some("a reason".to_owned());
    assert_eq!(summary.exit_code(), 2);
}

#[test]
fn a_request_exception_can_name_a_parameter_of_the_body() {
    let head = RequestHead {
        method: b"POST",
        uri: b"/a?q=1",
        headers: &[],
    };
    for action in ["reject", "accept"] {
        let condition = |key: &str, value: &str| json!({"type": "condition", "op": "equals", "key": key, "value": [value]});
        let policy = json!({"exceptions": [{
            "match": {"type": "operator", "op": "and",
                "items": [condition("paramName", "token"), condition("paramValue", "a b")]},
            "behavior": {"id": "one", "key": "action", "value": action},
        }]});
        let policy = TestPolicy::from_json(policy.to_string().as_bytes()).unwrap();
        let policy = policy.for_case(&request_case());
        let matches = |body: &[(&str, &str)]| {
            let body = body
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into()));
            let found = policy.with_body(&head, &body.collect::<Vec<_>>());
            assert_eq!(found.accept || found.reject, !found.ids.is_empty());
            assert!(!found.ids.contains("one") || found.accept == (action == "accept"));
            !found.ids.is_empty()
        };
        // The body is not known after the headers.
        assert!(policy.for_request(&head).ids.is_empty());
        assert!(!matches(&[]));
        assert!(matches(&[("b", "1"), ("token", "a b")]));
        assert!(matches(&[("token", "a%20b")]));
        // Both have to be of the same parameter.
        assert!(!matches(&[("b", "a b"), ("token", "1")]));
    }
}

#[test]
fn a_run_without_a_compared_request_is_incomplete() {
    let not_compared = [
        RequestResult::NearThreshold,
        RequestResult::OverALimit(LimitKind::Work),
        RequestResult::DoubtfulParts,
    ];
    for result in &not_compared {
        let mut summary = Summary::default();
        for _ in 0..3 {
            add(&mut summary, "a", result, PASS, PASS);
        }
        assert_eq!(summary.exit_code(), 2, "{result:?}");
        assert!(summary.to_string().contains("The run is incomplete."));
        assert!(summary.to_string().contains("not compared: 3 ("));
        // One request is enough.
        for (compared, code) in [
            (RequestResult::Equal, 5),
            (explained(&["x"]), 5),
            (differs(Level::Best, 0), 3),
        ] {
            let mut summary = summary.clone();
            add(&mut summary, "a", &compared, PASS, PASS);
            assert_eq!(summary.exit_code(), code, "{result:?} {compared:?}");
        }
    }
    let mut summary = Summary::default();
    add(&mut summary, "a", &RequestResult::Equal, PASS, PASS);
    assert_eq!(summary.exit_code(), 0);
    assert!(summary.to_string().contains("not compared: 0 ("));
    assert_eq!(Summary::default().exit_code(), 2);
}

#[test]
fn a_run_that_ends_early_is_incomplete() {
    let run = |cases: &str, answers: &str| {
        let mut summary = Summary::default();
        let answers = oas_eval::oracle::read_answers(answers.as_bytes()).unwrap();
        compare_all(
            cases.as_bytes(),
            answers,
            &mut summary,
            |summary, _, cpp| {
                let result = RequestResult::Equal;
                summary.add(cpp.id, "", &result, &cpp.verdict, None, &BTreeSet::new());
            },
        );
        summary
    };
    let line = |id: u64| format!("{}\n", case(id));
    let answer = |id: u64| {
        let mut answer = answer(0, 0.0);
        answer["id"] = json!(id);
        format!("{answer}\n")
    };
    let two = answer(1) + &answer(2);
    let summary = run(&(line(1) + &line(2)), &two);
    assert_eq!((summary.exit_code(), summary.requests), (0, 2));
    for (cases, answers) in [
        (line(1) + &line(2), answer(1)),
        (line(1), two.clone()),
        (line(2) + &line(1), two.clone()),
        (line(1) + "{\n", two.clone()),
        (line(1), "{\n".to_owned() + &two),
        (String::new(), String::new()),
    ] {
        let Ok(_) = oas_eval::oracle::read_answers(answers.as_bytes()) else {
            continue;
        };
        let summary = run(&cases, &answers);
        assert!(summary.stopped.is_some(), "{cases}{answers}");
        assert_eq!(summary.exit_code(), 2);
    }
}

#[test]
fn different_waap_data_is_refused() {
    let dir = scratch("different_waap_data");
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let paths = ["answers", "cases", "allow", "model"].map(path);
    let [answers, cases, allow, model] = &paths;
    std::fs::create_dir(allow).unwrap();
    std::fs::write(cases, format!("{}\n", case(1))).unwrap();
    std::fs::write(model, "{}").unwrap();
    let run_with = |header: Option<Value>, more: &[&str]| {
        let header = header.map(|header| format!("{header}\n"));
        let text = header.unwrap_or_default() + &format!("{}\n", answer(0, 0.0));
        std::fs::write(answers, text).unwrap();
        let mut options = vec![
            "compare-requests",
            "--oracle",
            answers,
            "--cases",
            cases,
            "--allow",
            allow,
            "--model",
            model,
        ];
        options.extend(more);
        let output = oas_eval(&options);
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).unwrap()
    };
    let run = |header| run_with(header, &[]);
    // The SHA-256 of `{}`.
    let right = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
    let header = |hash: &str| {
        json!({"tool": "request_oracle", "format": 1, "agent": "v1.1.38-8", "arch": "x86_64",
            "pcre2": "10.x", "waap_data": hash, "state": "fresh", "isolate": "fork",
            "char_signed": true})
    };
    assert!(run(None).contains("\"tool\""));
    let other = "0".repeat(64);
    let error = run(Some(header(&other)));
    assert!(error.contains(&other) && error.contains(right), "{error}");
    let mut sequence = header(right);
    sequence["state"] = json!("sequence");
    assert!(run(Some(sequence)).contains("fresh"));
    let mut tool = header(right);
    tool["tool"] = json!("parser_oracle");
    assert!(run(Some(tool)).contains("request_oracle"));
    // With the right data, the next step is to load the model.
    let is_accepted = |error: &str| error.contains("cannot load the model");
    let error = run(Some(header(right)));
    assert!(is_accepted(&error), "{error}");

    // The state goes on for both sides or for none.
    let mut sequence = header(right);
    sequence["isolate"] = json!("sequence");
    let error = run(Some(sequence.clone()));
    assert!(error.contains("--sequence"), "{error}");
    let error = run_with(Some(header(right)), &["--sequence"]);
    assert!(error.contains("--sequence"), "{error}");
    let error = run_with(Some(sequence.clone()), &["--sequence"]);
    assert!(is_accepted(&error), "{error}");
    let error = run_with(Some(sequence), &["--sequence", "--replay", "scans"]);
    assert!(error.contains("--replay"), "{error}");

    // Both sides have the same exceptions.
    let policy = path("policy");
    std::fs::write(&policy, r#"{"exceptions":[]}"#).unwrap();
    let with_policy = |hash: &str| {
        let mut header = header(right);
        header["policy"] = json!(hash);
        Some(header)
    };
    let hash = "c84e64c64d73897064be10f92295512afb24ce69b17405ffdcafa3dccb090620";
    let error = run_with(with_policy(hash), &["--policy", &policy]);
    assert!(is_accepted(&error), "{error}");
    for error in [
        run(with_policy(hash)),
        run_with(Some(header(right)), &["--policy", &policy]),
        run_with(with_policy(&other), &["--policy", &policy]),
    ] {
        assert!(error.contains("--policy"), "{error}");
    }
}

fn verdict(threat: Threat, cause: Cause) -> Verdict {
    Verdict {
        block: false,
        threat,
        cause,
        final_score: 0.0,
        standing: Standing {
            relative: 0.0,
            absolute: 0.0,
        },
        fp_factor: 0.0,
        mean: 0.0,
        variance: 0.0,
        log: false,
        force_log: false,
        complete: true,
    }
}

#[test]
fn the_verdicts_for_all_confidences_follow_from_one_run() {
    let with = |head: (Threat, Cause), end: Option<(Threat, Cause)>| {
        let end = end.map(|(threat, cause)| verdict(threat, cause));
        verdicts(&verdict(head.0, head.1), end.as_ref()).as_array()
    };
    let score = |threat| (threat, Cause::Score);
    assert_eq!(with(score(Threat::High), None), [true; 3]);
    assert_eq!(
        with(score(Threat::Low), Some(score(Threat::Medium))),
        [false, true, true]
    );
    // What was seen after the headers stays.
    assert_eq!(
        with(score(Threat::Low), Some(score(Threat::None))),
        [false, false, true]
    );
    assert_eq!(
        with(score(Threat::Info), Some(score(Threat::Info))),
        [false; 3]
    );
    let accepted = (Threat::High, Cause::Accepted);
    assert_eq!(with(accepted, Some(accepted)), [false; 3]);
    let rejected = (Threat::Info, Cause::Rejected);
    assert_eq!(with(rejected, None), [true; 3]);
    assert_eq!(with(score(Threat::None), Some(rejected)), [true; 3]);
}

#[test]
fn what_the_user_limits_did_is_taken_from_cpp() {
    let limited = |place: &str, action: &str| {
        let mut cpp = answer(2, 2.0);
        cpp["limits"][place] = json!(action);
        let mut ours = ours(Threat::Low, 2.0);
        apply_user_limits(&mut ours, &oracle(&cpp));
        ours
    };
    let same = ours(Threat::Low, 2.0);
    assert_eq!(limited("head", "inspect"), same);
    let dropped = limited("head", "drop");
    assert_eq!(dropped.verdicts, BLOCK);
    assert_eq!((dropped.head, dropped.end), (None, None));
    assert!(dropped.best_head.is_some() && dropped.best_end.is_none());
    assert_eq!(limited("head", "accept").verdicts, PASS);
    let dropped = limited("body", "drop");
    assert_eq!((dropped.verdicts, dropped.end), (BLOCK, same.end));
}

#[test]
fn entries_that_wait_for_a_consent_are_found() {
    let dir = scratch("open_consents");
    let text = "# Title\n\nConsent: open\n\n## one\n\nReason: a\n\nConsent: open\n\n## two\n\n\
                Consent: name, 2026-12-31\n\n## three\n\nReason: b\n";
    std::fs::write(dir.join("a.md"), text).unwrap();
    std::fs::write(dir.join("b.txt"), "\n## four\n\nConsent: open\n").unwrap();
    assert_eq!(
        open_consents(&dir).unwrap(),
        BTreeSet::from(["one".to_owned()])
    );
}
