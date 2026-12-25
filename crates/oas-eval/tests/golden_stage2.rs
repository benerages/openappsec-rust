//! Sequences of requests on a new state. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::Location;
use oas_engine::{
    Class, Confidence, Evidence, FieldScore, Finding, Phase, RequestExceptions, Rules, StateEvent,
    WhenIncomplete, evaluate,
};
use oas_eval::golden::read_lines;
use oas_learn::{AssetState, commit};
use serde_json::Value;

fn bytes(text: &Value) -> Vec<u8> {
    STANDARD.decode(text.as_str().unwrap()).unwrap()
}

/// An empty location is a request without a finding.
fn finding(event: &Value) -> Option<Finding> {
    let location = match event["location"].as_str().unwrap() {
        "" => return None,
        "url" => Location::Url,
        "url_param" => Location::UrlParam,
        "body" => Location::Body,
        "header" => Location::Header,
        "cookie" => Location::Cookie,
        "referer" => Location::Referer,
        other => panic!("unknown location {other}"),
    };
    let score = event["score"].as_f64().unwrap();
    let keywords = event["keywords"].as_array().unwrap();
    Some(Finding {
        location,
        name: bytes(&event["param"]),
        text: Vec::new(),
        score: FieldScore {
            score,
            score_unfiltered: score,
            keywords: keywords.iter().map(bytes).collect(),
            scored: Vec::new(),
            filtered: Vec::new(),
            parts: Vec::new(),
            pairs: Vec::new(),
        },
        patterns: BTreeMap::new(),
        attack_types: BTreeSet::new(),
    })
}

const RULES: Rules = Rules {
    enabled: true,
    prevent: Some(Confidence::Critical),
    log_all: false,
    incomplete: WhenIncomplete::Report,
};

/// The numbers after the last repeat, and how often it was judged.
fn judge(state: &mut AssetState, event: &Value) -> ([(&'static str, f64); 7], u64) {
    let [source, user_agent, uri] = ["source", "agent", "uri"].map(|name| bytes(&event[name]));
    let best = finding(event);
    let evidence = Evidence {
        source: &source,
        user_agent: &user_agent,
        uri: &uri,
        best: best.as_ref(),
        complete: true,
        any_score: false,
    };
    let none = RequestExceptions::default();
    let mut once = || {
        let judged = evaluate(state, &evidence, &RULES, &none, Phase::Final);
        commit(state, &judged.1);
        judged
    };
    let repeat = event.get("repeat").map_or(1, |n| n.as_u64().unwrap());
    let (mut verdict, mut effects) = once();
    for _ in 1..repeat {
        (verdict, effects) = once();
    }
    let class = effects.events.iter().find_map(|event| match event {
        StateEvent::Classified { class, .. } => Some(*class),
        _ => None,
    });
    let class = match class {
        None | Some(Class::Unknown) => 0.0,
        Some(Class::FalsePositive) => 1.0,
        Some(Class::TruePositive) => 3.0,
    };
    let numbers = [
        ("final", verdict.final_score),
        ("reputation", verdict.standing.relative),
        ("absolute", verdict.standing.absolute),
        ("fp_factor", verdict.fp_factor),
        ("class", class),
        ("mean", verdict.mean),
        ("variance", verdict.variance),
    ];
    (numbers, repeat)
}

#[test]
fn stage2() {
    let cases: Vec<Value> = read_lines("stage2.cases");
    let answers: Vec<Value> = read_lines("stage2.oracle");
    assert_eq!(cases.len(), answers.len());
    let (mut events, mut runs, mut longest) = (0, 0, 0);
    let mut differences = Vec::new();
    for (case, answer) in cases.iter().zip(&answers) {
        assert_eq!(case["id"], answer["id"]);
        let results = answer["result"].as_array().unwrap();
        let inputs = case["events"].as_array().unwrap();
        assert_eq!(inputs.len(), results.len(), "{}", case["id"]);
        let mut state = AssetState::new();
        let mut in_sequence = 0;
        for ((event, cpp), number) in inputs.iter().zip(results).zip(1..) {
            let (ours, repeat) = judge(&mut state, event);
            assert_eq!(cpp.as_object().unwrap().len(), ours.len());
            for (name, ours) in ours {
                let cpp = cpp[name].as_f64().unwrap();
                if (ours - cpp).abs() > 1e-9 * cpp.abs() {
                    let id = &case["id"];
                    differences.push(format!("{id}, event {number}: {name} {ours}, C++ {cpp}"));
                }
            }
            events += 1;
            in_sequence += repeat;
        }
        runs += in_sequence;
        longest = longest.max(in_sequence);
    }
    let first = differences.first();
    assert!(
        first.is_none(),
        "{} differences, {first:?}",
        differences.len()
    );
    assert_eq!((cases.len(), events, runs), (200, 3742, 510_884));
    assert_eq!(longest, 399_023);
}
