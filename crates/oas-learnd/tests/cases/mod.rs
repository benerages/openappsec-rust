//! Answers the recorded cases of tuning-oracle with our code. docs/learnd/behaviour/steps.md has their form.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use oas_learnd::tuning::Criteria;
use oas_learnd::tuning::collapse::{Finding, FindingKind, SeverityCounts, collapse, enough};
use oas_learnd::tuning::decide::{Lists, TuneEvent, decide};
use oas_learnd::tuning::level::{LevelInput, next_level, trusted_sources};
use oas_learnd::tuning::texts::{Missing, Practice, level_name, level_tooltip, recommendation};
use serde_json::{Value as Json, json};

/// The events as they are stored.
pub fn json_events(list: &[TuneEvent]) -> Json {
    let list = list.iter().map(|e| serde_json::from_str(&e.write(true)));
    Json::Array(list.collect::<Result<_, _>>().unwrap())
}

fn texts(value: &Json) -> Vec<String> {
    let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
    list.iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

fn number(value: &Json) -> i64 {
    value.as_i64().unwrap_or(0)
}

fn critical(severities: &[String]) -> u64 {
    let critical = |s: &&String| s.eq_ignore_ascii_case("critical");
    severities.iter().filter(critical).count() as u64
}

fn trusted(value: &Json) -> i64 {
    trusted_sources(texts(value).iter().map(String::as_str))
}

fn case_collapse(case: &Json) -> Json {
    let list = case.as_array().unwrap().iter().map(|f| Finding {
        kind: FindingKind::from_name(f["kind"].as_str().unwrap()).unwrap(),
        title: f["title"].as_str().unwrap().to_owned(),
        severity: f["severity"].as_str().unwrap().to_owned(),
        count: number(&f["count"]),
        sources: number(&f["sources"]),
        urls: number(&f["urls"]),
        attack_types: texts(&f["attack_types"]),
        log_ids: f["logs"].as_array().unwrap().iter().map(number).collect(),
        asset_name: f["asset_name"].as_str().unwrap().to_owned(),
    });
    let list = collapse(list.collect());
    let list = list.iter().map(|f| {
        let types = Some(&f.attack_types).filter(|list| !list.is_empty());
        json!({"kind": f.kind.name(), "title": f.title, "severity": f.severity, "count": f.count,
            "sources": f.sources, "urls": f.urls, "attack_types": types, "logs": f.log_ids,
            "asset_name": f.asset_name})
    });
    list.collect()
}

fn case_enough(case: &Json) -> Json {
    let asked = Finding {
        kind: FindingKind::Url,
        title: "t".to_owned(),
        severity: case["severity"].as_str().unwrap().to_owned(),
        count: number(&case["count"]),
        sources: 0,
        urls: 0,
        attack_types: Vec::new(),
        log_ids: vec![1],
        asset_name: String::new(),
    };
    let counts = case.get("requests").map(|r| SeverityCounts {
        total: number(&r["total"]),
        high: number(&r["high"]),
        critical: number(&r["critical"]),
    });
    json!(enough(&asked, counts.as_ref(), &Criteria::DEFAULT))
}

fn case_level(case: &Json) -> Json {
    let suggestions = texts(&case["suggestions"]);
    let step = next_level(&LevelInput {
        level: number(&case["level"]),
        hours: case["hours"].as_f64().unwrap(),
        requests: number(&case["requests"]),
        previous: number(&case["previous"]),
        web_requests_7d: number(&case["web"]),
        learn_ratio: case["ratio"].as_f64().unwrap(),
        critical_suggestions: critical(&suggestions),
        suggestions: suggestions.len() as u64,
        decisions: case["decisions"].as_u64().unwrap(),
        trusted: trusted(&case["trusted"]),
        trusted_wanted: number(&case["wanted"]),
    });
    json!({"level": step.level, "previous": step.previous})
}

fn case_tooltip(case: &Json) -> Json {
    let level = number(&case["level"]);
    let text = level_tooltip(
        level,
        case["hours"].as_f64().unwrap(),
        number(&case["requests"]),
        number(&case["previous"]),
        trusted(&case["trusted"]),
        number(&case["wanted"]),
    );
    json!({"name": level_name(level), "text": text})
}

/// The entry of the asset `A`: first all web applications, then all web services. A policy that is no
/// JSON has none.
fn practice_of(policy: &Json) -> Option<Json> {
    let policy: Json = serde_json::from_str(policy.as_str().unwrap()).ok()?;
    let lists = ["WebApplicationSecurity", "WebAPISecurity"].into_iter();
    let entries = lists.filter_map(|name| policy["waap"]["WAAP"][name].as_array());
    let mut entries = entries.flatten();
    entries.find(|entry| entry["assetId"] == "A").cloned()
}

fn case_recommendation(case: &Json) -> Json {
    let entry = case.get("policy").and_then(practice_of);
    let level = number(&case["level"]);
    let mode = case["mode"].as_str().unwrap();
    // The policy is only asked if there is no mode yet.
    let practice = match &entry {
        _ if !mode.is_empty() || level < 4 => Practice::Known {
            mode,
            level: case["mitigation"].as_str().unwrap(),
        },
        Some(entry) => Practice::Known {
            mode: entry["webAttackMitigationMode"].as_str().unwrap(),
            level: entry["webAttackMitigationSeverity"].as_str().unwrap(),
        },
        None => Practice::Missing,
    };
    let missing = Missing {
        requests: i64::from(case["missing_requests"] == true),
        hours: i64::from(case["missing_hours"] == true),
        sources: 0,
    };
    let suggestions = texts(&case["suggestions"]);
    let count = suggestions.len() as u64;
    let result = recommendation(level, &missing, count, critical(&suggestions), &practice);
    json!({"number": result.number, "name": result.name, "text": result.tooltip})
}

/// The events of a list, or `None` if a value has the wrong kind.
fn read(list: &Json) -> Option<Vec<TuneEvent>> {
    match list {
        Json::Null => Some(Vec::new()),
        Json::Array(list) => list.iter().map(TuneEvent::read).collect(),
        _ => None,
    }
}

/// A file of a case with its name, by the end of the name.
fn file<'a>(case: &'a Json, end: &str) -> Option<(&'a String, &'a str)> {
    let mut files = case["files"].as_object().unwrap().iter();
    let (name, text) = files.find(|(name, _)| name.ends_with(end))?;
    Some((name, text.as_str().unwrap()))
}

/// What a decision writes, with the files as the service in Go names them.
///
/// `None` if the case is about the files themselves: a request to the storage fails, a file is missing
/// or damaged or has only some of its fields, or the decisions are only there under their second name.
fn case_decide(case: &Json) -> Option<Json> {
    if case.get("fail_get").is_some() || case.get("fail_put").is_some() {
        return None;
    }
    let (attributes_name, attributes) = file(case, "/attributes.data")?;
    let mut attributes: Json = serde_json::from_str(attributes).ok()?;
    attributes.get("statistics")?;
    let decisions = match file(case, "/decisions.data.plain") {
        Some((_, text)) => serde_json::from_str(text).ok()?,
        None if file(case, "/decisions.data").is_some() => return None,
        None => json!({}),
    };
    let Some(request) = read(&case["request"]) else {
        return Some(json!({"error": "a wrong kind", "written": null}));
    };
    let lists = Lists {
        for_agent: read(&decisions["decisions"]).unwrap(),
        open: read(&attributes["tuningEvents"]).unwrap(),
        decided: read(&attributes["tuningEventsDecided"]).unwrap(),
    };
    let mut written = json!({});
    if let Some(lists) = decide(&request, lists) {
        let asset = case["asset"].as_str().unwrap().replace("//", "/");
        let name = format!("T/{asset}/tuning/decisions.data");
        let decisions = json!({"decisions": json_events(&lists.for_agent)});
        written[format!("{name}.plain")] = decisions.clone();
        written[name] = decisions;
        attributes["tuningEvents"] = json_events(&lists.open);
        attributes["tuningEventsDecided"] = json_events(&lists.decided);
        written[attributes_name] = attributes;
    }
    Some(json!({"error": "", "written": written}))
}

const KINDS: [&str; 9] = [
    "collapse",
    "enough",
    "level",
    "trusted",
    "tooltip",
    "recommendation",
    "decide",
    "show",
    "run",
];

/// Our answer, or `None` for a case that needs the files or the queries of the service.
fn answer(kind: &str, case: &Json) -> Option<Json> {
    match kind {
        "collapse" => Some(case_collapse(case)),
        "enough" => Some(case_enough(case)),
        "level" => Some(case_level(case)),
        "trusted" => Some(json!(trusted(case))),
        "tooltip" => Some(case_tooltip(case)),
        "recommendation" => Some(case_recommendation(case)),
        "decide" => case_decide(case),
        _ => None,
    }
}

/// Of an error, only empty or not is compared.
fn comparable(value: &Json) -> Json {
    let mut value = value.clone();
    if let Some(error) = value.get_mut("error") {
        *error = json!(error != "");
    }
    value
}

/// How our answers compare with the recorded ones, by the kind of the case.
#[derive(Default)]
pub struct Counts {
    pub compared: BTreeMap<&'static str, usize>,
    /// Those of `compared` for which Go has more than one answer. Ours is one of them.
    pub order_dependent: usize,
    pub left: BTreeMap<&'static str, usize>,
    pub unexplained: Vec<String>,
}

impl Counts {
    pub fn of<'a>(
        cases: impl Iterator<Item = &'a str>,
        mut answers: impl Iterator<Item = &'a str>,
    ) -> Self {
        let mut counts = Self::default();
        for case in cases {
            let case: Json = serde_json::from_str(case).unwrap();
            let line: Json = serde_json::from_str(answers.next().unwrap()).unwrap();
            assert_eq!(case["id"], line["id"]);
            let kind = *KINDS
                .iter()
                .find(|kind| case.get(**kind).is_some())
                .unwrap();
            let Some(ours) = answer(kind, &case[kind]) else {
                *counts.left.entry(kind).or_default() += 1;
                continue;
            };
            *counts.compared.entry(kind).or_default() += 1;
            let go = line["answers"].as_array().unwrap();
            if !go
                .iter()
                .any(|go| comparable(&go["value"]) == comparable(&ours))
            {
                counts.unexplained.push(format!("{}: {ours}", case["id"]));
            } else if go.len() > 1 {
                counts.order_dependent += 1;
            }
        }
        assert_eq!(answers.next(), None);
        counts
    }
}
