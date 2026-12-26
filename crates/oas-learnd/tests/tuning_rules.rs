//! The rules of `tuning` that need no database, against docs/learnd/behaviour/tuning.md and the
//! recorded cases of the service in Go.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use oas_learnd::tuning::Criteria;
use oas_learnd::tuning::collapse::{
    Finding, FindingKind, SeverityCounts, attack_types, collapse, enough,
};
use oas_learnd::tuning::decide::{Lists, TuneEvent, decide, has_decision, merged, suggestion};
use oas_learnd::tuning::event::{EventError, EventLimits, Form, Row, Value, columns, rows};
use oas_learnd::tuning::level::{LevelInput, Step, learn_ratio, next_level, trusted_sources};
use oas_learnd::tuning::texts::{
    LOG_COLUMNS, Missing, Practice, Recommendation, level_name, level_tooltip, log_query,
    recommendation,
};
use serde_json::{Value as Json, json};

const TEXT: &str = include_str!("../../../docs/learnd/behaviour/tuning.md");
const FIELDS: &str = include_str!("../src/tuning/fields.tsv");
const CASES: &str = include_str!("../../../tools/learnd-oracle/texts/08-tuning.cases.jsonl");
const ANSWERS: &str = include_str!("../../../tools/learnd-oracle/texts/08-tuning.answers.jsonl");

// ---- helpers for events

fn read(body: impl AsRef<[u8]>, form: Form) -> Result<Vec<Row>, EventError> {
    rows(body.as_ref(), form, &EventLimits::DEFAULT)
}

fn one(body: impl AsRef<[u8]>) -> Row {
    let mut list = read(body, Form::One).expect("an event");
    assert_eq!(list.len(), 1);
    list.pop().unwrap()
}

fn error(body: impl AsRef<[u8]>, form: Form) -> Option<EventError> {
    read(body, form).err()
}

fn place(column: &str) -> usize {
    columns().iter().position(|c| c.name == column).unwrap()
}

/// The value as JSON, so that a failed test can show it.
fn shown(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Text(text) => json!(text),
        Value::Number(number) => json!(number),
        Value::List(list) => json!(list),
    }
}

fn get(row: &Row, column: &str) -> Json {
    shown(&row.values[place(column)])
}

#[track_caller]
fn stored(body: &str, column: &str, wanted: Json) {
    assert_eq!(get(&one(body), column), wanted, "{column} of {body}");
}

// ---- helpers for the text

/// The rows of the table after `heading` whose first line begins with `first`.
fn table(heading: &str, first: &str) -> Vec<Vec<String>> {
    let (_, part) = TEXT.split_once(&format!("\n{heading}\n")).expect(heading);
    let rows: Vec<_> = part
        .lines()
        .skip_while(|line| !line.starts_with(first))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| {
            let cells = line.trim_matches('|').split('|');
            cells
                .map(|cell| cell.trim().trim_matches('`').to_owned())
                .collect()
        })
        .collect();
    assert!(!rows.is_empty(), "{heading}");
    rows
}

// ---- helpers for findings and decisions

fn finding(kind: FindingKind, title: &str, count: i64, log_ids: Vec<i64>) -> Finding {
    Finding {
        kind,
        title: title.to_owned(),
        severity: "High".to_owned(),
        count,
        sources: 0,
        urls: 0,
        attack_types: Vec::new(),
        log_ids,
        asset_name: String::new(),
    }
}

/// Kind, title and severity of what stays.
fn left(findings: Vec<Finding>) -> Vec<String> {
    let named = |f: &Finding| format!("{} {} {}", f.kind.name(), f.title, f.severity);
    collapse(findings).iter().map(named).collect()
}

fn event(text: &str) -> TuneEvent {
    let mut parts = text.split(' ');
    let mut next = || parts.next().unwrap_or("undecided");
    let (title, severity, id, decision) = (next(), next(), next(), next());
    TuneEvent::read(
        &json!({"id": id, "decision": decision, "eventType": "parameterName",
        "eventTitle": title, "severity": severity}),
    )
    .unwrap()
}

fn events(list: &[&str]) -> Vec<TuneEvent> {
    list.iter().map(|text| event(text)).collect()
}

fn names(list: &[TuneEvent]) -> Vec<String> {
    let named = |e: &TuneEvent| match e.decision.as_str() {
        "undecided" => format!("{} {} {}", e.title, e.severity, e.id),
        decision => format!("{} {} {} {decision}", e.title, e.severity, e.id),
    };
    list.iter().map(named).collect()
}

/// A request like `1 benign q`: ID, decision and title.
fn request(list: &[(&str, &str, &str)]) -> Vec<TuneEvent> {
    list.iter()
        .map(|(id, decision, title)| {
            TuneEvent::read(&json!({"id": id, "decision": decision,
                "eventType": "parameterName", "eventTitle": title}))
            .unwrap()
        })
        .collect()
}

type Names<'a> = [&'a [&'a str]; 3];

#[track_caller]
fn decided(before: Names, wanted: &[(&str, &str, &str)], after: Option<Names>) {
    let lists = Lists {
        for_agent: events(before[0]),
        open: events(before[1]),
        decided: events(before[2]),
    };
    let result = decide(&request(wanted), lists);
    let result = result.map(|l| [names(&l.for_agent), names(&l.open), names(&l.decided)]);
    let after = after.map(|lists| lists.map(|list| list.iter().map(|s| (*s).to_owned()).collect()));
    assert_eq!(result, after);
}

fn json_events(list: &[TuneEvent]) -> Json {
    let list = list.iter().map(|e| serde_json::from_str(&e.write(true)));
    Json::Array(list.collect::<Result<_, _>>().unwrap())
}

// ---- the recorded cases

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
    let mut asked = finding(FindingKind::Url, "t", number(&case["count"]), vec![1]);
    asked.severity = case["severity"].as_str().unwrap().to_owned();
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

fn case_recommendation(case: &Json) -> Json {
    let policy: Option<Json> = case
        .get("policy")
        .map(|text| serde_json::from_str(text.as_str().unwrap()).unwrap());
    let entry = policy
        .as_ref()
        .map(|policy| &policy["waap"]["WAAP"]["WebApplicationSecurity"][0]);
    let level = number(&case["level"]);
    let mode = case["mode"].as_str().unwrap();
    // The policy is only asked if there is no mode yet.
    let practice = match entry {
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

/// What a decision writes, with the files as the service in Go names them.
fn case_decide(case: &Json) -> Json {
    let files = case["files"].as_object().unwrap();
    let (attributes_name, attributes) = files
        .iter()
        .find(|(name, _)| name.ends_with("/attributes.data"))
        .unwrap();
    let mut attributes: Json = serde_json::from_str(attributes.as_str().unwrap()).unwrap();
    let read = |list: &Json| -> Vec<TuneEvent> {
        let list = list.as_array().map(Vec::as_slice).unwrap_or_default();
        list.iter().map(|e| TuneEvent::read(e).unwrap()).collect()
    };
    let decisions = files
        .iter()
        .find(|(name, _)| name.ends_with("/decisions.data.plain"));
    let for_agent = decisions.map_or(Vec::new(), |(_, text)| {
        read(&serde_json::from_str::<Json>(text.as_str().unwrap()).unwrap()["decisions"])
    });
    let lists = Lists {
        for_agent,
        open: read(&attributes["tuningEvents"]),
        decided: read(&attributes["tuningEventsDecided"]),
    };
    let mut written = json!({});
    if let Some(lists) = decide(&read(&case["request"]), lists) {
        let asset = case["asset"].as_str().unwrap().replace("//", "/");
        let name = format!("T/{asset}/tuning/decisions.data");
        let decisions = json!({"decisions": json_events(&lists.for_agent)});
        written[format!("{name}.plain")] = decisions.clone();
        written[name] = decisions;
        attributes["tuningEvents"] = json_events(&lists.open);
        attributes["tuningEventsDecided"] = json_events(&lists.decided);
        written[attributes_name] = attributes;
    }
    json!({"error": "", "written": written})
}

/// Gives our answer for a case.
type Answer = fn(&Json) -> Json;

fn recorded_cases_are_equal() {
    let mut counts = BTreeMap::new();
    let (mut left, mut unexplained) = (0, Vec::new());
    assert_eq!(CASES.lines().count(), ANSWERS.lines().count());
    for (case, answer) in CASES.lines().zip(ANSWERS.lines()) {
        let case: Json = serde_json::from_str(case).unwrap();
        let answer: Json = serde_json::from_str(answer).unwrap();
        assert_eq!(case["id"], answer["id"]);
        let functions: [(&str, Answer); 7] = [
            ("collapse", case_collapse),
            ("enough", case_enough),
            ("level", case_level),
            ("trusted", |case| json!(trusted(case))),
            ("tooltip", case_tooltip),
            ("recommendation", case_recommendation),
            ("decide", case_decide),
        ];
        let mut found = functions
            .iter()
            .filter(|(kind, _)| case.get(kind).is_some());
        // Case 101 is about a missing file.
        let Some((kind, call)) = found.next().filter(|_| case["id"] != 101) else {
            left += 1;
            continue;
        };
        let ours = call(&case[kind]);
        *counts.entry(*kind).or_insert(0) += 1;
        let answers = answer["answers"].as_array().unwrap();
        if !answers.iter().any(|a| a["value"] == ours) {
            unexplained.push(format!("{}: {ours}", case["id"]));
        }
    }
    assert_eq!(unexplained, Vec::<String>::new());
    let wanted = [
        ("collapse", 7),
        ("decide", 8),
        ("enough", 7),
        ("level", 40),
        ("recommendation", 19),
        ("tooltip", 11),
        ("trusted", 9),
    ];
    assert_eq!(counts, BTreeMap::from(wanted));
    assert_eq!(counts.values().sum::<i32>(), 101);
    // `show`, `run` and case 101 need the files, so they are part of task 15.
    assert_eq!(left, 24);
}

fn tables_of_the_text_are_equal() {
    // Part 1
    let example = TEXT.split("```json\n").nth(1).unwrap();
    let row = one(example.split("```").next().unwrap());
    for (column, wanted) in [
        ("id", json!(7)),
        ("eventTime", json!("2026-12-25T10:00:00.000")),
        ("eventName", json!("Web Request")),
        ("eventSeverity", json!("High")),
        ("agentId", json!("agent-1")),
        ("assetId", json!("app.example.com")),
        ("logIndex", json!(12)),
        ("assetName", json!("app")),
        ("httpSourceId", json!("192.0.2.1")),
        ("matchedParameter", json!("q")),
    ] {
        assert_eq!(get(&row, column), wanted, "{column}");
    }
    let filled = row.values.iter().filter(|v| **v != Value::Null).count();
    assert_eq!(filled, 10);

    // Part 5
    for cells in table("### Enough events", "| Count | Severity") {
        let mut asked = finding(FindingKind::Url, "t", cells[0].parse().unwrap(), vec![1]);
        asked.severity.clone_from(&cells[1]);
        let counts = cells[2].split_once(", ").map(|(high, critical)| {
            let (high, critical) = (high.parse().unwrap(), critical.parse().unwrap());
            SeverityCounts {
                total: 1000,
                high,
                critical,
            }
        });
        let result = enough(&asked, counts.as_ref(), &Criteria::DEFAULT);
        assert_eq!(result, cells[3] == "yes", "{cells:?}");
    }

    // Part 6
    let names = table("## 6 Level", "| Level | Name");
    assert_eq!(names.len(), 7);
    for cells in names {
        assert_eq!(level_name(cells[0].parse().unwrap()), cells[1]);
    }
    let levels = table("### Examples", "| Level | Hours");
    assert_eq!(levels.len(), 37);
    for cells in levels {
        let n = |at: usize| cells[at].parse::<i64>().unwrap();
        let step = next_level(&LevelInput {
            level: n(0),
            hours: cells[1].parse().unwrap(),
            requests: n(2),
            previous: n(3),
            web_requests_7d: n(4),
            learn_ratio: cells[5].parse().unwrap(),
            critical_suggestions: n(6) as u64,
            suggestions: n(7) as u64,
            decisions: n(8) as u64,
            trusted: n(9),
            trusted_wanted: n(10),
        });
        assert_eq!((step.level, step.previous), (n(11), n(12)), "{cells:?}");
    }
    assert_eq!(learn_ratio(2, 3), 0.5);
    assert_eq!(learn_ratio(0, 0), 0.0);
    for cells in table("### Trusted sources", "| Value | Counts") {
        let count = trusted_sources([cells[0].as_str()].into_iter());
        assert_eq!(count, cells[1].parse::<i64>().unwrap(), "{cells:?}");
    }

    // Part 7
    for cells in table("### Tooltip of the level", "| Level | Hours") {
        let n = |at: usize| cells[at].parse::<i64>().unwrap();
        let hours = cells[1].parse().unwrap();
        let text = level_tooltip(n(0), hours, n(2), n(3), n(4), n(5));
        assert_eq!(text, cells[6]);
    }
}

#[test]
fn every_example_of_the_text_is_equal() {
    tables_of_the_text_are_equal();
    recorded_cases_are_equal();
}

// ---- events

#[test]
fn the_columns_are_those_of_the_table() {
    assert_eq!(columns().len(), 157);
    let names: BTreeSet<_> = columns().iter().map(|c| c.name.to_lowercase()).collect();
    assert_eq!(names.len(), 157);
}

#[test]
fn zero_and_empty_become_null() {
    let log = r#"{"log":{"eventName":"","eventLevel":null,"eventData":{"logIndex":0,"reservedNgenA":0,"assetName":""}}}"#;
    let row = one(log);
    assert_eq!(row.values.len(), 157);
    assert!(row.values.iter().all(|value| *value == Value::Null));
    let lists = r#"{"log":{"eventTags":[],"eventSource":{"exceptionIdList":[]}},
        "agentLog":{"eventTags":["a"],"eventSource":{"exceptionIdList":["a"]}}}"#;
    stored(lists, "eventTags", json!([]));
    stored(lists, "exceptionIdList", json!([]));
    let null = r#"{"log":{"eventTags":null},"agentLog":{"eventTags":["a"]}}"#;
    stored(null, "eventTags", json!(["a"]));
    stored(r#"{"id":0,"log":{"id":0}}"#, "id", json!(null));
}

#[test]
fn the_source_goes_before_the_data() {
    let both = r#"{"log":{"eventData":{"assetId":"b"},"eventSource":{"assetId":"a"}}}"#;
    stored(both, "assetId", json!("a"));
    // For each column the places in the order of the text, taken away one after the other.
    let order = [
        ("log", ""),
        ("log", "eventSource"),
        ("log", "eventData"),
        ("agentLog", ""),
        ("agentLog", "eventSource"),
        ("agentLog", "eventData"),
    ];
    let mut by_column: BTreeMap<&str, Vec<[&str; 3]>> = BTreeMap::new();
    for line in FIELDS.lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        if cells[3] != "-" && cells[0] != "." {
            let place = cells[0].trim_start_matches("log").trim_start_matches('.');
            let field = [place, cells[1], cells[2]];
            by_column.entry(cells[3]).or_default().push(field);
        }
    }
    let mut with_two_places = 0;
    for (column, fields) in &by_column {
        let mut candidates = Vec::new();
        for (log, inner) in order {
            for [place, name, kind] in fields {
                if *place == inner {
                    candidates.push((log, inner, *name, *kind));
                }
            }
        }
        with_two_places += usize::from(candidates.len() > 2);
        for first in 0..candidates.len() {
            let mut body = json!({"log": {}});
            let mut wanted = Json::Null;
            for (at, (log, inner, name, kind)) in candidates.iter().enumerate().skip(first) {
                let value = match *kind {
                    "text" => json!(format!("value {at}")),
                    "number" => json!(at + 1),
                    _ => json!([format!("value {at}")]),
                };
                if at == first {
                    wanted = value.clone();
                }
                if inner.is_empty() {
                    body[log][name] = value;
                } else {
                    body[log][inner][name] = value;
                }
            }
            stored(&body.to_string(), column, wanted);
        }
    }
    assert_eq!(with_two_places, 14);
    let ids = r#"{"id":7,"log":{"id":8},"agentLog":{"id":9}}"#;
    stored(ids, "id", json!(7));
    stored(r#"{"id":0,"log":{"id":8}}"#, "id", json!(8));
    stored(r#"{"log":{"id":0},"agentLog":{"id":9}}"#, "id", json!(9));
}

#[test]
fn the_time_of_the_partition_is_only_the_one_of_log() {
    let both = r#"{"log":{"eventTime":"a"},"agentLog":{"eventTime":"b"}}"#;
    assert_eq!(one(both).partition_time.as_deref(), Some("a"));
    let other = one(r#"{"log":{},"agentLog":{"eventTime":"b"}}"#);
    assert_eq!(other.partition_time.as_deref(), Some(""));
    assert_eq!(get(&other, "eventTime"), json!("b"));
    let without = one(r#"{"agentLog":{"eventTime":"b"}}"#);
    assert_eq!(without.partition_time, None);
}

#[test]
fn names_of_fields_ignore_case_in_events() {
    stored(r#"{"LOG":{"EVENTNAME":"a"}}"#, "eventName", json!("a"));
    let folded = "{\"log\":{\"event\u{17f}ource\":{\"a\u{17f}\u{17f}etId\":\"a\",\"\u{212a}8sClusterId\":\"k\"}}}";
    stored(folded, "assetId", json!("a"));
    stored(folded, "k8sClusterId", json!("k"));
    let escaped = r#"{"\u006cog":{"event\u017fource":{"\u0061gentId":"a"}}}"#;
    stored(escaped, "agentId", json!("a"));
    // The name of the text, `MgmtID`, belongs to no event, so it is an unknown one.
    stored(
        r#"{"log":{"MgmtID":1,"eventName":"a"}}"#,
        "eventName",
        json!("a"),
    );
    assert_eq!(error(r#"{"log":{},"correlationId":1}"#, Form::One), None);
    let known = error(r#"{"log":{},"Correlation-ID":1}"#, Form::One);
    assert_eq!(known, Some(EventError::Wrong));
    // A name that only begins like a known one, or is longer than all of them.
    let long = format!(
        r#"{{"log":{{"{}":1,"eventNam":2,"eventName\u0000":3}}}}"#,
        "a".repeat(500)
    );
    assert_eq!(error(long, Form::One), None);
    let package = r#"{"LOGS":[{"log":{"eventName":"a"}}]}"#;
    assert_eq!(read(package, Form::Many).ok().unwrap().len(), 1);
}

#[test]
fn a_number_can_have_64_bits() {
    let body = |n: &str| format!(r#"{{"log":{{"eventData":{{"reservedNgenA":{n}}}}}}}"#);
    for n in [2_147_483_648, i64::MAX, i64::MIN, -1] {
        stored(&body(&n.to_string()), "reservedNgenA", json!(n));
    }
    stored(&body("-0"), "reservedNgenA", json!(null));
    for n in [
        "9223372036854775808",
        "-9223372036854775809",
        "1.0",
        "-0.0",
        "1e3",
        "\"1\"",
        "01",
        "+1",
        "-",
        "1.",
        ".5",
        "1e",
        "true",
    ] {
        assert_eq!(error(body(n), Form::One), Some(EventError::Wrong), "{n}");
    }
}

#[test]
fn a_wrong_kind_is_400_without_a_column_too() {
    let wrong = |kind: &str| -> &[&str] {
        match kind {
            "text" => &["1", "[]", "{}", "true", "[\"a\"]"],
            "number" => &["\"1\"", "\"\"", "[]", "{}", "false", "1.0", "1e3", "1e999"],
            "list" => &[
                "\"a\"",
                "1",
                "{}",
                "true",
                "[1]",
                "[[]]",
                "[{}]",
                "[\"a\",true]",
            ],
            "object" => &["\"a\"", "1", "[]", "true"],
            _ => &[],
        }
    };
    let right = |kind: &str| match kind {
        "text" => "\"a\"",
        "number" => "1",
        "list" => "[\"a\",null]",
        _ => "{}",
    };
    let mut fields = 0;
    for line in FIELDS.lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let (place, name, kind) = (cells[0], cells[1], cells[2]);
        fields += 1;
        let places: &[&str] = if place == "." {
            &[""]
        } else {
            &["log", "agentLog"]
        };
        for log in places {
            let body = |value: &str| {
                let mut object = format!("{{\"{name}\":{value}}}");
                if let Some(inner) = place.strip_prefix("log.") {
                    object = format!("{{\"{inner}\":{object}}}");
                }
                if log.is_empty() {
                    let member = object.trim_start_matches('{');
                    format!("{{\"log\":{{}},\"agentLog\":{{}},{member}")
                } else {
                    format!("{{\"{log}\":{object}}}")
                }
            };
            for value in wrong(kind) {
                let error = error(body(value), Form::One);
                assert_eq!(error, Some(EventError::Wrong), "{log} {line} {value}");
            }
            for value in ["null", right(kind)] {
                assert_eq!(error(body(value), Form::One), None, "{log} {line} {value}");
            }
        }
    }
    assert_eq!(fields, 332);
    let any = |value: &str| format!(r#"{{"log":{{"eventData":{{"eventObject":{value}}}}}}}"#);
    for value in ["1", "\"a\"", "true", "[1,{\"a\":[]}]", "1.5e3", "1e-999"] {
        assert_eq!(error(any(value), Form::One), None, "{value}");
    }
    // Like Go, which reads each number in it as a floating point number. In an unknown field it does not.
    for value in ["1e999", "{\"a\":[-1e999]}"] {
        assert_eq!(error(any(value), Form::One), Some(EventError::Wrong));
        let unknown = format!(r#"{{"log":{{}},"x":{value}}}"#);
        assert_eq!(error(unknown, Form::One), None);
    }
}

#[test]
fn a_wrong_kind_anywhere_in_a_package_gives_no_row() {
    let body = r#"{"logs":[{"log":{"eventName":"a"}},{"log":{"eventData":{"cpuAvgSample":"1"}}}]}"#;
    assert_eq!(error(body, Form::Many), Some(EventError::Wrong));
    for body in [
        "{}",
        r#"{"logs":null}"#,
        r#"{"logs":[]}"#,
        r#"{"logs":{}}"#,
        r#"{"logs":[1]}"#,
        "null",
        "[]",
        "1",
        "",
    ] {
        assert_eq!(error(body, Form::Many), Some(EventError::Wrong), "{body}");
        assert_eq!(error(body, Form::One), Some(EventError::Wrong), "{body}");
    }
}

#[test]
fn only_one_json_value_is_an_event() {
    let good = r#"{"log":{"x":[1,{"a":"\"\\\/\b\f\n\r\t\u00e4"},true,false,null,-0.5E+2]}}"#;
    assert_eq!(error(good, Form::One), None);
    assert_eq!(error(format!(" \t\r\n{good} \t\r\n"), Form::One), None);
    for cut in 0..good.len() {
        let result = error(&good.as_bytes()[..cut], Form::One);
        assert_eq!(result, Some(EventError::Wrong), "{cut}");
    }
    for body in [
        r#"{"log":{}} x"#,
        r#"{"log":{}}{}"#,
        "\u{feff}{\"log\":{}}",
        r#"{"log":{},}"#,
        r#"{"log":{"x":[1,]}}"#,
        r#"{"log":{"x":[,1]}}"#,
        r#"{"log":{"x":[1}}}"#,
        r#"{"log":{"x":{"a"}}}"#,
        r#"{"log":{"x":{"a":1]}}"#,
        r#"{"log":{"x":{1:1}}}"#,
        r#"{"log":{"x":"\x"}}"#,
        r#"{"log":{"x":"\u12g4"}}"#,
        "{\"log\":{\"x\":\"\n\"}}",
        "{\"log\":{\"eventName\":\"\u{1}\"}}",
        r#"{"log":{"x":nul}}"#,
        r#"{"log":{"x":trueish}}"#,
        r#"{"log":{"x":01}}"#,
        r#"{"log":{} "id":1}"#,
        r#"{'log':{}}"#,
    ] {
        assert_eq!(error(body, Form::One), Some(EventError::Wrong), "{body}");
    }
}

#[test]
fn what_is_no_text_is_replaced() {
    for (text, wanted) in [
        (&b"\xff"[..], "\u{fffd}"),
        (b"\xed\xa0\x80", "\u{fffd}\u{fffd}\u{fffd}"),
        (b"\xe2\x82A", "\u{fffd}\u{fffd}A"),
        (b"\xf0\x9f\x98", "\u{fffd}\u{fffd}\u{fffd}"),
        (b"\\ud800", "\u{fffd}"),
        (b"\\ud800A", "\u{fffd}A"),
        (b"\\ud800\\ud83d\\ude00", "\u{fffd}\u{1f600}"),
        (b"\\ude00\\ud83d", "\u{fffd}\u{fffd}"),
        (b"\\ud800\\u0041", "\u{fffd}A"),
        (
            b"a\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00E4",
            "a\"\\/\u{8}\u{c}\n\r\t\u{e4}",
        ),
        ("\u{e4}\u{1f600}".as_bytes(), "\u{e4}\u{1f600}"),
    ] {
        let body = [&b"{\"log\":{\"eventName\":\""[..], text, b"\"}}"].concat();
        assert_eq!(get(&one(body), "eventName"), json!(wanted));
    }
}

#[test]
fn a_name_that_occurs_twice_follows_the_rules_of_files() {
    let log = |members: &str| format!("{{\"log\":{{{members}}}}}");
    for (members, column, wanted) in [
        (
            r#""eventName":"a","EventName":"b""#,
            "eventName",
            json!("b"),
        ),
        (
            r#""eventName":"a","eventName":null"#,
            "eventName",
            json!("a"),
        ),
        (
            r#""eventName":"a","eventName":"""#,
            "eventName",
            json!(null),
        ),
        (
            r#""eventFrequency":1,"eventFrequency":null"#,
            "eventFrequency",
            json!(null),
        ),
        (r#""id":1,"id":null"#, "id", json!(1)),
        (
            r#""eventTags":["1","2"],"eventTags":["3"]"#,
            "eventTags",
            json!(["3"]),
        ),
        (
            r#""eventTags":["1","2"],"eventTags":[null,"3"]"#,
            "eventTags",
            json!(["1", "3"]),
        ),
        (
            r#""eventTags":["1","2","3"],"eventTags":["4"],"eventTags":[null,null,null]"#,
            "eventTags",
            json!(["4", "2", "3"]),
        ),
        (
            r#""eventTags":["1"],"eventTags":[],"eventTags":[null]"#,
            "eventTags",
            json!([""]),
        ),
        (
            r#""eventTags":["1"],"eventTags":null,"eventTags":[null]"#,
            "eventTags",
            json!([""]),
        ),
        (
            r#""eventTags":["1"],"eventTags":null"#,
            "eventTags",
            json!(null),
        ),
        (
            r#""eventData":{"assetName":"a","logIndex":1},"eventData":null,"eventData":{"logIndex":2}"#,
            "assetName",
            json!("a"),
        ),
    ] {
        stored(&log(members), column, wanted);
    }
    let merged = r#"{"id":1,"log":{"eventName":"a"},"log":{"eventLevel":"b"},"id":null}"#;
    stored(merged, "eventName", json!("a"));
    stored(merged, "eventLevel", json!("b"));
    stored(merged, "id", json!(1));
    let anew = r#"{"log":{"eventName":"a"},"log":null,"log":{"eventLevel":"b"}}"#;
    stored(anew, "eventName", json!(null));
    stored(anew, "eventLevel", json!("b"));

    // The places of `logs`: number of rows, and the name in each.
    let package = |members: &str| -> Vec<Json> {
        let rows = read(format!("{{{members}}}"), Form::Many).ok().unwrap();
        rows.iter().map(|row| get(row, "eventName")).collect()
    };
    let two = r#""logs":[{"log":{"eventName":"a"}},{"log":{"eventName":"b"}}]"#;
    let shorter = format!(r#"{two},"Logs":[{{"log":{{"eventName":"c"}}}}]"#);
    assert_eq!(package(&shorter), [json!("c")]);
    let longer = format!(r#"{shorter},"logs":[{{"id":1}},null]"#);
    assert_eq!(package(&longer), [json!("c"), json!("b")]);
    let anew = format!(r#"{two},"logs":null,"logs":[{{"log":{{}}}}]"#);
    assert_eq!(package(&anew), [json!(null)]);
    let forgotten = format!(r#"{{{two},"logs":[],"logs":[null]}}"#);
    assert_eq!(error(forgotten, Form::Many), Some(EventError::Wrong));
}

#[test]
fn the_second_log_fills_what_is_missing() {
    stored(r#"{"agentLog":{"eventName":"a"}}"#, "eventName", json!("a"));
    let agent = r#""agentLog":{"eventName":"a","eventData":{"reservedNgenA":5}}"#;
    for log in [
        "{}",
        r#"{"eventName":null,"eventData":{"reservedNgenA":null}}"#,
        r#"{"eventName":"","eventData":{"reservedNgenA":0}}"#,
    ] {
        let body = format!(r#"{{"log":{log},{agent}}}"#);
        stored(&body, "eventName", json!("a"));
        stored(&body, "reservedNgenA", json!(5));
    }
    let own = format!(r#"{{{agent},"log":{{"eventName":"b","eventData":{{"reservedNgenA":1}}}}}}"#);
    stored(&own, "eventName", json!("b"));
    stored(&own, "reservedNgenA", json!(1));
}

#[test]
fn an_event_without_a_log_is_400() {
    for event in [
        r#"{"id":1}"#,
        r#"{"log":null}"#,
        r#"{"log":null,"agentLog":null}"#,
        "null",
        "{}",
    ] {
        assert_eq!(error(event, Form::One), Some(EventError::Wrong), "{event}");
        let package = format!(r#"{{"logs":[{{"log":{{"eventName":"a"}}}},{event}]}}"#);
        assert_eq!(
            error(package, Form::Many),
            Some(EventError::Wrong),
            "{event}"
        );
    }
    assert_eq!(error(r#"{"log":{}}"#, Form::One), None);
    assert_eq!(
        error(r#"{"logs":[{"log":{}},{"agentLog":{}}]}"#, Form::Many),
        None
    );
}

#[test]
fn one_slash_at_the_end_is_removed() {
    let ids = |log: &str, source: &str, data: &str| {
        json!({log: {"eventSource": {"assetId": source}, "eventData": {"assetId": data}}})
            .to_string()
    };
    for (log, source, data, wanted) in [
        ("log", "a", "b", "a"),
        ("log", "", "b/", "b"),
        ("log", "/", "b", "b"),
        ("log", "", "a//", "a/"),
        ("log", "a/", "", "a"),
        ("log", "a//", "", "a/"),
        ("agentLog", "", "a/", "a/"),
        ("agentLog", "a/", "", "a/"),
        ("agentLog", "/", "b", "/"),
    ] {
        stored(&ids(log, source, data), "assetId", json!(wanted));
    }
    stored(&ids("log", "/", "/"), "assetId", json!(null));
    let name = r#"{"log":{"eventSource":{"assetName":"a/"}}}"#;
    stored(name, "assetName", json!("a/"));
}

#[test]
fn a_package_has_at_most_1000_events() {
    let package =
        |count: usize| format!("{{\"logs\":[{}]}}", vec![r#"{"log":{}}"#; count].join(","));
    assert_eq!(read(package(1000), Form::Many).ok().unwrap().len(), 1000);
    assert_eq!(error(package(1001), Form::Many), Some(EventError::Limit));

    let mib = 1 << 20;
    let named = |field: &str, text: &str| {
        format!(
            r#"{{"log":{{"eventSource":{{"exceptionIdList":["a"]}},"eventData":{{"{field}":"{text}"}}}}}}"#
        )
    };
    for field in ["matchedSample", "eventMessage"] {
        assert_eq!(error(named(field, &"a".repeat(mib)), Form::One), None);
        let over = error(named(field, &"a".repeat(mib + 1)), Form::One);
        assert_eq!(over, Some(EventError::Limit), "{field}");
    }
    // The length counts after decoding, and what is not read has no such limit.
    assert_eq!(
        error(named("matchedSample", &r"\n".repeat(mib)), Form::One),
        None
    );
    let over = error(
        named("matchedSample", &r"\u00e4".repeat(mib / 2 + 1)),
        Form::One,
    );
    assert_eq!(over, Some(EventError::Limit));
    assert_eq!(
        error(named("unknown", &"a".repeat(mib + 1)), Form::One),
        None
    );
    let list = |length| format!(r#"{{"log":{{"eventTags":["{}"]}}}}"#, "a".repeat(length));
    assert_eq!(error(list(mib), Form::One), None);
    assert_eq!(error(list(mib + 1), Form::One), Some(EventError::Limit));
}

#[test]
fn a_list_has_at_most_10000_elements() {
    let body = |place: &str, tags: usize, ids: usize| {
        let list = |count: usize| vec!["null"; count].join(",");
        let (tags, ids) = (list(tags), list(ids));
        format!(
            r#"{{"{place}":{{"eventTags":[{tags}],"eventSource":{{"exceptionIdList":[{ids}]}}}}}}"#
        )
    };
    for place in ["log", "agentLog"] {
        // each list counts for itself
        assert_eq!(error(body(place, 10_000, 10_000), Form::One), None);
        for (tags, ids) in [(10_001, 0), (0, 10_001)] {
            let over = error(body(place, tags, ids), Form::One);
            assert_eq!(over, Some(EventError::Limit), "{place} {tags} {ids}");
        }
    }
    let unknown = format!(r#"{{"log":{{}},"x":[{}]}}"#, vec!["1"; 10_001].join(","));
    assert_eq!(error(unknown, Form::One), None);
}

#[test]
fn ten_thousand_open_arrays_are_read() {
    // The object around it is open too.
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let body = |count: usize| {
            let (open, close) = (open.repeat(count - 1), close.repeat(count - 1));
            format!(r#"{{"log":{{}},"x":{open}{}{close}}}"#, 1)
        };
        assert_eq!(error(body(10_000), Form::One), None);
        assert_eq!(error(body(10_001), Form::One), Some(EventError::Wrong));
    }
    // What was closed does not count any more.
    let many = format!(r#"{{"log":{{}},"x":[{}1]}}"#, "[[]],".repeat(20_000));
    assert_eq!(error(many, Form::One), None);
    let place = |count: usize| {
        let (open, close) = ("[".repeat(count - 3), "]".repeat(count - 3));
        format!(r#"{{"log":{{"eventData":{{"eventObject":{open}{close}}}}}}}"#)
    };
    assert_eq!(error(place(10_000), Form::One), None);
    assert_eq!(error(place(10_001), Form::One), Some(EventError::Wrong));
}

// ---- suggestions

#[test]
fn contained_findings_go_first() {
    use FindingKind::{ParameterName, Source, Url};
    let to = |last: i64| (1..=last).collect::<Vec<_>>();
    let and = |last: i64, from: i64, end: i64| (1..=last).chain(from..=end).collect::<Vec<_>>();
    let kinds = |list: Vec<Finding>| -> Vec<&str> {
        collapse(list).iter().map(|f| f.kind.name()).collect()
    };
    let url = |numbers: Vec<i64>| finding(Url, "u", numbers.len() as i64, numbers);
    let source = |numbers: Vec<i64>| finding(Source, "s", numbers.len() as i64, numbers);
    let parameter = |numbers: Vec<i64>| finding(ParameterName, "p", numbers.len() as i64, numbers);
    assert_eq!(kinds(vec![url(to(3)), parameter(to(3))]), ["parameterName"]);
    assert_eq!(kinds(vec![parameter(to(3))]), ["parameterName"]);
    let nine = vec![source(to(9)), url(and(8, 21, 32))];
    assert_eq!(kinds(nine), ["source", "url"]);
    assert_eq!(kinds(vec![source(to(10)), url(and(9, 21, 31))]), ["url"]);
    let eleven = vec![source(to(11)), url(and(9, 21, 31))];
    assert_eq!(kinds(eleven), ["source", "url"]);
    assert_eq!(kinds(vec![source(to(20)), url(and(18, 21, 32))]), ["url"]);
    assert_eq!(kinds(vec![finding(Url, "u", 5, Vec::new())]), [""; 0]);
    assert_eq!(kinds(Vec::new()), [""; 0]);
    // One that was dropped does not contain another one any more.
    let chain = vec![url(vec![1, 2]), source(vec![1, 2]), parameter(vec![1, 2])];
    assert_eq!(kinds(chain), ["parameterName"]);
}

#[test]
fn equal_counts_have_a_written_order() {
    use FindingKind::{ParameterName, ParameterValue, Source, Url};
    let make = |kind, title: &str, severity: &str, number| {
        let mut made = finding(kind, title, 7, vec![number]);
        made.severity = severity.to_owned();
        made
    };
    let mut list = vec![
        finding(ParameterName, "z", 6, vec![1]),
        make(ParameterValue, "b", "Critical", 2),
        make(ParameterValue, "a", "High", 3),
        make(Url, "Z", "High", 4),
        make(Url, "a", "High", 5),
        make(Url, "\u{e4}", "High", 6),
        make(Source, "a", "High", 7),
        make(ParameterName, "a", "High", 8),
    ];
    let wanted = [
        "parameterName z High",
        "parameterValue b Critical",
        "parameterValue a High",
        "url Z High",
        "url a High",
        "url \u{e4} High",
        "source a High",
        "parameterName a High",
    ];
    for _ in 0..list.len() {
        list.rotate_left(1);
        assert_eq!(left(list.clone()), wanted);
        assert_eq!(left(list.iter().rev().cloned().collect()), wanted);
    }
    // Which of two stays also has one answer.
    let same = |title| finding(ParameterName, title, 3, vec![1, 2, 3]);
    assert_eq!(left(vec![same("a"), same("b")]), ["parameterName b High"]);
    assert_eq!(left(vec![same("b"), same("a")]), ["parameterName b High"]);
    // Q1 and Q2 can give the same URL, with other numbers.
    let twice = |numbers: Vec<i64>| finding(Url, "a", 2, numbers);
    let ids = |list| -> Vec<Vec<i64>> { collapse(list).into_iter().map(|f| f.log_ids).collect() };
    let there = ids(vec![
        twice(vec![1, 2]),
        twice(vec![1, 3]),
        twice(vec![2, 3]),
    ]);
    let back = ids(vec![
        twice(vec![2, 3]),
        twice(vec![1, 3]),
        twice(vec![1, 2]),
    ]);
    assert_eq!(there, back);
}

#[test]
fn fifty_events_or_a_tenth_are_enough() {
    let ask = |count, severity: &str, counts: Option<(i64, i64)>| {
        let mut asked = finding(FindingKind::Source, "s", count, vec![1]);
        asked.severity = severity.to_owned();
        let counts = counts.map(|(high, critical)| SeverityCounts {
            total: 1000,
            high,
            critical,
        });
        enough(&asked, counts.as_ref(), &Criteria::DEFAULT)
    };
    assert!(ask(50, "High", None));
    assert!(!ask(49, "High", None));
    assert!(!ask(49, "Critical", None));
    assert!(ask(50, "High", Some((i64::MAX, i64::MAX))));
    assert!(ask(49, "High", Some((490, 0))));
    assert!(!ask(49, "High", Some((491, 0))));
    assert!(ask(5, "Critical", Some((900, 50))));
    assert!(!ask(5, "High", Some((900, 50))));
    assert!(ask(3, "High", Some((0, 0))));
    let other = Criteria {
        min_events: 5,
        min_ratio: 50.0,
    };
    let four = finding(FindingKind::Url, "u", 4, vec![1]);
    let counts = |high| SeverityCounts {
        total: 0,
        high,
        critical: 0,
    };
    assert!(enough(&four, Some(&counts(8)), &other));
    assert!(!enough(&four, Some(&counts(9)), &other));
    assert!(!enough(&four, None, &other));
}

#[test]
fn attack_types_are_split_and_sorted() {
    let types =
        |list: &[&str]| attack_types(&list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    let two = types(&[
        "SQL Injection, General",
        "Cross Site Scripting, SQL Injection",
    ]);
    assert_eq!(two, ["Cross Site Scripting", "SQL Injection"]);
    assert_eq!(types(&["General"]), ["uncategorized indication"]);
    assert_eq!(types(&[]), ["uncategorized indication"]);
    assert_eq!(types(&["b,a", "general", "Z"]), ["Z", "b,a", "general"]);
}

#[test]
fn a_finding_becomes_the_event_of_the_text() {
    let mut found = finding(FindingKind::ParameterName, "q", 60, vec![1, 2]);
    found.sources = 5;
    found.urls = 4;
    found.attack_types = vec!["SQL Injection".to_owned()];
    found.asset_name = "app".to_owned();
    let id = "0b5e1f8e-e1a4-11f0-8000-0242ac110002".to_owned();
    let example = TEXT.split("### The event\n").nth(1).unwrap();
    let example = example.split("```json\n").nth(1).unwrap();
    let example = example.split("```").next().unwrap();
    let query = log_query(FindingKind::ParameterName, "q", "high", "app");
    let query = json!(query).to_string();
    let wanted = example.replace("\n ", "").replace('\n', "");
    let wanted = wanted.replace("\"select ...\"", &query);
    assert_eq!(suggestion(&found, id.clone()).write(false), wanted);
    let metrics = |kind| {
        let mut found = found.clone();
        found.kind = kind;
        let event: Json =
            serde_json::from_str(&suggestion(&found, id.clone()).write(true)).unwrap();
        assert_eq!(event["eventType"], kind.name());
        let list = event["metrics"].as_array().unwrap().iter();
        list.map(|m| format!("{} {}", m["metric"].as_str().unwrap(), m["count"]))
            .collect::<Vec<_>>()
    };
    assert_eq!(metrics(FindingKind::Url), ["events 60", "sources 5"]);
    assert_eq!(metrics(FindingKind::Source), ["events 60", "urls 4"]);
    let all = ["events 60", "sources 5", "urls 4"];
    assert_eq!(metrics(FindingKind::ParameterName), all);
    assert_eq!(metrics(FindingKind::ParameterValue), all);
}

// ---- level

const NOTHING: LevelInput = LevelInput {
    level: 0,
    hours: 0.0,
    requests: 0,
    previous: 0,
    web_requests_7d: 0,
    learn_ratio: 0.0,
    critical_suggestions: 0,
    suggestions: 0,
    decisions: 0,
    trusted: 0,
    trusted_wanted: 0,
};

fn stays(now: &LevelInput) -> bool {
    let step = next_level(now);
    assert!(!step.recovered);
    if step.level == now.level {
        assert_eq!(step.previous, now.previous);
        return true;
    }
    assert_eq!((step.level, step.previous), (now.level + 1, now.requests));
    false
}

#[test]
fn each_level_at_its_thresholds() {
    // Many suggestions, no trust and no ratio, unless a condition needs them.
    let base = LevelInput {
        critical_suggestions: 9,
        suggestions: 9,
        previous: 1,
        ..NOTHING
    };
    let at = |level, hours, requests| LevelInput {
        level,
        hours,
        requests,
        ..base
    };
    assert!(stays(&at(0, 0.0, 0)));
    assert!(!stays(&at(0, 0.0, 1)));
    let graduate = |hours, critical_suggestions, decisions| LevelInput {
        critical_suggestions,
        decisions,
        trusted: 5,
        trusted_wanted: 3,
        ..at(4, hours, 1_000_000)
    };
    let master = |hours, suggestions, learn_ratio| LevelInput {
        suggestions,
        learn_ratio,
        trusted: 8,
        trusted_wanted: 3,
        ..at(5, hours, 10_000_000)
    };
    let with_ratio = |now: LevelInput, learn_ratio| LevelInput { learn_ratio, ..now };
    let conditions = [
        at(1, 6.0, 1000),
        at(2, 24.0, 10_000),
        with_ratio(at(2, 18.0, 25_000), 0.1),
        at(3, 72.0, 50_000),
        with_ratio(at(3, 48.0, 50_000), 0.3),
        graduate(168.0, 9, 0),
        graduate(120.0, 1, 0),
        graduate(72.0, 1, 1),
        master(216.0, 9, 0.0),
        master(168.0, 1, 0.0),
        master(96.0, 1, 0.51),
    ];
    for now in &conditions {
        let name = format!("{} {} {}", now.level, now.hours, now.requests);
        assert!(!stays(now), "{name}");
        let hours = now.hours - 1.0;
        assert!(stays(&LevelInput { hours, ..*now }), "{name}, an hour");
        let requests = now.requests - 1;
        assert!(stays(&LevelInput { requests, ..*now }), "{name}, a request");
        if now.level >= 2 {
            let half = now.requests / 2;
            assert!(
                !stays(&LevelInput {
                    previous: half,
                    ..*now
                }),
                "{name}, half"
            );
            let previous = half + 1;
            assert!(stays(&LevelInput { previous, ..*now }), "{name}, twice");
        }
        if now.level >= 4 {
            let trusted = now.trusted - 1;
            assert!(stays(&LevelInput { trusted, ..*now }), "{name}, trusted");
        }
    }
    assert!(!stays(&LevelInput {
        previous: 1000,
        ..conditions[0]
    }));
    assert!(stays(&with_ratio(at(2, 18.0, 25_000), 0.09)));
    assert!(stays(&with_ratio(at(3, 48.0, 50_000), 0.29)));
    assert!(stays(&graduate(120.0, 2, 1)));
    assert!(stays(&graduate(72.0, 1, 0)));
    assert!(stays(&master(168.0, 2, 1.0)));
    assert!(stays(&master(96.0, 1, 0.5)));
    assert!(stays(&LevelInput {
        trusted: 99,
        ..at(6, 999.0, 99_000_000)
    }));
}

#[test]
fn hours_are_cut_for_a_step_but_not_for_recovery() {
    let now = LevelInput {
        level: 2,
        hours: 23.9,
        requests: 10_000,
        ..NOTHING
    };
    assert!(stays(&now));
    let now = LevelInput {
        hours: 6.1,
        requests: 1001,
        ..NOTHING
    };
    let wanted = Step {
        level: 2,
        previous: 1001,
        recovered: true,
    };
    assert_eq!(next_level(&now), wanted);
}

#[test]
fn recovery_jumps_only_from_level_zero() {
    let step = |level, hours, requests, trusted| {
        let step = next_level(&LevelInput {
            level,
            hours,
            requests,
            trusted,
            trusted_wanted: 1,
            ..NOTHING
        });
        (step.level, step.recovered)
    };
    assert_eq!(step(0, 6.0, 99_999, 99), (1, false));
    assert_eq!(step(0, 9999.0, 1000, 99), (1, false));
    assert_eq!(step(0, 6.01, 1001, 99), (2, true));
    assert_eq!(step(0, 23.9, 99_000_000, 99), (2, true));
    assert_eq!(step(0, 24.0, 9999, 99), (2, true));
    assert_eq!(step(0, 24.0, 10_000, 99), (3, true));
    assert_eq!(step(0, 71.9, 50_000, 99), (3, true));
    assert_eq!(step(0, 72.0, 49_999, 99), (3, true));
    assert_eq!(step(0, 72.0, 50_000, 99), (4, true));
    assert_eq!(step(0, 167.9, 1_000_000, 99), (4, true));
    assert_eq!(step(0, 168.0, 999_999, 99), (4, true));
    assert_eq!(step(0, 168.0, 1_000_000, 2), (4, true));
    assert_eq!(step(0, 168.0, 1_000_000, 3), (5, true));
    assert_eq!(step(0, 215.9, 10_000_000, 99), (5, true));
    assert_eq!(step(0, 216.0, 9_999_999, 99), (5, true));
    assert_eq!(step(0, 216.0, 10_000_000, 5), (5, true));
    assert_eq!(step(0, 216.0, 10_000_000, 6), (6, true));
    assert_eq!(step(1, 216.0, 10_000_000, 6), (2, false));
}

#[test]
fn recovery_to_graduate_and_master_keeps_the_web_requests() {
    for (hours, requests, level, previous) in [
        (7.0, 5000, 2, 5000),
        (24.0, 10_000, 3, 10_000),
        (72.0, 50_000, 4, 77),
        (168.0, 1_000_000, 5, 77),
        (216.0, 10_000_000, 6, 10_000_000),
    ] {
        let now = LevelInput {
            hours,
            requests,
            web_requests_7d: 77,
            trusted: 5,
            ..NOTHING
        };
        let wanted = Step {
            level,
            previous,
            recovered: true,
        };
        assert_eq!(next_level(&now), wanted);
    }
}

#[test]
fn numbers_of_one_level_outside_the_table_stay() {
    for (level, wanted, previous) in [
        (7, 7, 5),
        (-1, -1, 5),
        (-5, -1, 99_999_999),
        (i64::MAX, i64::MAX, 5),
        (i64::MIN, -1, 99_999_999),
    ] {
        let step = next_level(&LevelInput {
            level,
            hours: 999.0,
            requests: 99_999_999,
            previous: 5,
            trusted: 99,
            ..NOTHING
        });
        let wanted = Step {
            level: wanted,
            previous,
            recovered: false,
        };
        assert_eq!(step, wanted);
        assert_eq!(level_name(step.level), "");
        assert_eq!(level_tooltip(step.level, 1.0, 1, 1, 1, 1), "");
        let known = Practice::Known {
            mode: "Prevent",
            level: "",
        };
        let Recommendation {
            number,
            name,
            tooltip,
        } = recommendation(step.level, &Missing::default(), 1, 1, &known);
        assert_eq!((number, name, tooltip.as_str()), (-1, "", ""));
    }
    // Above 6 the rule for a missing policy goes first.
    let above = recommendation(7, &Missing::default(), 0, 0, &Practice::Missing);
    assert_eq!((above.number, above.name), (-1, ""));
    assert!(above.tooltip.starts_with("Well done!"));
    let below = recommendation(-1, &Missing::default(), 0, 0, &Practice::Missing);
    assert_eq!(below.tooltip, "");
}

#[test]
fn huge_counts_do_not_wrap() {
    let now = LevelInput {
        level: 2,
        hours: 9999.0,
        requests: i64::MAX - 1,
        previous: i64::MAX,
        ..NOTHING
    };
    assert!(stays(&now));
    let now = LevelInput {
        level: 4,
        hours: f64::INFINITY,
        requests: i64::MAX,
        trusted: i64::MAX - 1,
        trusted_wanted: i64::MAX,
        ..NOTHING
    };
    assert!(stays(&now));
    let recovered = next_level(&LevelInput { level: 0, ..now });
    assert_eq!(recovered.level, 4);
    assert_eq!(
        trusted_sources(["192.0.2.0/0"; 2].into_iter()),
        8_589_934_592
    );
    let text = level_tooltip(4, f64::INFINITY, 0, i64::MAX, i64::MIN, i64::MAX);
    let most = i64::MAX;
    let wanted = format!(
        "To become a master, at least {most} additional HTTP requests and configuration of at least {most} additional trusted sources are required"
    );
    assert_eq!(text, wanted);
}

#[test]
fn the_first_address_in_a_text_counts() {
    let count = |text: &str| trusted_sources([text].into_iter());
    for (text, wanted) in [
        ("192.0.2.0/32", 1),
        ("192.0.2.0/31", 2),
        ("192.0.2.0/024", 256),
        ("192.0.2.0/", 1),
        ("192.0.2.0/x24", 1),
        ("192.0.2.0/24.5", 256),
        ("192.0.2.0.0/24", 1),
        ("192.0..2.0.0.1/30", 4),
        ("1.2.3 192.0.2.0/24", 256),
        ("a192.0.2.0/24b", 256),
        ("192.0.2.1 192.0.2.0/24", 1),
        ("192.0.2.0/99999999999999999999", 0),
        ("999.999.999.999", 1),
        ("* 192.0.2.0/24", 256),
        ("192.0.2", 1),
        ("192.0.2.*", 5),
        ("", 1),
    ] {
        assert_eq!(count(text), wanted, "{text}");
    }
    assert_eq!(count(&"1".repeat(1 << 20)), 1);
    assert_eq!(count(&"1.".repeat(1 << 20)), 1);
    assert_eq!(trusted_sources(std::iter::empty()), 0);
}

// ---- texts

#[test]
fn the_log_query_is_equal_byte_by_byte() {
    let line = TEXT.split("```sql logquery\n").nth(1).unwrap();
    let line = line.split("\n```").next().unwrap();
    let query = |kind, title: &str, asset: &str| log_query(kind, title, "high", asset);
    let name = FindingKind::ParameterName;
    assert_eq!(query(name, "q", "app"), line);
    let end = |query: String| query.split_once(" and matched").unwrap().1.to_owned();
    assert_eq!(end(query(name, "it's", "app")), "parameter='it''s'");
    assert_eq!(
        end(query(name, r"it's \", "app")),
        r"parameter= E'it''s \\'"
    );
    let conditions = |query: String| query.split_once(" where ").unwrap().1.to_owned();
    let time = "eventtime::timestamp >= CURRENT_TIMESTAMP - interval '7 days'";
    for (kind, column) in [
        (FindingKind::Source, "httpsourceid"),
        (FindingKind::Url, "httpuripath"),
        (FindingKind::ParameterName, "matchedparameter"),
        (FindingKind::ParameterValue, "matchedsample"),
    ] {
        let wanted = format!("eventseverity='High' and {time} and {column}='t'");
        assert_eq!(conditions(query(kind, "t", "")), wanted);
    }
    let other = conditions(log_query(name, "", "very high", r"a\b"));
    let wanted = format!(
        r"eventseverity='Very High' and assetid= E'a\\b' and {time} and matchedparameter=''"
    );
    assert_eq!(other, wanted);
    // Outside of ASCII only white space ends a word.
    let words = conditions(log_query(name, "", "a\u{b7}b\u{a0}c-d_e", ""));
    assert!(words.starts_with("eventseverity='A\u{b7}b\u{a0}C-D_e' "));
    let mut select = String::new();
    for (column, title) in LOG_COLUMNS {
        write!(select, ", {column} as \"{title}\"").unwrap();
    }
    let wanted = line.split_once(" from appsec").unwrap().0;
    assert_eq!(select.replacen(", ", "select ", 1), wanted);
}

// ---- decisions

#[test]
fn every_example_of_a_decision_is_equal() {
    let q = "q high 1 benign";
    decided(
        [&[], &["q high 1", "q critical 2", "r high 3"], &[]],
        &[("1", "benign", "q"), ("2", "benign", "q")],
        Some([&[q], &["r high 3"], &[q]]),
    );
    let bad = "q high 1 malicious";
    decided(
        [&[q], &[], &[q]],
        &[("1", "malicious", "q")],
        Some([&[bad], &[], &[bad]]),
    );
    let both = &[q, "q critical 2 malicious"];
    decided(
        [both, &[], both],
        &[("1", "malicious", "q")],
        Some([&[bad], &[], &[bad]]),
    );
}

#[test]
fn taking_back_a_decision_restores_all_severities() {
    let open = &["q high 1", "r high 3", "q critical 2"];
    let after = &["r high 3", "q high 1", "q critical 2"];
    decided(
        [&[], open, &[]],
        &[("1", "undecided", "q")],
        Some([&[], after, &[]]),
    );
    // Only those that are still open come back.
    let before = &["q high 1 benign", "r high 2 benign"];
    let r = &["r high 2 benign"];
    decided(
        [before, &[], before],
        &[("1", "undecided", "q")],
        Some([r, &["q high 1"], r]),
    );
}

#[test]
fn an_unknown_suggestion_is_ignored() {
    decided([&[], &["q high 1"], &[]], &[("8", "benign", "x")], None);
    decided(
        [&[], &["q high 1"], &[]],
        &[("8", "benign", "x"), ("9", "benign", "y")],
        None,
    );
    decided([&[], &["q high 1"], &[]], &[], None);
    let some = &[("8", "benign", "x"), ("1", "benign", "x")];
    let q = &["q high 1 benign"];
    decided([&[], &["q high 1"], &[]], some, Some([q, &[], q]));
    // Without an ID, or with an unknown one, the title counts.
    decided(
        [&[], &["q high 1"], &[]],
        &[("", "benign", "q")],
        Some([q, &[], q]),
    );
    decided(
        [&[], &["q high 1"], &[]],
        &[("8", "benign", "q")],
        Some([q, &[], q]),
    );
    // An empty ID is no ID, also if there is one in the list.
    let open = Lists {
        for_agent: Vec::new(),
        open: request(&[("", "undecided", "q")]),
        decided: Vec::new(),
    };
    assert!(decide(&request(&[("", "benign", "x")]), open).is_none());
}

#[test]
fn the_file_of_the_agent_keeps_foreign_decisions() {
    let after = &["s high 9 benign", "q high 1 benign"];
    let foreign = &["s high 9 benign"];
    decided(
        [foreign, &["q high 1"], &[]],
        &[("1", "benign", "q")],
        Some([after, &[], after]),
    );
    // Entries that only the attributes have do not get into the file.
    decided(
        [foreign, &["q high 1"], &["t high 7 benign"]],
        &[("1", "benign", "q")],
        Some([
            after,
            &[],
            &["s high 9 benign", "t high 7 benign", "q high 1 benign"],
        ]),
    );
}

#[test]
fn an_id_means_the_first_known_event() {
    // `decided` goes before `open`, and what was taken out is not found any more.
    let before: Names = [&["a high 1 benign"], &["b high 1", "c high 2"], &[]];
    let wanted = &[
        ("1", "malicious", "x"),
        ("1", "dismiss", "x"),
        ("2", "benign", "x"),
        ("2", "undecided", "x"),
    ];
    let a = "a high 1 dismiss";
    decided(
        before,
        wanted,
        Some([&[a], &["b high 1", "c high 2"], &[a]]),
    );
    let before: Names = [&["a high 1 benign"], &["b high 1", "c high 2"], &[]];
    let wanted = &[("1", "undecided", "x"), ("1", "benign", "x")];
    let b = "b high 1 benign";
    decided(
        before,
        wanted,
        Some([&[b], &["c high 2", "a high 1"], &[b]]),
    );
}

#[test]
fn a_new_entry_has_lists_and_is_not_enforced() {
    let known = json!({"id": "1", "eventType": "url", "eventTitle": "/", "enforced": true, "note": "x", "policyVersion": 4,
        "severity": "high"});
    let lists = || Lists {
        for_agent: vec![TuneEvent::read(&known).unwrap()],
        open: Vec::new(),
        decided: Vec::new(),
    };
    let wanted = json!([{"id": "1", "decision": "benign", "eventType": "url", "eventTitle": "/", "severity": "high",
        "logQuery": "", "metrics": [], "attackTypes": [], "enforced": false, "policyVersion": 4, "note": "x"}]);
    let done = decide(
        &request_of(&json!([{"id": "1", "decision": "benign"}])),
        lists(),
    )
    .unwrap();
    assert_eq!(json_events(&done.for_agent), wanted);
    assert_eq!(json_events(&done.decided), wanted);
    let kept = json_events(&lists().for_agent);
    assert_eq!(kept[0]["metrics"], Json::Null);
    assert_eq!(kept[0]["attackTypes"], Json::Null);
}

fn request_of(list: &Json) -> Vec<TuneEvent> {
    let list = list.as_array().unwrap().iter();
    list.map(|e| TuneEvent::read(e).unwrap()).collect()
}

#[test]
fn the_merged_list_has_each_kind_and_title_once() {
    let agent = events(&["a high 1 benign", "a high 2 benign"]);
    let decided = events(&[
        "a high 3 dismiss",
        "b high 4 benign",
        "b critical 5 dismiss",
    ]);
    let wanted = ["a high 1 benign", "a high 2 benign", "b high 4 benign"];
    assert_eq!(names(&merged(&agent, decided)), wanted);
}

#[test]
fn a_decision_is_found_in_the_file_first() {
    let has = |title, agent: &[&str], decided: &[&str]| {
        has_decision("parameterName", title, &events(agent), &events(decided))
    };
    assert!(has("q", &["q high 1 benign"], &[]));
    assert!(has("q", &[], &["q high 1 anything"]));
    assert!(!has("q", &["r high 1 benign"], &["Q high 1 benign"]));
    assert!(!has("q", &["q high 1"], &["q high 1 benign"]));
    assert!(!has("q", &["q high 1", "q high 1 benign"], &[]));
    assert!(!has_decision(
        "url",
        "q",
        &events(&["q high 1 benign"]),
        &[]
    ));
}

#[test]
fn unknown_fields_of_an_event_stay() {
    let value = json!({"id": "1", "decision": "benign", "eventType": "url", "eventTitle": "/", "severity": "high",
        "logQuery": "x", "metrics": [{"metric": "events", "count": 3, "unit": {"a": [1.5]}}], "attackTypes": ["a"],
        "enforced": true, "policyVersion": 2, "note": {"b": null}});
    let event = TuneEvent::read(&value).unwrap();
    let written: Json = serde_json::from_str(&event.write(true)).unwrap();
    assert_eq!(written, value);
    let known = r#"{"id":"1","decision":"benign","eventType":"url","eventTitle":"/","severity":"high","logQuery":"x","metrics":[{"metric":"events","count":3}],"attackTypes":["a"],"enforced":true,"policyVersion":2}"#;
    assert_eq!(event.write(false), known);
    let empty = r#"{"id":"","decision":"","eventType":"","eventTitle":"","severity":"","logQuery":"","metrics":null,"attackTypes":null,"enforced":false,"policyVersion":0}"#;
    for value in [
        json!({}),
        json!(null),
        json!({"id": null, "metrics": null, "enforced": null}),
    ] {
        assert_eq!(TuneEvent::read(&value).unwrap().write(true), empty);
    }
}

#[test]
fn an_event_of_a_file_has_its_kinds() {
    let kind = |text: &str| TuneEvent::read(&json!({"EVENTTYPE": text})).unwrap().kind;
    assert_eq!(kind("parametername"), "parameterName");
    assert_eq!(kind("PARAMETERVALUE"), "parameterValue");
    assert_eq!(kind("Url"), "url");
    assert_eq!(kind("\u{17f}ource"), "source");
    assert_eq!(kind("Other"), "Other");
    let list =
        TuneEvent::read(&json!({"attackTypes": [null, "a"], "metrics": [null, {"COUNT": 2}]}));
    let list: Json = serde_json::from_str(&list.unwrap().write(true)).unwrap();
    assert_eq!(list["attackTypes"], json!(["", "a"]));
    assert_eq!(
        list["metrics"],
        json!([{"metric": "", "count": 0}, {"metric": "", "count": 2}])
    );
    for wrong in [
        json!([]),
        json!("a"),
        json!({"id": 1}),
        json!({"decision": []}),
        json!({"eventTitle": true}),
        json!({"metrics": {}}),
        json!({"metrics": [1]}),
        json!({"metrics": [{"metric": 1}]}),
        json!({"metrics": [{"count": 1.0}]}),
        json!({"attackTypes": "a"}),
        json!({"attackTypes": [1]}),
        json!({"enforced": 0}),
        json!({"policyVersion": "1"}),
        json!({"policyVersion": 1.5}),
        json!({"policyVersion": 0.0}),
        json!({"policyVersion": 9_223_372_036_854_775_808_u64}),
    ] {
        assert!(TuneEvent::read(&wrong).is_none(), "{wrong}");
    }
    let zero = serde_json::from_str(r#"{"policyVersion":-0}"#).unwrap();
    assert_eq!(TuneEvent::read(&zero).unwrap().policy_version, 0);
}
