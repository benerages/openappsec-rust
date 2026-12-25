//! Turning cases into requests for the C++ tool, and reading requests, answers, exceptions and
//! learned data.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{oas_eval, scratch};
use oas_decode::{Location, SampleType};
use oas_engine::{FieldExceptions, Findings, Learned, RequestHead};
use oas_eval::corpus::{Case, write_case};
use oas_eval::golden::read_lines;
use oas_eval::learned::TestLearned;
use oas_eval::oracle::{OracleRequest, read_answers};
use oas_eval::policy::TestPolicy;
use oas_eval::requests::{Prepared, RequestCase, apply_cases, is_held_out, request_cases};
use serde_json::{Value, json};

const FILES: [&str; 3] = ["request", "request_policy", "request_learned"];
const WAAP_DATA: &str = "fa59e952a0559376ba3b5a90211881a4b0bfd15f47dbb30101587c8365064e87";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

fn case(id: u64, uri: &str, body: &[u8]) -> Case {
    Case {
        id,
        class: "a".to_owned(),
        site: "shop".to_owned(),
        method: "POST".to_owned(),
        uri: uri.into(),
        headers: vec![(b"Host".to_vec(), b"shop.example".to_vec())],
        body: body.to_vec(),
    }
}

fn corpus(cases: &[Case]) -> Vec<u8> {
    let mut text = Vec::new();
    for case in cases {
        write_case(&mut text, case).unwrap();
    }
    text
}

fn prepare(cases: &[Case]) -> (Prepared, Vec<Value>) {
    let mut out = Vec::new();
    let prepared = request_cases(&corpus(cases)[..], &mut out, None).unwrap();
    (prepared, lines(&out))
}

fn lines(text: &[u8]) -> Vec<Value> {
    let lines = text.split_inclusive(|byte| *byte == b'\n');
    lines
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}

fn ids(lines: &[Value]) -> Vec<u64> {
    lines
        .iter()
        .map(|line| line["id"].as_u64().unwrap())
        .collect()
}

fn golden(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    std::fs::read(folder.join(name)).unwrap()
}

#[test]
fn every_golden_line_can_be_read() {
    for name in FILES {
        let cases: Vec<RequestCase> = read_lines(&format!("{name}.cases"));
        let answers: Vec<OracleRequest> = read_lines(&format!("{name}.oracle"));
        assert_eq!(cases.len(), answers.len(), "{name}");
        let ids = cases.iter().map(|case| case.id);
        assert!(ids.eq(answers.iter().map(|answer| answer.id)), "{name}");
    }
}

#[test]
fn the_golden_policy_and_the_learned_data_can_be_read() {
    TestPolicy::from_json(&golden("policy.json")).unwrap();
    let learned = TestLearned::from_json(&golden("learned.json")).unwrap();
    let types = learned.types(b"body#list");
    assert!(types.contains(SampleType::CommaDelimiter) && types.contains(SampleType::Pipes));
    assert_eq!(types.iter().count(), 2);
    assert!(learned.types(b"url_param#strange").is_empty());
    assert!(learned.types(b"list").is_empty());
    assert!(learned.is_confident(b"url_param#q", b"select"));
    assert!(!learned.is_confident(b"url_param#q", b"union"));
}

#[test]
fn unknown_fields_and_wrong_types_are_an_error() {
    let good =
        json!({"id": 1, "method": "R0VU", "uri": "Lw==", "headers": [["YQ==", ""]], "chunks": []});
    let read = |line: &Value| serde_json::from_str::<RequestCase>(&line.to_string());
    let case = read(&good).unwrap();
    assert_eq!(case.source, "192.0.2.1");
    assert_eq!(case.client(), b"192.0.2.1");
    for (field, value) in [
        ("other", json!(1)),
        ("id", json!(-1)),
        ("id", json!("1")),
        ("method", json!("%")),
        ("headers", json!([["YQ=="]])),
        ("chunks", json!([""])),
        ("chunks", json!("YQ==")),
        ("source", json!("example.com")),
        ("source_identifier", json!(1)),
    ] {
        let mut line = good.clone();
        line[field] = value;
        assert!(read(&line).is_err(), "{line}");
    }
    let mut line = good.clone();
    line["source_identifier"] = json!("me");
    assert_eq!(read(&line).unwrap().client(), b"me");

    let good = read_lines::<Value>("request.oracle").swap_remove(0);
    let read = |line: &Value| serde_json::from_str::<OracleRequest>(&line.to_string());
    assert_eq!(read(&good).unwrap().header_errors, 0);
    for (path, value) in [
        ("/other", json!(1)),
        ("/error", json!(1)),
        ("/regex_errors", json!(null)),
        ("/header_errors", json!("1")),
        ("/values/0/kind", json!("other")),
        ("/values/0/split", json!("comma")),
        ("/values/0/scans/0/of", json!("key")),
        ("/limits/head", json!("pass")),
        ("/stage2/head/threat", json!(5)),
        ("/verdict/high", json!("accept")),
        ("/blocked_at/high", json!("start")),
    ] {
        let mut line = good.clone();
        let (parent, field) = path.rsplit_once('/').unwrap();
        line.pointer_mut(parent).unwrap()[field] = value;
        assert!(read(&line).is_err(), "{path}");
    }
    let mut without = good.clone();
    without.as_object_mut().unwrap().remove("error");
    assert!(read(&without).is_err());
}

#[test]
fn the_first_line_of_the_answers_can_be_missing() {
    let request = read_lines::<Value>("request.oracle").swap_remove(0);
    let header = json!({"tool": "request_oracle", "format": 1, "agent": "v1.1.38-8",
        "arch": "x86_64", "pcre2": "10.x", "waap_data": WAAP_DATA, "state": "fresh",
        "isolate": "fork", "char_signed": true});
    let text = format!("{request}\n");
    let mut answers = read_answers(text.as_bytes()).unwrap();
    assert!(answers.header().is_none());
    assert_eq!(answers.next().unwrap().unwrap().id, 1);
    assert!(answers.next().unwrap().is_none());

    let text = format!("{header}\n{request}\n");
    let mut answers = read_answers(text.as_bytes()).unwrap();
    assert_eq!(answers.header().unwrap().waap_data, WAAP_DATA);
    assert_eq!(answers.next().unwrap().unwrap().id, 1);

    let mut other = header;
    other["other"] = json!(1);
    assert!(read_answers(format!("{other}\n").as_bytes()).is_err());
}

#[test]
fn a_body_has_parts_of_65536_bytes() {
    let body = [vec![b'a'; 65_536], vec![b'b'; 65_536], vec![b'c']].concat();
    let (_, lines) = prepare(&[case(7, "/", &body), case(8, "/a", b"")]);
    let chunks: Vec<_> = lines[0]["chunks"].as_array().unwrap().iter().collect();
    let expected = [b64(&body[..65_536]), b64(&body[65_536..131_072]), b64("c")];
    assert_eq!(chunks, expected.iter().collect::<Vec<_>>());
    assert_eq!(lines[1]["chunks"], json!([]));
    assert_eq!(lines[1]["method"], b64("POST"));
    assert_eq!(lines[1]["uri"], b64("/a"));
    assert_eq!(
        lines[1]["headers"],
        json!([[b64("Host"), b64("shop.example")]])
    );
    // The library reads what it writes.
    let read: RequestCase = serde_json::from_value(lines[0].clone()).unwrap();
    assert_eq!((read.id, read.body()), (7, body));
}

#[test]
fn repeated_requests_are_removed_and_counted() {
    let mut other_site = case(3, "/a", b"1");
    other_site.site = "blog".to_owned();
    let mut other_header = case(4, "/a", b"1");
    other_header.headers.push((b"A".to_vec(), Vec::new()));
    let cases = [case(1, "/a", b"1"), case(2, "/a1", b""), other_site];
    let (prepared, lines) = prepare(&[&cases[..], &[other_header]].concat());
    assert_eq!(ids(&lines), [1, 2, 4]);
    assert_eq!((prepared.written, prepared.repeated), (3, 1));
}

#[test]
fn long_heads_are_set_aside_and_counted() {
    let uri = |length: usize| "/".repeat(length);
    let headers = |id, length: usize| {
        let mut case = case(id, "/", b"");
        case.headers = vec![(b"ab".to_vec(), vec![b'c'; length - 2])];
        case
    };
    let (prepared, lines) = prepare(&[
        case(1, &uri(32_768), b""),
        case(2, &uri(32_769), b""),
        headers(3, 102_400),
        headers(4, 102_401),
    ]);
    assert_eq!(ids(&lines), [1, 3]);
    assert_eq!((prepared.long_uri, prepared.long_headers), (1, 1));
}

#[test]
fn the_held_out_part_is_the_same_on_every_run() {
    // Computed with another program from the SHA-256 of the site, a NUL byte and the id.
    let held_out = [1, 32, 34, 39, 46];
    let found: Vec<_> = (1..60).filter(|id| is_held_out("shop", *id)).collect();
    assert_eq!(found, held_out);
    let found: Vec<_> = (1..60).filter(|id| is_held_out("", *id)).collect();
    assert_eq!(found, [9, 17, 40]);

    let cases: Vec<_> = (1..60).map(|id| case(id, &format!("/{id}"), b"")).collect();
    let (mut out, mut rest) = (Vec::new(), Vec::new());
    let prepared = request_cases(&corpus(&cases)[..], &mut out, Some(&mut rest)).unwrap();
    assert_eq!(ids(&lines(&rest)), held_out);
    let expected: Vec<_> = (1..60).filter(|id| !held_out.contains(id)).collect();
    assert_eq!(ids(&lines(&out)), expected);
    assert_eq!((prepared.written, prepared.held_out), (54, 5));
}

#[test]
fn the_command_writes_both_files_or_none() {
    let dir = scratch("request_cases");
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let (input, out, rest) = (path("in"), path("out"), path("rest"));
    let good = corpus(&[case(1, "/", b""), case(2, "/2", b""), case(3, "/2", b"")]);

    std::fs::write(&input, [&good[..], b"{\n"].concat()).unwrap();
    let output = oas_eval(&["request-cases", "--held-out", &rest, &input, &out]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    std::fs::write(&input, &good).unwrap();
    for same in [&input, &out] {
        let output = oas_eval(&["request-cases", "--held-out", same, &input, &out]);
        assert_eq!(output.status.code(), Some(1), "{same}");
    }
    assert_eq!(std::fs::read(&input).unwrap(), good);

    let output = oas_eval(&["request-cases", "--held-out", &rest, &input, &out]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(ids(&lines(&std::fs::read(&out).unwrap())), [2]);
    assert_eq!(ids(&lines(&std::fs::read(&rest).unwrap())), [1]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("repeated: 1\n"), "{stdout}");
}

#[test]
fn the_scans_become_distinct_cases() {
    let answers = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(apply_cases(&answers[..], &mut Vec::new()).is_err());

    let scan = |of: &str, input: &str| {
        json!({"of": of, "input": b64(input), "suspicious": false, "keywords": [], "regexes": [],
            "patterns": {}, "unescaped": "", "scored": null})
    };
    let mut answer = read_lines::<Value>("request.oracle").swap_remove(0);
    let mut record = answer["values"][0].clone();
    record["location"] = json!("url_param");
    record["binary"] = json!(true);
    record["split"] = json!("sem");
    record["scans"] = json!([scan("name", "q"), scan("value", "q"), scan("value", "q")]);
    let mut fixed = record.clone();
    fixed["kind"] = json!("fixed");
    fixed["scans"] = json!([scan("value", "z")]);
    answer["values"] = json!([record, fixed]);
    let mut out = Vec::new();
    let count = apply_cases(format!("{answer}\n{answer}\n").as_bytes(), &mut out).unwrap();
    assert_eq!(count, 2);
    let value = b64("q");
    assert_eq!(
        lines(&out),
        [
            json!({"id": 1, "value": value, "stage": "url_param", "binary": false, "split": null}),
            json!({"id": 2, "value": value, "stage": "url_param", "binary": true, "split": "sem"}),
        ]
    );
}

/// A request with the exceptions of the golden files.
fn policy_for(line: &Value) -> TestPolicy {
    let case: RequestCase = serde_json::from_value(line.clone()).unwrap();
    let policy = TestPolicy::from_json(&golden("policy.json")).unwrap();
    policy.for_case(&case)
}

fn request(method: &str, uri: &str, header: (&str, &str), source: &str) -> Value {
    json!({"id": 1, "method": b64(method), "uri": b64(uri),
        "headers": [[b64(header.0), b64(header.1)]], "chunks": [], "source": source})
}

#[test]
fn exceptions_for_the_whole_request_follow_the_policy() {
    let host = ("Host", "example.com");
    for (method, uri, header, source, expected) in [
        ("GET", "/", host, "192.0.2.1", (false, false, false)),
        (
            "GET",
            "/open/a?b=1",
            host,
            "192.0.2.1",
            (true, false, false),
        ),
        ("GET", "/openly", host, "192.0.2.1", (false, false, false)),
        ("PUT", "/", host, "198.51.100.9", (true, false, false)),
        ("GET", "/", host, "198.51.100.9", (false, false, false)),
        ("PUT", "/", host, "2001:db8:1::5", (true, false, false)),
        ("PUT", "/", host, "2001:db8:2::5", (false, false, false)),
        (
            "GET",
            "/",
            ("X-Monitor", "yes"),
            "192.0.2.1",
            (true, false, false),
        ),
        (
            "GET",
            "/",
            ("X-Monitor", "no"),
            "192.0.2.1",
            (false, false, false),
        ),
        (
            "GET",
            "/closed",
            ("X-Monitor", "yes"),
            "192.0.2.1",
            (true, true, false),
        ),
        ("GET", "/", host, "203.0.113.15", (false, true, false)),
        ("GET", "/", host, "203.0.113.16", (false, false, false)),
        ("GET", "/quiet?q=1", host, "192.0.2.1", (false, false, true)),
        (
            "GET",
            "/quiet?a=1",
            host,
            "192.0.2.1",
            (false, false, false),
        ),
        (
            "POST",
            "/closed/a?token=1",
            host,
            "192.0.2.1",
            (false, true, false),
        ),
        (
            "POST",
            "/closed/a",
            ("Cookie", "a=1; token=2"),
            "192.0.2.1",
            (false, true, false),
        ),
    ] {
        let policy = policy_for(&request(method, uri, header, source));
        let headers = [(header.0.as_bytes(), header.1.as_bytes())];
        let head = RequestHead {
            method: method.as_bytes(),
            uri: uri.as_bytes(),
            headers: &headers,
        };
        let found = policy.for_request(&head);
        let flags = (found.accept, found.reject, found.no_log);
        assert_eq!(flags, expected, "{method} {uri} {header:?} {source}");
        assert_eq!(found.ids.is_empty(), expected == (false, false, false));
    }
}

#[test]
fn exceptions_for_a_field_ignore_it_or_some_indicators() {
    let host = ("Host", "example.com");
    let policy = policy_for(&request("GET", "/edit/5?content=1", host, "192.0.2.1"));
    let words = ["from", "select", "table", "<script"];
    let findings = Findings {
        keywords: words.map(|word| word.as_bytes().to_vec()).to_vec(),
        unescaped: b"quite harmless text".to_vec(),
        ..Findings::default()
    };
    let rule = |location, name: &[u8]| {
        let rule = policy.rule(location, name, &findings);
        let words = rule.ignored_indicators.into_iter();
        let words: Vec<_> = words.map(|word| String::from_utf8(word).unwrap()).collect();
        (rule.ignore.is_some(), words.join(" "))
    };
    let script = "<script".to_owned();
    assert_eq!(rule(Location::UrlParam, b"other"), (false, script.clone()));
    assert_eq!(rule(Location::UrlParam, b"content"), (true, script.clone()));
    assert_eq!(rule(Location::Body, b"other"), (true, script));
    // Several exceptions for one field are united.
    let united = "<script from select".to_owned();
    assert_eq!(rule(Location::UrlParam, b"words"), (false, united));

    assert!(policy.skips(Location::UrlParam, b"skipped", b"1"));
    assert!(!policy.skips(Location::UrlParam, b"words", b"1"));
    assert!(!policy.skips(Location::Cookie, b"a", b"1"));
}

#[test]
fn a_condition_on_a_header_and_a_word_needs_both() {
    let test = |op: &str, key: &str, value: &str| json!({"type": "condition", "op": op, "key": key, "value": [value]});
    let ignored = |op: &str| {
        let items = json!([
            {"type": "operator", "op": op, "items": [
                test("equals", "headerName", "x-one"), test("equals", "headerValue", "yes"),
            ]},
            test("not-equals", "indicator", "from"),
            test("equals", "paramName", "q"),
        ]);
        let policy = json!({"exceptions": [{
            "match": {"type": "operator", "op": "and", "items": items},
            "behavior": {"id": "x", "key": "action", "value": "ignore"},
        }]});
        let policy = TestPolicy::from_json(policy.to_string().as_bytes()).unwrap();
        let mut case = request("GET", "/", ("X-One", "no"), "192.0.2.1");
        case["headers"] = json!([[b64("X-One"), b64("no")], [b64("X-Two"), b64("Yes")]]);
        let policy = policy.for_case(&serde_json::from_value(case).unwrap());
        let findings = Findings {
            keywords: vec![b"from".to_vec(), b"select".to_vec()],
            ..Findings::default()
        };
        let words = |name: &[u8]| {
            let rule = policy.rule(Location::UrlParam, name, &findings);
            assert!(rule.ignore.is_none());
            rule.ignored_indicators.into_iter().collect::<Vec<_>>()
        };
        assert!(words(b"other").is_empty());
        words(b"q")
    };
    // Name and value belong to different headers.
    assert!(ignored("and").is_empty());
    assert_eq!(ignored("or"), [b"select".to_vec()]);
}

/// The work for each field and each word does not grow with the head and the value. The limit is
/// far above the time that this needs.
#[test]
fn many_fields_and_words_need_little_time() {
    let start = std::time::Instant::now();
    let referer = "a".repeat(100_000);
    let uri = format!("/{}", "a".repeat(32_000));
    let policy = policy_for(&request("GET", &uri, ("Referer", &referer), "192.0.2.1"));
    for _ in 0..10_000 {
        assert!(!policy.skips(Location::UrlParam, b"other", b"1"));
    }

    let test = |key: &str, value: &str| json!({"type": "condition", "op": "equals", "key": key, "value": [value]});
    let items = json!([test("paramValue", ".*a"), test("indicator", "1|2")]);
    let policy = json!({"exceptions": [{
        "match": {"type": "operator", "op": "and", "items": items},
        "behavior": {"id": "x", "key": "action", "value": "ignore"},
    }]});
    let policy = TestPolicy::from_json(policy.to_string().as_bytes()).unwrap();
    let findings = Findings {
        keywords: (0..1_000_u32).map(|n| n.to_string().into()).collect(),
        unescaped: vec![b'a'; 100_000],
        ..Findings::default()
    };
    let rule = policy.rule(Location::UrlParam, b"q", &findings);
    assert_eq!(rule.ignored_indicators.len(), 2);
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

#[test]
fn a_negated_condition_needs_a_value() {
    let policy = |key: &str, value: &str| {
        let policy = json!({"exceptions": [{
            "match": {"type": "condition", "op": "not-equals", "key": key, "value": [value]},
            "behavior": {"id": "x", "key": "action", "value": "accept"},
        }]});
        TestPolicy::from_json(policy.to_string().as_bytes()).unwrap()
    };
    let head = RequestHead {
        method: b"GET",
        uri: b"/",
        headers: &[],
    };
    assert!(policy("url", "/a").for_request(&head).accept);
    assert!(!policy("url", "/").for_request(&head).accept);
    assert!(!policy("hostName", "a").for_request(&head).accept);
}

#[test]
fn patterns_match_the_whole_text() {
    let matches = |pattern: &str, uri: &str| {
        let policy = json!({"exceptions": [{
            "match": {"type": "condition", "op": "equals", "key": "url", "value": [pattern]},
            "behavior": {"id": "x", "key": "action", "value": "accept"},
        }]});
        let policy = TestPolicy::from_json(policy.to_string().as_bytes()).ok()?;
        let head = RequestHead {
            method: b"GET",
            uri: uri.as_bytes(),
            headers: &[],
        };
        Some(policy.for_request(&head).accept)
    };
    for (pattern, uri, expected) in [
        ("/a", "/a", true),
        ("/a", "/ab", false),
        ("/a", "b/a", false),
        ("/.*", "/abc", true),
        ("/.+", "/", false),
        ("/a\\.b", "/a.b", true),
        ("/a\\.b", "/axb", false),
        ("/a|/b", "/b", true),
        ("/a(b|c)*d", "/abcbd", true),
        ("/a(b|c)?", "/abc", false),
        (
            "/(a*)*b",
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
            false,
        ),
        ("", "", true),
    ] {
        assert_eq!(matches(pattern, uri), Some(expected), "{pattern} {uri}");
    }
    // What is not supported is an error and never "no match".
    for pattern in [
        "[a]", "a{2}", "^a", "a$", "(a", "a)", "*", "a**", "\\d", "\\", "(?i)a",
    ] {
        assert_eq!(matches(pattern, "a"), None, "{pattern}");
    }
}

#[test]
fn wrong_policies_and_learned_data_are_an_error() {
    let behavior = json!({"id": "x", "key": "action", "value": "ignore"});
    let condition = |key: &str, value: &str| json!({"type": "condition", "op": "equals", "key": key, "value": [value]});
    for (matching, behavior) in [
        (condition("other", "a"), behavior.clone()),
        (condition("sourceIP", "192.0.2.0/33"), behavior.clone()),
        (condition("sourceIP", "a"), behavior.clone()),
        (
            json!({"type": "operator", "op": "xor", "items": []}),
            behavior.clone(),
        ),
        (
            condition("url", "a"),
            json!({"id": "x", "key": "action", "value": "drop"}),
        ),
        (
            condition("url", "a"),
            json!({"id": "x", "key": "log", "value": "accept"}),
        ),
    ] {
        let policy = json!({"exceptions": [{"match": matching, "behavior": behavior}]});
        assert!(
            TestPolicy::from_json(policy.to_string().as_bytes()).is_err(),
            "{policy}"
        );
    }
    for text in [r#"{"types":{}}"#, r#"{"types":{},"keywords":{"a":"b"}}"#] {
        assert!(TestLearned::from_json(text.as_bytes()).is_err(), "{text}");
    }
}
