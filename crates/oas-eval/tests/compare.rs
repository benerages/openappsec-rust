#![allow(clippy::unwrap_used)]

mod common;

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{oas_eval, scratch};
use serde_json::json;

type Pairs<'a> = &'a [(&'a [u8], &'a [u8])];

const LISTED: &str = "\
# Differences

## url-raw-byte

Reason: the decoder goes on after the byte.

Example: `a=1&b=%FF` finds `b`.
";

fn case(id: u64, parser: &str, chunks: &[&[u8]]) -> String {
    let chunks: Vec<_> = chunks.iter().map(|chunk| STANDARD.encode(chunk)).collect();
    json!({"id": id, "parser": parser, "chunks": chunks}).to_string() + "\n"
}

fn oracle(id: u64, fields: Pairs, error: bool) -> String {
    let fields: Vec<_> = fields
        .iter()
        .map(|(path, value)| (STANDARD.encode(path), STANDARD.encode(value)))
        .collect();
    json!({"id": id, "fields": fields, "error": error}).to_string() + "\n"
}

struct Compared {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(paths: [&PathBuf; 3]) -> Compared {
    let [oracle, cases, allow] = paths.map(|path| path.to_str().unwrap());
    let output = oas_eval(&[
        "compare", "--oracle", oracle, "--cases", cases, "--allow", allow,
    ]);
    Compared {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn compare(name: &str, cases: &str, oracle: &str, allow: &str) -> Compared {
    let dir = scratch(name);
    let paths = ["oracle.jsonl", "cases.jsonl", "allow.md"].map(|file| dir.join(file));
    for (path, text) in paths.iter().zip([oracle, cases, allow]) {
        std::fs::write(path, text).unwrap();
    }
    run(paths.each_ref())
}

#[test]
fn equal_fields_pass_and_are_counted() {
    let cases = case(1, "json", &[br#"{"a":"#, br#"{"b":1}}"#])
        + &case(2, "urlencoded", &[b"a=1&a=", b"%00%ff"]);
    let oracle = oracle(1, &[(b"json.a.b", b"1")], false)
        + &oracle(2, &[(b"a", b"1"), (b"a", b"\x00\xff")], false);
    let run = compare("equal_fields", &cases, &oracle, "");
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("The run is complete."),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("2 inputs compared"), "{}", run.stdout);
}

#[test]
fn a_missing_field_is_reported() {
    let run = compare(
        "a_missing_field",
        &case(7, "urlencoded", &[b"a=1"]),
        &oracle(7, &[(b"a", b"1"), (b"b", b"2")], false),
        LISTED,
    );
    assert_eq!(run.code, Some(3));
    assert!(
        run.stdout
            .contains("id 7 urlencoded: missing \"b\" = \"2\"\n"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("extra \""), "{}", run.stdout);
}

#[test]
fn an_extra_field_is_reported_separately() {
    let run = compare(
        "an_extra_field",
        &case(7, "urlencoded", &[b"a=1&b=2"]),
        &oracle(7, &[(b"a", b"1")], false),
        LISTED,
    );
    assert_eq!(run.code, Some(3));
    assert!(
        run.stdout
            .contains("id 7 urlencoded: extra \"b\" = \"2\"\n"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("missing \""), "{}", run.stdout);
}

#[test]
fn every_occurrence_of_a_repeated_field_counts() {
    let run = compare(
        "every_occurrence",
        &case(7, "urlencoded", &[b"a=1"]),
        &oracle(7, &[(b"a", b"1"), (b"a", b"1")], false),
        "",
    );
    assert_eq!(run.code, Some(3));
    assert!(
        run.stdout.contains("missing \"a\" = \"1\""),
        "{}",
        run.stdout
    );
}

#[test]
fn another_order_is_a_difference() {
    let run = compare(
        "another_order",
        &case(7, "urlencoded", &[b"a=1&b=2"]),
        &oracle(7, &[(b"b", b"2"), (b"a", b"1")], false),
        "",
    );
    assert_eq!(run.code, Some(3));
    assert!(
        run.stdout
            .contains("id 7 urlencoded: same fields in another order\n"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_listed_difference_does_not_fail() {
    let cases = case(1, "urlencoded", &[b"a=1&b=x\xffy&c=3"]);
    let oracle = oracle(1, &[(b"a", b"1"), (b"b", b"")], true);
    let run = compare("a_listed_difference", &cases, &oracle, LISTED);
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("url-raw-byte: 1"), "{}", run.stdout);

    let run = compare("an_unlisted_difference", &cases, &oracle, "");
    assert_eq!(run.code, Some(3));
}

#[test]
fn a_listed_difference_does_not_hide_a_missing_field() {
    let run = compare(
        "hides_nothing",
        &case(1, "urlencoded", &[b"a=1&b=x\xffy"]),
        &oracle(1, &[(b"a", b"1"), (b"z", b"9"), (b"b", b"")], true),
        LISTED,
    );
    assert_eq!(run.code, Some(3));
}

#[test]
fn a_missing_oracle_line_makes_the_run_incomplete() {
    let cases: String = (1..=3)
        .map(|id| case(id, "urlencoded", &[b"a=1"]))
        .collect();
    let line = |id| oracle(id, &[(b"a", b"1")], false);
    let all = line(1) + &line(2) + &line(3);
    for (name, oracle) in [
        ("oracle_stops", line(1) + &line(2)),
        ("oracle_has_a_gap", line(1) + &line(3)),
        ("oracle_is_empty", String::new()),
        ("oracle_has_more", all.clone() + &line(4)),
        ("oracle_is_cut", all[..all.len() - 9].to_owned()),
    ] {
        let run = compare(name, &cases, &oracle, LISTED);
        assert_eq!(run.code, Some(2), "{name}: {}{}", run.stdout, run.stderr);
        assert!(run.stdout.contains("The run is incomplete."), "{name}");
        assert!(run.stderr.contains("The run ended early: "), "{name}");
    }
}

#[test]
fn a_run_without_inputs_is_incomplete() {
    assert_eq!(compare("no_inputs", "", "", LISTED).code, Some(2));
}

#[test]
fn a_broken_case_makes_the_run_incomplete_and_is_named() {
    let good = case(1, "json", &[b"1"]);
    let answers = oracle(1, &[(b"json", b"1")], false) + &oracle(2, &[], false);
    for (name, bad) in [
        ("case_parser", case(2, "xml", &[b"1"])),
        (
            "case_base64",
            r#"{"id":2,"parser":"json","chunks":["*"]}"#.to_owned(),
        ),
    ] {
        let run = compare(name, &(good.clone() + &bad), &answers, "");
        assert_eq!(run.code, Some(2), "{name}");
        assert!(
            run.stderr.contains("cases: line 2: "),
            "{name}: {}",
            run.stderr
        );
    }
}

#[test]
fn a_list_entry_needs_a_known_id_a_reason_and_an_example() {
    let cases = case(1, "json", &[b"1"]);
    let answers = oracle(1, &[(b"json", b"1")], false);
    for (name, list, message) in [
        (
            "list_id",
            LISTED.replace("url-raw-byte", "missing-field"),
            "missing-field",
        ),
        (
            "list_reason",
            LISTED.replace("Reason: the", "Reason:\n\nThe"),
            "Reason",
        ),
        (
            "list_example",
            LISTED.replace("Example: ", "See: "),
            "Example",
        ),
        ("list_twice", format!("{LISTED}{LISTED}"), "twice"),
    ] {
        let run = compare(name, &cases, &answers, &list);
        assert_eq!(run.code, Some(1), "{name}: {}", run.stdout);
        assert!(run.stderr.contains(message), "{name}: {}", run.stderr);
    }
}

#[test]
fn the_output_stays_short_when_much_differs() {
    let cases: String = (1..=500)
        .map(|id| case(id, "urlencoded", &[b"a=1"]))
        .collect();
    let answers: String = (1..=500).map(|id| oracle(id, &[], false)).collect();
    let run = compare("much_differs", &cases, &answers, "");
    assert_eq!(run.code, Some(3));
    assert!(run.stdout.contains("unexplained: 500"), "{}", run.stdout);
    assert!(run.stdout.lines().count() < 100, "{}", run.stdout);
}
