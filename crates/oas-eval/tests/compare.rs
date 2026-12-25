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
    compare_with(name, cases, oracle, &[("listed.md", allow)])
}

/// `allow` has the names and texts of the files that list differences.
fn compare_with(name: &str, cases: &str, oracle: &str, allow: &[(&str, &str)]) -> Compared {
    let dir = scratch(name);
    let paths = ["oracle.jsonl", "cases.jsonl", "allow"].map(|file| dir.join(file));
    let [oracle_file, cases_file, folder] = &paths;
    std::fs::write(oracle_file, oracle).unwrap();
    std::fs::write(cases_file, cases).unwrap();
    std::fs::create_dir(folder).unwrap();
    for (file, text) in allow {
        std::fs::write(folder.join(file), text).unwrap();
    }
    run(paths.each_ref())
}

#[test]
fn equal_fields_pass_and_are_counted() {
    let cases = case(1, "json", &[br#"{"a":"#, br#"{"b":1}}"#])
        + &case(2, "urlencoded", &[b"a=1&a=", b"%00%ff"]);
    let oracle = oracle(1, &[(b"a.b", b"1")], false)
        + &oracle(2, &[(b"a", b"1"), (b"a", b"\x00\xff")], false);
    let run = compare("equal_fields", &cases, &oracle, "");
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("The run is complete."),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("2 inputs compared"), "{}", run.stdout);
    assert!(run.stdout.contains("\nequal: 2\n"), "{}", run.stdout);
    assert!(run.stdout.contains("\nover a limit: 0\n"), "{}", run.stdout);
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

/// C++ keeps the pieces that it got before it stopped, and nothing else. The answers are from the
/// C++ agent.
#[test]
fn a_field_that_cpp_cuts_passes_only_with_what_cpp_kept_of_it() {
    let (cut, raw) = ("url-cut-escape", "url-raw-byte");
    let sixteen = format!("a={}%4", "%41".repeat(16));
    let more = format!("a={}%4", "%41".repeat(17));
    let sixteen_kept = "A".repeat(16);
    for (id, chunks, name, value) in [
        (
            cut,
            &[&b"secretname=longvalue%4"[..]][..],
            "secretname",
            "longvalue",
        ),
        (cut, &[b"secret%4"], "secret", ""),
        (cut, &[b"a=b%41%"], "a", "b"),
        (cut, &[b"a=b+c%41d%4"], "a", "b cAd"),
        (cut, &[b"a=%41", b"%4"], "a", ""),
        (cut, &[b"a=b%", b"4"], "a", "b"),
        (cut, &[b"a=%zz%4z%4"], "a", "%zz%4z"),
        (cut, &[sixteen.as_bytes()], "a", &sixteen_kept),
        (cut, &[more.as_bytes()], "a", &sixteen_kept),
        (raw, &[b"name=value\n"], "name", ""),
        (raw, &[b"name\n=value"], "", ""),
        (raw, &[b"name=val", b"ue\n"], "name", "val"),
        (raw, &[b"na", b"me\n"], "na", ""),
        (raw, &[b"a=b+\n"], "a", "b"),
        (raw, &[b"a=b+c\n"], "a", "b "),
        (raw, &[b"a=b%41c\n"], "a", "bA"),
        (raw, &[b"a=b%\n"], "a", "b"),
        (raw, &[b"a=b%41%4\n"], "a", "b"),
        (raw, &[b"a=%%\n"], "a", "%"),
        (raw, &[b"a=%=\n"], "a", "%="),
        (raw, &[b"a=%4=\n"], "a", "%4"),
    ] {
        let whole = (name.to_owned(), value.to_owned());
        let shorter = |text: &str| text[..text.len().saturating_sub(1)].to_owned();
        let wrong = [
            (shorter(name), String::new()),
            (String::new(), String::new()),
            (name.to_owned(), shorter(value)),
            (name.to_owned(), format!("{value}x")),
        ];
        let input = chunks.concat().escape_ascii().to_string();
        for (name, value) in wrong.iter().chain([&whole]) {
            let fields: Pairs = &[(name.as_bytes(), value.as_bytes())];
            let run = compare(
                "cut_by_cpp",
                &case(1, "urlencoded", chunks),
                &oracle(1, fields, id == raw),
                &listed(id),
            );
            let code = if (name, value) == (&whole.0, &whole.1) {
                0
            } else {
                3
            };
            assert_eq!(
                run.code,
                Some(code),
                "{input}: {name}={value}: {}",
                run.stdout
            );
        }
    }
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
    let answers = oracle(1, &[(b"", b"1")], false) + &oracle(2, &[], false);
    for (name, bad) in [
        ("case_parser", case(2, "raw", &[b"1"])),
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
    let answers = oracle(1, &[(b"", b"1")], false);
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

/// Input, and what C++ finds in it.
type Known<'a> = (&'a str, &'a [u8], Pairs<'a>, bool);

/// Every id and inputs that show it. The answers are from the C++ agent.
const KNOWN: &[(&str, &[Known])] = &[
    (
        "url-raw-byte",
        &[
            ("urlencoded", b"a=1\n", &[(b"a", b"")], true),
            ("urlencoded", b"\xff=1", &[(b"", b"")], true),
        ],
    ),
    (
        "url-cut-escape",
        &[
            ("urlencoded", b"a=%zz%4", &[(b"a", b"%zz")], false),
            ("urlencoded", b"a=%41%", &[(b"a", b"")], false),
            ("urlencoded", b"%", &[(b"", b"")], false),
        ],
    ),
    (
        "url-percent-sign",
        &[
            ("urlencoded", b"a=%&b=2", &[(b"a", b"%&b=2")], false),
            ("urlencoded", b"a=%+", &[(b"a", b"%+")], false),
            ("urlencoded", b"%=1", &[(b"%=1", b"")], false),
        ],
    ),
    (
        "url-name-space",
        &[
            ("urlencoded", b" a = b ", &[(b"a ", b" b ")], false),
            ("urlencoded", b"a+ b=1", &[(b"a b", b"1")], false),
            ("urlencoded", b"%4 a=1", &[(b"%4a", b"1")], false),
            (
                "urlencoded",
                b" &a=1& ",
                &[(b"", b""), (b"a", b"1"), (b"", b"")],
                false,
            ),
        ],
    ),
    ("json-one-byte", &[("json", b"1", &[], true)]),
    (
        "json-surrogate",
        &[
            ("json", br#""\ud800x""#, &[(b"", b"?")], false),
            ("json", br#""\ud83d\n""#, &[(b"", b"?n")], false),
            (
                "json",
                br#""\ud800\u0041""#,
                &[(b"", b"\xf0\x90\x81\x81")],
                false,
            ),
            ("json", br#""\udc00""#, &[(b"", b"\xed\xb0\x80")], false),
            ("json", br#"{"\ud800":1}"#, &[(b"?", b"1")], false),
            ("json", br#"["\ud800","\ud800\q"]"#, &[(b"", b"?")], true),
            (
                "json",
                br#"["\ud800"/*\ud800*/,"\ud800\\"]"#,
                &[(b"", b"?"), (b"", b"?\"")],
                false,
            ),
        ],
    ),
    (
        "json-empty-name",
        &[(
            "json",
            br#"{"":{"":1,"b":2},"c":3}"#,
            &[(b"", b"1"), (b".b", b"2"), (b"c", b"3")],
            false,
        )],
    ),
    (
        "json-cut-end",
        &[
            (
                "json",
                b"{\"a\":1}\n{\"b\":2} /* x",
                &[(b"a", b"1"), (b"b", b"2")],
                false,
            ),
            ("json", b"{\"a\":1} \"x", &[(b"a", b"1")], false),
            ("json", b"1/* x", &[(b"", b"1")], false),
        ],
    ),
    (
        "json-control-byte",
        &[("json", b"[1,\"x\ny\",2]", &[(b"", b"1")], true)],
    ),
];

fn listed(id: &str) -> String {
    LISTED.replace("url-raw-byte", id)
}

#[test]
fn each_known_difference_passes_only_if_it_is_listed() {
    for (id, inputs) in KNOWN {
        for (parser, input, fields, error) in *inputs {
            let cases = case(1, parser, &[input]);
            let answers = oracle(1, fields, *error);
            let name = format!("known_{id}");
            let run = compare(&name, &cases, &answers, &listed(id));
            let input = input.escape_ascii();
            assert_eq!(run.code, Some(0), "{id} {input}: {}", run.stdout);
            assert!(
                run.stdout.contains(&format!("\n{id}: 1\n")),
                "{}",
                run.stdout
            );
            for (other, _) in KNOWN.iter().filter(|(other, _)| other != id) {
                let run = compare(&name, &cases, &answers, &listed(other));
                assert_eq!(run.code, Some(3), "{id} {input} with {other}");
            }
        }
    }
}

#[test]
fn a_known_difference_explains_nothing_else() {
    let list: String = KNOWN.iter().map(|(id, _)| listed(id)).collect();
    for (parser, input, fields, error) in KNOWN.iter().flat_map(|(_, inputs)| *inputs) {
        let mut more = fields.to_vec();
        more.insert(0, (b"z", b"9"));
        let mut changed = fields.to_vec();
        if let Some((_, value)) = changed.last_mut() {
            *value = b"other";
        }
        for fields in [&more, &changed] {
            if fields.is_empty() {
                continue;
            }
            let run = compare(
                "explains_nothing_else",
                &case(1, parser, &[input]),
                &oracle(1, fields, *error),
                &list,
            );
            assert_eq!(run.code, Some(3), "{}", input.escape_ascii());
        }
    }
}

/// C++ puts a dot before the path if only the outermost name is empty.
#[test]
fn only_a_path_through_an_empty_name_at_the_top_passes() {
    let list = listed("json-empty-name");
    let one: &[u8] = b"1";
    for (name, input, paths, error, code) in [
        ("top", r#"{"":{"a":1},"b":1}"#, &[".a", "b"][..], false, 0),
        (
            "top_other",
            r#"{"":{"a":1},"b":1}"#,
            &[".a", ".b"],
            false,
            3,
        ),
        ("none", r#"{"a":1}"#, &[".a"], false, 3),
        ("no_name", "[1]", &["."], false, 3),
        ("twice", r#"{"":{"":{"b":1}}}"#, &[".b"], false, 0),
        ("twice_other", r#"{"":{"":{"b":1}}}"#, &["..b"], false, 3),
        ("dot", r#"{"":{".b":1}}"#, &["..b"], false, 0),
        (
            "below",
            r#"{"a":{"":{"b":1}},"":1}"#,
            &["a..b", ""],
            false,
            3,
        ),
        (
            "arrays",
            r#"[{"":[{"b":1},1,{"":1}]},{"a":1}]"#,
            &[".b", "", "", "a"],
            false,
            0,
        ),
        (
            "nested",
            r#"{"":{"b":{"":{"c":1}}},"x":{"y":1}}"#,
            &[".b.c", "x.y"],
            false,
            0,
        ),
        ("second", r#"{"":{"b":1}} {"c":1}"#, &[".b", "c"], false, 0),
        (
            "second_other",
            r#"{"":{"b":1}} {"c":1}"#,
            &[".b", ".c"],
            false,
            3,
        ),
        // The names say nothing about an error.
        ("error", r#"{"":{"b":1}}"#, &[".b"], true, 3),
        ("no_field", r#"{"":{"b":{}}}"#, &[], true, 3),
        ("no_path", r#"{"":1}"#, &[""], true, 3),
    ] {
        let fields: Vec<_> = paths.iter().map(|path| (path.as_bytes(), one)).collect();
        let run = compare(
            &format!("empty_name_{name}"),
            &case(1, "json", &[input.as_bytes()]),
            &oracle(1, &fields, error),
            &list,
        );
        assert_eq!(run.code, Some(code), "{name}: {}", run.stdout);
    }
}

#[test]
fn an_error_needs_a_reason_too() {
    let list: String = KNOWN.iter().map(|(id, _)| listed(id)).collect();
    for (name, parser, input, fields, right) in [
        (
            "surrogate",
            "json",
            &br#"["\ud800"]"#[..],
            &[(&b""[..], &b"?"[..])][..],
            false,
        ),
        ("sign", "urlencoded", b"a=%+", &[(b"a", b"%+")], false),
        ("raw", "urlencoded", b"a=1\n", &[(b"a", b"")], true),
    ] {
        for error in [right, !right] {
            let run = compare(
                &format!("error_{name}"),
                &case(1, parser, &[input]),
                &oracle(1, fields, error),
                &list,
            );
            let code = if error == right { 0 } else { 3 };
            assert_eq!(run.code, Some(code), "{name} {error}: {}", run.stdout);
        }
    }
}

/// What C++ finds is written with up to three times as many bytes to decode it.
#[test]
fn a_listed_difference_passes_in_a_long_input() {
    let signs = "%+".repeat(200_000);
    let input = format!("a={signs}&b=1");
    let cases = case(1, "urlencoded", &[input.as_bytes()]);
    let list = listed("url-percent-sign");
    for (value, code) in [(&signs[..], 0), (&signs[2..], 3)] {
        let fields: Pairs = &[(b"a", value.as_bytes()), (b"b", b"1")];
        let run = compare("long_input", &cases, &oracle(1, fields, false), &list);
        assert_eq!(run.code, Some(code), "{}", run.stdout);
    }
}

/// C++ gets a name in pieces and drops each piece that would bring it to 64 KiB. The answers with
/// code 0 are from the C++ agent.
#[test]
fn a_long_name_passes_only_with_what_cpp_kept_of_it() {
    const MOST: usize = 64 * 1024 - 1;
    let a = |len: usize| "a".repeat(len);
    let b = |len: usize| "b".repeat(len);
    let id = "url-long-name";
    let list = listed(id);
    let list_of = |other: &str| format!("{list}{}", listed(other));
    let (signs, bytes) = (list_of("url-percent-sign"), list_of("url-raw-byte"));
    let spaces = list_of("url-name-space");
    let whole = &list;
    let none = &String::new();
    for (name, chunks, found, value, error, allow, code) in [
        ("whole", vec![a(70_000)], String::new(), "", false, whole, 0),
        (
            "not_listed",
            vec![a(70_000)],
            String::new(),
            "",
            false,
            none,
            3,
        ),
        ("other_name", vec![a(70_000)], b(4), "", false, whole, 3),
        ("some_of_it", vec![a(70_000)], a(4), "", false, whole, 3),
        (
            "other_value",
            vec![a(70_000)],
            String::new(),
            "1",
            false,
            whole,
            3,
        ),
        ("short", vec![a(MOST)], String::new(), "", false, whole, 3),
        (
            "limit",
            vec![a(MOST + 1)],
            String::new(),
            "",
            false,
            whole,
            0,
        ),
        // The last chunk does not fit any more.
        (
            "last",
            vec![a(30_000), b(30_000), a(10_000)],
            a(30_000) + &b(30_000),
            "",
            false,
            whole,
            0,
        ),
        (
            "last_other",
            vec![a(30_000), b(30_000), a(10_000)],
            a(40_000),
            "",
            false,
            whole,
            3,
        ),
        // The last chunk fits again.
        (
            "gap",
            vec![a(30_000), b(40_000), a(5_000)],
            a(35_000),
            "",
            false,
            whole,
            0,
        ),
        // Up to 16 escapes are one piece.
        (
            "escapes",
            vec![a(MOST - 5) + &"%41".repeat(40) + "zz=1"],
            a(MOST - 5) + "zz",
            "1",
            false,
            whole,
            0,
        ),
        (
            "escapes_and_chunks",
            vec![
                a(MOST - 5) + "%4",
                "1%41ccccccc".to_owned(),
                "d=1".to_owned(),
            ],
            a(MOST - 5) + "AAd",
            "1",
            false,
            whole,
            0,
        ),
        (
            "no_escape",
            vec![a(MOST - 5) + "+%42+cd%zz%4x=1"],
            a(MOST - 5) + " B cd",
            "1",
            false,
            whole,
            0,
        ),
        (
            "with_a_sign",
            vec![a(MOST) + "%&q=1"],
            a(MOST),
            "1",
            false,
            &signs,
            0,
        ),
        (
            "with_a_raw_byte",
            vec!["aaa%41".to_owned(), a(70_000), "b\n".to_owned()],
            "aaaA".to_owned(),
            "",
            true,
            &bytes,
            0,
        ),
        (
            "with_spaces",
            vec![a(MOST + 1) + "+ + + =2"],
            " ".repeat(3),
            "2",
            false,
            &spaces,
            0,
        ),
    ] {
        let chunks: Vec<_> = chunks.iter().map(String::as_bytes).collect();
        let run = compare(
            &format!("long_name_{name}"),
            &case(1, "urlencoded", &chunks),
            &oracle(1, &[(found.as_bytes(), value.as_bytes())], error),
            allow,
        );
        assert_eq!(run.code, Some(code), "{name}: {}", run.stdout);
        assert_eq!(
            run.stdout.contains(&format!("\n{id}: 1\n")),
            code == 0,
            "{name}"
        );
    }
}

#[test]
fn several_listed_differences_can_be_in_one_input() {
    let list: String = KNOWN.iter().map(|(id, _)| listed(id)).collect();
    let run = compare(
        "several_differences",
        &(case(1, "urlencoded", &[b" a=%&b=2&c=1\n&d=4"])
            + &case(2, "json", &[b"[\"\\ud800\",\"\n\"]"])),
        &(oracle(1, &[(b"a", b"%&b=2"), (b"c", b"")], true) + &oracle(2, &[(b"", b"?")], true)),
        &list,
    );
    assert_eq!(run.code, Some(0), "{}", run.stdout);
}

#[test]
fn an_empty_field_after_the_last_separator_is_equal() {
    let cases = case(1, "urlencoded", &[b"a=1&"]) + &case(2, "urlencoded", &[]);
    let found = oracle(1, &[(b"a", b"1"), (b"", b"")], false);
    let answers = found.clone() + &oracle(2, &[(b"", b"")], false);
    let run = compare("empty_field", &cases, &answers, "");
    assert_eq!(run.code, Some(0), "{}", run.stdout);
    let answers = oracle(1, &[(b"a", b"1")], false) + &oracle(2, &[(b"", b"")], false);
    let run = compare("no_empty_field", &cases, &answers, "");
    assert_eq!(run.code, Some(3), "{}", run.stdout);
}

#[test]
fn a_control_byte_explains_only_what_cpp_misses_after_it() {
    for (name, input, fields, code) in [
        // Line breaks between the tokens stop nobody.
        (
            "control_pretty",
            "{\n  \"a\": 1,\n  \"b\": 2\n}",
            &[(&b"a"[..], &b"1"[..])][..],
            3,
        ),
        ("control_comment", "[1,/* \"\n\" */2]", &[(b"", b"1")], 3),
        // C++ stopped before the byte, so something else is wrong.
        ("control_early", "[1,2,\"x\ny\"]", &[(b"", b"1")], 3),
        (
            "control_there",
            "[1,\n2,\"x\ny\",3]",
            &[(b"", b"1"), (b"", b"2")],
            0,
        ),
        ("control_name", "{\"a\":1,\"b\nc\":2}", &[(b"a", b"1")], 0),
    ] {
        let cases = case(1, "json", &[input.as_bytes()]);
        let answers = oracle(1, fields, true);
        let run = compare(name, &cases, &answers, &listed("json-control-byte"));
        assert_eq!(run.code, Some(code), "{name}: {}", run.stdout);
    }
}

/// Compares JSON with 41 levels after the given fields with an answer.
fn over_the_depth(name: &str, found: &str, fields: Pairs) -> Compared {
    let input = format!("[{found}{}7", "[".repeat(40));
    compare(
        name,
        &case(1, "json", &[input.as_bytes()]),
        &oracle(1, fields, false),
        "",
    )
}

#[test]
fn an_input_over_a_limit_is_counted_on_its_own() {
    for (name, found, fields) in [
        ("limit_none", "", &[(&b""[..], &b"7"[..])][..]),
        (
            "limit_some",
            "1,2,",
            &[(b"", b"1"), (b"", b"2"), (b"", b"7")],
        ),
        // Nothing is missing, but it is still not the same as an equal input.
        ("limit_all", "1,", &[(b"", b"1")]),
    ] {
        let run = over_the_depth(name, found, fields);
        assert_eq!(run.code, Some(0), "{name}: {}", run.stdout);
        for line in ["equal: 0", "over a limit: 1", "unexplained: 0"] {
            let line = format!("\n{line}\n");
            assert!(run.stdout.contains(&line), "{name}: {}", run.stdout);
        }
    }
}

#[test]
fn other_fields_before_a_limit_are_a_difference() {
    let answers: [(&str, Pairs); 6] = [
        // The limit does not cut this field, so its beginning is not enough.
        ("limit_last", &[(b"", b"1"), (b"", b"22"), (b"", b"7")]),
        ("limit_value", &[(b"", b"1"), (b"", b"3"), (b"", b"7")]),
        ("limit_path", &[(b"", b"1"), (b"a", b"2"), (b"", b"7")]),
        ("limit_order", &[(b"", b"2"), (b"", b"1"), (b"", b"7")]),
        ("limit_gap", &[(b"", b"1"), (b"", b"9"), (b"", b"2")]),
        ("limit_extra", &[(b"", b"1")]),
    ];
    for (name, fields) in answers {
        let run = over_the_depth(name, "1,2,", fields);
        assert_eq!(run.code, Some(3), "{name}: {}", run.stdout);
        for line in ["over a limit: 0\n", "unexplained: 1\n", "limit: Depth\n"] {
            assert!(run.stdout.contains(line), "{name}: {}", run.stdout);
        }
    }
}

#[test]
fn a_listed_difference_is_not_accepted_over_a_limit() {
    let list: String = KNOWN.iter().map(|(id, _)| listed(id)).collect();
    let input = format!("[\"\\ud800x\",{}1", "[".repeat(40));
    let run = compare(
        "listed_over_a_limit",
        &case(1, "json", &[input.as_bytes()]),
        &oracle(1, &[(b"", b"?"), (b"", b"1")], false),
        &list,
    );
    assert_eq!(run.code, Some(3), "{}", run.stdout);
}

/// When the input is cut at the body limit, the decoder reports the beginning of the field there.
#[test]
fn a_field_that_a_limit_cuts_must_begin_like_the_whole_one() {
    let long = "x".repeat(1024 * 1024);
    let url = format!("a=1&b={long}&c=3");
    let json = format!("{{\"a\":1,\"b\":\"{long}\"}}");
    let long = long.as_bytes();
    let other = [&b"y"[..], long].concat();
    let good: Pairs = &[(b"a", b"1"), (b"b", long), (b"c", b"3")];
    let bad: [Pairs; 4] = [
        &[(b"a", b"2"), (b"b", long)],
        &[(b"a", b"1"), (b"c", long)],
        &[(b"a", b"1"), (b"b", &other)],
        &[(b"a", b"1")],
    ];
    for (parser, input) in [("urlencoded", url), ("json", json)] {
        let cases = case(1, parser, &[input.as_bytes()]);
        let run = compare("cut_good", &cases, &oracle(1, good, false), "");
        assert_eq!(run.code, Some(0), "{}", run.stdout);
        assert!(run.stdout.contains("over a limit: 1\n"), "{}", run.stdout);
        for fields in bad {
            let run = compare("cut_bad", &cases, &oracle(1, fields, false), "");
            assert_eq!(run.code, Some(3), "{}", run.stdout);
        }
    }
    // The cut can also be in a name.
    let input = format!("a=1&{}=2", "n".repeat(1024 * 1024));
    let name = &input.as_bytes()[4..input.len() - 2];
    let cases = case(1, "urlencoded", &[input.as_bytes()]);
    let answer = oracle(1, &[(b"a", b"1"), (name, b"2")], false);
    assert_eq!(compare("cut_name", &cases, &answer, "").code, Some(0));
}

#[test]
fn a_limit_does_not_excuse_fields_after_a_byte_that_does_not_fit() {
    let spaces = " ".repeat(1024 * 1024);
    let one: Pairs = &[(b"a", b"1")];
    let both: Pairs = &[(b"a", b"1"), (b"b", b"2")];
    for (name, input, fields, code) in [
        ("malformed_more", r#"{"a":1,?"b":2}"#, both, 3),
        ("malformed_same", r#"{"a":1,?"b":2}"#, one, 0),
        ("malformed_second", r#"{"a":1} {"b":2} ? {"c":3}"#, both, 0),
        ("malformed_third", r#"{"a":1} ? {"b":2}"#, both, 3),
    ] {
        let cases = case(1, "json", &[input.as_bytes(), spaces.as_bytes()]);
        let run = compare(name, &cases, &oracle(1, fields, true), "");
        assert_eq!(run.code, Some(code), "{name}: {}", run.stdout);
        let counted = format!("over a limit: {}\n", u8::from(code == 0));
        assert!(run.stdout.contains(&counted), "{name}: {}", run.stdout);
    }
    // The decoder reads on after the first value, so only the limit hides the second one.
    let input = format!(r#"{{"a":1}} {spaces}{{"b":2}}"#);
    let cases = case(1, "json", &[input.as_bytes()]);
    let run = compare("malformed_not", &cases, &oracle(1, both, false), "");
    assert_eq!(run.code, Some(0), "{}", run.stdout);
}

/// An error makes the caller examine the source as well, so this can show in whole requests.
#[test]
fn an_error_that_only_the_decoder_reports_needs_an_entry() {
    let cases = case(7, "json", &[b"[1] /* x"]);
    let oracle = oracle(7, &[(b"", b"1")], false);
    let run = compare("only_the_decoder_reports", &cases, &oracle, LISTED);
    assert_eq!(run.code, Some(3), "{}", run.stdout);
    let line = "id 7 json: only the decoder reports an error\n";
    assert!(run.stdout.contains(line), "{}", run.stdout);

    let allow = listed("json-cut-end");
    let run = compare("the_error_is_listed", &cases, &oracle, &allow);
    assert_eq!(run.code, Some(0), "{}", run.stdout);
    assert!(run.stdout.contains("json-cut-end: 1"), "{}", run.stdout);
}

#[test]
fn an_error_that_only_cpp_reports_is_a_difference() {
    let run = compare(
        "only_cpp_reports",
        &case(7, "json", &[b"[1]"]),
        &oracle(7, &[(b"", b"1")], true),
        "",
    );
    assert_eq!(run.code, Some(3));
    assert!(
        run.stdout
            .contains("id 7 json: only C++ reports an error\n"),
        "{}",
        run.stdout
    );
}

/// A case with arguments for the parser.
fn case_with_args(parser: &str, args: serde_json::Value) -> String {
    json!({"id": 2, "parser": parser, "args": args, "chunks": ["YT0x"]}).to_string() + "\n"
}

#[test]
fn args_of_a_parser_are_checked() {
    let good = case(1, "json", &[b"[1]"]);
    let answers = oracle(1, &[(b"", b"1")], false) + &oracle(2, &[], false);
    for (name, parser, args, message) in [
        ("args_none", "multipart", json!({}), "boundary"),
        (
            "args_base64",
            "multipart",
            json!({"boundary": "*"}),
            "boundary: ",
        ),
        (
            "args_unknown",
            "multipart",
            json!({"border": "Qg=="}),
            "border",
        ),
        (
            "args_other",
            "json",
            json!({"boundary": "Qg=="}),
            "boundary",
        ),
        (
            "args_name",
            "delimiter",
            json!({"separator": "|", "name": "bar"}),
            "bar",
        ),
        (
            "args_no_name",
            "delimiter",
            json!({"separator": "|"}),
            "name",
        ),
        (
            "args_no_separator",
            "delimiter",
            json!({"name": "pipe"}),
            "separator",
        ),
        (
            "args_separator",
            "urlencoded",
            json!({"separator": "&&"}),
            "separator",
        ),
        (
            "args_fixed",
            "pairs",
            json!({"separator": ";"}),
            "separator",
        ),
        (
            "args_fixed_percent",
            "pairs",
            json!({"percent": true}),
            "percent",
        ),
        ("args_no_type", "file", json!({}), "type"),
        ("args_type", "file", json!({"type": "gif"}), "gif"),
    ] {
        let cases = good.clone() + &case_with_args(parser, args);
        let run = compare(name, &cases, &answers, "");
        assert_eq!(run.code, Some(2), "{name}: {}", run.stdout);
        for part in ["cases: line 2: ", message] {
            assert!(run.stderr.contains(part), "{name}: {}", run.stderr);
        }
    }
    // Without the field nothing is missing silently either.
    let cases = good + &case(2, "multipart", &[b"x"]);
    let run = compare("args_absent", &cases, &answers, "");
    assert!(run.stderr.contains("cases: line 2: "), "{}", run.stderr);
}

/// Every parser of the C++ tool has a name and takes its arguments.
#[test]
fn every_parser_is_known() {
    let parsers = [
        ("json", json!({})),
        (
            "urlencoded",
            json!({"separator": ";", "percent": false, "plus": false}),
        ),
        ("pairs", json!({"separator": "&", "percent": false})),
        ("percent", json!({})),
        ("delimiter", json!({"separator": "|", "name": "pipe"})),
        ("delimiter", json!({"separator": ";", "name": "sem"})),
        ("delimiter", json!({"separator": "*", "name": "asterisk"})),
        ("delimiter", json!({"separator": ",", "name": "comma"})),
        ("delimiter", json!({"separator": "&", "name": "amp"})),
        ("multipart", json!({"boundary": "Qg=="})),
        ("xml", json!({})),
        ("html", json!({})),
        ("confluence", json!({})),
        ("pdf", json!({})),
        ("file", json!({"type": "png"})),
        ("file", json!({"type": "jpeg"})),
        ("file", json!({"type": "pdf"})),
        ("sensor", json!({"source": "body"})),
        ("binary", json!({})),
        ("gzip", json!({})),
        ("screened-json", json!({})),
        ("php", json!({})),
        ("graphql", json!({})),
        ("header-value", json!({})),
        ("content-type", json!({})),
    ];
    for (parser, args) in parsers {
        let answer = oracle(2, &[], false);
        let run = compare("known_parser", &case_with_args(parser, args), &answer, "");
        assert!(
            run.code != Some(2) && run.stdout.contains("1 inputs compared"),
            "{parser}: {}",
            run.stderr
        );
    }
}

const BOTH_LISTED: &str = "\
## url-raw-byte

Reason: r
Example: e
Consent: open

## url-name-space

Reason: r
Example: e
";

#[test]
fn a_difference_without_consent_ends_with_code_4() {
    let raw = case(1, "urlencoded", &[b"a=1&b=x\xffy&c=3"]);
    let raw_answer = oracle(1, &[(b"a", b"1"), (b"b", b"")], true);
    let space = case(2, "urlencoded", &[b" a=1"]);
    let space_answer = oracle(2, &[(b"a", b"1")], false);

    let cases = raw.clone() + &space;
    let answers = raw_answer.clone() + &space_answer;
    let run = compare("consent_open", &cases, &answers, BOTH_LISTED);
    assert_eq!(run.code, Some(4), "{}{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("\nconsent open: 1\n"), "{}", run.stdout);

    // An entry that explains nothing here needs no consent.
    let run = compare("consent_not_needed", &space, &space_answer, BOTH_LISTED);
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("\nconsent open: 0\n"), "{}", run.stdout);

    // Worse results come first.
    let answers = raw_answer.clone() + &oracle(2, &[], false);
    let run = compare("consent_unexplained", &cases, &answers, BOTH_LISTED);
    assert_eq!(run.code, Some(3));
    let run = compare("consent_incomplete", &cases, &raw_answer, BOTH_LISTED);
    assert_eq!(run.code, Some(2));
}

#[test]
fn a_difference_with_consent_is_accepted() {
    let run = compare(
        "consent_given",
        &case(1, "urlencoded", &[b"a=1&b=x\xffy&c=3"]),
        &oracle(1, &[(b"a", b"1"), (b"b", b"")], true),
        &BOTH_LISTED.replace("Consent: open", "Consent: user, 2026-12-26"),
    );
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
}

#[test]
fn consent_is_only_allowed_with_a_name_or_open() {
    let cases = case(1, "json", &[b"[1]"]);
    let answers = oracle(1, &[(b"", b"1")], false);
    for consent in [
        "",
        "yes",
        "user",
        ", 2026-12-26",
        "user, tomorrow",
        "user, 2026-13-26",
        "user, 2026-12-32",
        "user, 2026-1-1",
        "open, 2026-12-26",
        "open\nConsent: user, 2026-12-26",
    ] {
        let list = BOTH_LISTED.replace("Consent: open", &format!("Consent: {consent}"));
        let run = compare("consent_form", &cases, &answers, &list);
        assert_eq!(run.code, Some(1), "{consent}: {}", run.stdout);
        for part in ["listed.md", "url-raw-byte", "Consent"] {
            assert!(run.stderr.contains(part), "{consent}: {}", run.stderr);
        }
    }
}

#[test]
fn rules_are_read_from_every_file_in_the_folder() {
    let cases = case(1, "urlencoded", &[b"a=1\n"]) + &case(2, "json", &[b"1"]);
    let answers = oracle(1, &[(b"a", b"")], true) + &oracle(2, &[], true);
    let (url, json) = (listed("url-raw-byte"), listed("json-one-byte"));
    let intro = "# Differences\n\nNo entry.\n";
    let run = compare_with(
        "folder_all",
        &cases,
        &answers,
        &[("README.md", intro), ("json.md", &json), ("url.md", &url)],
    );
    assert_eq!(run.code, Some(0), "{}{}", run.stdout, run.stderr);
    let run = compare_with("folder_one", &cases, &answers, &[("url.md", &url)]);
    assert_eq!(run.code, Some(3), "{}", run.stdout);

    let twice = [("a.md", &*url), ("b.md", &*url)];
    let run = compare_with("folder_twice", &cases, &answers, &twice);
    assert_eq!(run.code, Some(1), "{}", run.stdout);
    for part in ["b.md", "url-raw-byte", "twice"] {
        assert!(run.stderr.contains(part), "{}", run.stderr);
    }
}

/// The caller examines the source of a value only if the decoder reports an error or a limit, so
/// the outcome has to tell it, whatever is listed.
#[test]
fn a_cpp_error_with_a_complete_decoder_is_unexplained() {
    let list = listed("url-name-space");
    let cases = case(1, "urlencoded", &[b" a=1"]);
    for (error, code) in [(false, 0), (true, 3)] {
        let answers = oracle(1, &[(b"a", b"1")], error);
        let run = compare("cpp_error", &cases, &answers, &list);
        assert_eq!(run.code, Some(code), "{}", run.stdout);
    }
}
