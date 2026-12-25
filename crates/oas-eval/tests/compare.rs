#![allow(clippy::unwrap_used)]

mod common;

use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{oas_eval, scratch};
use flate2::read::GzDecoder;
use oas_eval::compare::Allowed;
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

const DIFFERENCES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/differences.md"
));

#[test]
fn the_golden_inputs_have_only_listed_differences() {
    let golden = |name: &str| {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");
        let file = File::open(format!("{dir}/{name}")).unwrap();
        BufReader::new(GzDecoder::new(file))
    };
    let result = oas_eval::compare::compare(
        golden("cases.jsonl.gz"),
        golden("oracle.jsonl.gz"),
        &Allowed::parse(DIFFERENCES).unwrap(),
    );
    assert!(result.is_complete(), "{:?}", result.stopped);
    assert_eq!(result.unexplained, 0, "{result}");
    // 156 of them have more than 40 levels.
    assert_eq!(
        (result.inputs, result.over_a_limit),
        (3691, 156),
        "{result}"
    );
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

/// C++ drops each piece of a name that would bring it to 64 KiB.
#[test]
fn a_long_name_passes_only_with_what_cpp_kept_of_it() {
    let name = |len: usize| -> Vec<u8> { (b'a'..=b'z').cycle().take(len).collect() };
    let long = name(70_000);
    let (first, rest) = long.split_at(30_000);
    let (second, last) = rest.split_at(30_000);
    let kept = [first, second].concat();
    let gap = [first, last].concat();
    let list = listed("url-long-name");
    for (id, chunks, found, value, allow, code) in [
        ("whole", vec![&long[..]], &b""[..], &b""[..], &list, 0),
        ("pieces", vec![first, second, last], &kept, b"", &list, 0),
        ("gap", vec![first, second, last], &gap, b"", &list, 0),
        ("not_listed", vec![&long[..]], b"", b"", &String::new(), 3),
        ("other_name", vec![&long[..]], b"zzz-", b"", &list, 3),
        ("other_value", vec![&long[..]], b"", b"1", &list, 3),
        ("short", vec![&long[..65_535]], b"", b"", &list, 3),
        ("limit", vec![&long[..65_536]], b"", b"", &list, 0),
    ] {
        let run = compare(
            &format!("long_name_{id}"),
            &case(1, "urlencoded", &chunks),
            &oracle(1, &[(found, value)], false),
            allow,
        );
        assert_eq!(run.code, Some(code), "{id}: {}", run.stdout);
        assert_eq!(
            run.stdout.contains("\nurl-long-name: 1\n"),
            code == 0,
            "{id}"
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
        &(oracle(1, &[(b"a", b"%&b=2"), (b"c", b"1")], true) + &oracle(2, &[(b"", b"?")], true)),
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
