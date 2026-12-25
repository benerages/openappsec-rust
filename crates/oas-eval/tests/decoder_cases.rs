#![allow(clippy::unwrap_used, clippy::indexing_slicing)] // clippy.toml covers only the test functions

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{oas_eval, scratch};
use oas_eval::compare::{Allowed, compare};
use oas_eval::corpus::{Case, write_case};
use oas_eval::decoder_cases::{Written, decoder_cases};
use serde_json::{Value, json};

type ParserAndChunks = (String, Vec<Vec<u8>>);

fn case(uri: &str, content_type: Option<&str>, body: &[u8]) -> Case {
    Case {
        id: 9,
        class: "a".into(),
        site: "shop".into(),
        method: "POST".into(),
        uri: uri.into(),
        headers: content_type
            .map(|value| (b"content-TYPE".to_vec(), value.into()))
            .into_iter()
            .collect(),
        body: body.to_vec(),
    }
}

fn text(cases: &[Case]) -> Vec<u8> {
    let mut out = Vec::new();
    for case in cases {
        write_case(&mut out, case).unwrap();
    }
    out
}

/// Every line. The ids must count from 1.
fn convert(cases: &[Case], limit: u64) -> (Vec<ParserAndChunks>, Written) {
    let mut out = Vec::new();
    let written = decoder_cases(&text(cases)[..], &mut out, limit).unwrap();
    let lines: Vec<_> = String::from_utf8(out)
        .unwrap()
        .lines()
        .zip(1..)
        .map(|(line, id)| {
            let line: Value = serde_json::from_str(line).unwrap();
            assert_eq!(line["id"], json!(id));
            let chunks = line["chunks"].as_array().unwrap().iter();
            let chunks = chunks.map(|chunk| STANDARD.decode(chunk.as_str().unwrap()).unwrap());
            (
                line["parser"].as_str().unwrap().to_owned(),
                chunks.collect(),
            )
        })
        .collect();
    (lines, written)
}

/// The parser and the input of every line with one chunk.
fn inputs(cases: &[Case]) -> Vec<(String, Vec<u8>)> {
    let (lines, _) = convert(cases, u64::MAX);
    lines
        .into_iter()
        .filter(|(_, chunks)| chunks.len() == 1)
        .map(|(parser, chunks)| (parser, chunks.concat()))
        .collect()
}

#[test]
fn every_input_is_written_whole_and_in_three_pieces() {
    let (lines, written) = convert(&[case("/a?bc=%20d", None, b"")], u64::MAX);
    let url = || "urlencoded".to_owned();
    assert_eq!(
        lines,
        [
            (url(), vec![b"bc=%20d".to_vec()]),
            (url(), vec![b"bc".to_vec(), b"=%".to_vec(), b"20d".to_vec()]),
        ]
    );
    assert_eq!((written.inputs, written.lines), (1, 2));
}

#[test]
fn no_piece_is_empty() {
    let (lines, written) = convert(
        &[
            case("/?", None, b""),
            case("/?a", None, b""),
            case("/?ab", None, b""),
        ],
        u64::MAX,
    );
    let chunks: Vec<_> = lines.into_iter().map(|(_, chunks)| chunks).collect();
    // An empty query is no input.
    let expected: [&[&[u8]]; 3] = [&[b"a"], &[b"ab"], &[b"a", b"b"]];
    assert_eq!(chunks, expected);
    assert_eq!((written.inputs, written.lines), (2, 3));
}

#[test]
fn the_query_is_everything_after_the_first_question_mark() {
    let cases = [case("/a", None, b""), case("/a?b=1?c=2", None, b"")];
    assert_eq!(
        inputs(&cases),
        [("urlencoded".to_owned(), b"b=1?c=2".to_vec())]
    );
}

#[test]
fn the_content_type_or_the_first_byte_tells_what_a_body_is() {
    let form = "application/x-www-form-urlencoded";
    for (content_type, body, parsers) in [
        (Some(form), &b"a=1"[..], &["urlencoded"][..]),
        (
            Some(&*format!("{} ; charset=x", form.to_uppercase())),
            b"a=1",
            &["urlencoded"],
        ),
        (Some("application/json"), b"1", &["json"]),
        (Some("Application/Problem+JSON; a=b"), b"x", &["json"]),
        (Some("text/plain"), b"{", &["json"]),
        (None, b"[1]", &["json"]),
        // Servers can read it either way.
        (Some(form), b"{\"a\":1}", &["urlencoded", "json"]),
        (Some("text/plain"), b"a=1", &[]),
        (Some("text/plain; a=json"), b"a=1", &[]),
        (None, b"a=1", &[]),
        (Some("application/json"), b"", &[]),
        (Some(form), b"", &[]),
    ] {
        let expected: Vec<_> = parsers
            .iter()
            .map(|parser| ((*parser).to_owned(), body.to_vec()))
            .collect();
        let case = case("/", content_type, body);
        assert_eq!(inputs(&[case]), expected, "{content_type:?}");
    }
}

#[test]
fn equal_inputs_are_written_once_for_each_parser() {
    let form = Some("application/x-www-form-urlencoded");
    let cases = [
        case("/?[1]", None, b"[1]"),
        case("/other?[1]", form, b"[1]"),
        case("/?[2]", None, b""),
    ];
    let expected = [
        ("urlencoded".to_owned(), b"[1]".to_vec()),
        ("json".to_owned(), b"[1]".to_vec()),
        ("urlencoded".to_owned(), b"[2]".to_vec()),
    ];
    assert_eq!(inputs(&cases), expected);
}

#[test]
fn the_limit_counts_inputs() {
    let cases = [
        case("/?a=1", None, b"[1]"),
        case("/?a=1", None, b"[2]"),
        case("/?a=2", None, b""),
    ];
    for (limit, count) in [(0, 0), (1, 1), (2, 2), (3, 3), (9, 4)] {
        let (lines, written) = convert(&cases, limit);
        assert_eq!((written.inputs, written.lines), (count, 2 * count));
        assert_eq!(lines.len() as u64, written.lines);
    }
}

#[test]
fn the_comparison_reads_the_result() {
    let mut cases = Vec::new();
    decoder_cases(
        &text(&[case("/?a=1", None, b"[1]")])[..],
        &mut cases,
        u64::MAX,
    )
    .unwrap();
    let answers: String = [("YQ==", 1), ("YQ==", 2), ("", 3), ("", 4)]
        .iter()
        .map(|(path, id)| {
            json!({"id": id, "fields": [[path, "MQ=="]], "error": false}).to_string() + "\n"
        })
        .collect();
    let result = compare(&cases[..], answers.as_bytes(), &Allowed::default());
    assert!(result.is_complete(), "{:?}", result.stopped);
    assert_eq!(result.equal, 4, "{result}");
}

#[test]
fn the_command_writes_the_file_only_if_all_cases_are_valid() {
    let dir = scratch("decoder_cases");
    let (input, out) = (dir.join("in.jsonl"), dir.join("out.jsonl"));
    let (input, out) = (input.to_str().unwrap(), out.to_str().unwrap());
    let good = text(&[case("/?a=1", None, b"[1]")]);

    std::fs::write(input, [&good[..], b"{\n"].concat()).unwrap();
    let output = oas_eval(&["decoder-cases", input, out]);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("line 2: "), "{error}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    std::fs::write(input, &good).unwrap();
    let output = oas_eval(&["decoder-cases", "--limit", "1", input, out]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout, "1 inputs in 2 lines\n");
    assert_eq!(std::fs::read_to_string(out).unwrap().lines().count(), 2);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

    let output = oas_eval(&["decoder-cases", input, input]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(std::fs::read(input).unwrap(), good);
}
