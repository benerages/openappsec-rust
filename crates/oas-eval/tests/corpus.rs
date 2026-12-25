mod common;

use common::{oas_eval, scratch};
use oas_eval::corpus::{Case, read_cases, write_case};
use oas_eval::import::import;

fn case() -> Case {
    Case {
        id: 7,
        class: "sqli".into(),
        site: "shop".into(),
        method: "POST".into(),
        uri: b"/a?b=c".to_vec(),
        headers: vec![
            (b"X-A".to_vec(), b"1".to_vec()),
            (b"Host".to_vec(), b"h".to_vec()),
            (b"x-a".to_vec(), b"2".to_vec()),
            (b"X-A".to_vec(), b"1".to_vec()),
        ],
        body: b"d".to_vec(),
    }
}

#[test]
fn repeated_headers_keep_their_order() {
    let line = br#"{"id":7,"class":"sqli","site":"shop","method":"POST","uri":"/a?b=c","headers":[["X-A","1"],["Host","h"],["x-a","2"],["X-A","1"]],"body":"d"}"#;
    let cases: Vec<_> = read_cases(&line[..]).map(Result::unwrap).collect();
    assert_eq!(cases, [case()]);
}

#[test]
fn a_broken_line_is_an_error_with_its_number() {
    let mut text = Vec::new();
    write_case(&mut text, &case()).unwrap();
    write_case(&mut text, &case()).unwrap();
    text.extend(b"{\"id\":3\n");
    let results: Vec<_> = read_cases(&text[..]).collect();
    assert_eq!(results.len(), 3);
    assert!(results[0].is_ok() && results[1].is_ok());
    let error = results[2].as_ref().unwrap_err();
    assert_eq!(error.line, 3);
    assert!(error.to_string().starts_with("line 3: "), "{error}");
}

#[test]
fn an_empty_or_incomplete_line_is_an_error() {
    let more = |body| {
        let line = r#"{"id":1,"class":"a","site":"","method":"GET","uri":"/","headers":[],"body":"#;
        format!("{line}{body}}}\n")
    };
    assert!(read_cases(more(r#"{"b64":"L2E="}"#).as_bytes()).all(|case| case.is_ok()));
    for text in [
        "\n",
        "{}\n",
        "{\"id\":1,\"class\":\"a\"}\n",
        "[1]\n",
        &more(r#"{"b64":"L2E=","x":1}"#),
        &more(r#"{"b64":"*"}"#),
        &more("{}"),
    ] {
        let results: Vec<_> = read_cases(text.as_bytes()).collect();
        assert_eq!(results.len(), 1, "{text:?}");
        assert_eq!(results[0].as_ref().unwrap_err().line, 1, "{text:?}");
    }
    assert_eq!(read_cases(&b""[..]).count(), 0);
}

#[test]
fn any_byte_survives_writing_and_reading() {
    let mut raw = case();
    raw.uri = (0..=255).collect();
    raw.headers = vec![(b"\xff".to_vec(), b"a\0\xfe".to_vec())];
    raw.body = b"\n\r\0\"\\\xc3".to_vec();
    let mut text = Vec::new();
    write_case(&mut text, &raw).unwrap();
    write_case(&mut text, &case()).unwrap();
    assert_eq!(text.iter().filter(|byte| **byte == b'\n').count(), 2);
    let cases: Vec<_> = read_cases(&text[..]).map(Result::unwrap).collect();
    assert_eq!(cases, [raw, case()]);
}

const PUBLIC: &str = r#"[
  {"method": "GET", "url": "/?q=1", "headers": {"b": "1", "A": "2", "b": "3"}, "data": ""},
  {"method": "POST", "url": "/ü\u0000", "headers": {}, "data": "x\n\ud83d\ude00"}
]"#;

#[test]
fn the_public_format_becomes_cases() {
    let mut out = Vec::new();
    let count = import(PUBLIC.as_bytes(), &mut out, "shop", "legit", 5).unwrap();
    assert_eq!(count, 2);
    let cases: Vec<_> = read_cases(&out[..]).map(Result::unwrap).collect();
    let expected = [
        Case {
            id: 5,
            class: "legit".into(),
            site: "shop".into(),
            method: "GET".into(),
            uri: b"/?q=1".to_vec(),
            headers: vec![
                (b"b".to_vec(), b"1".to_vec()),
                (b"A".to_vec(), b"2".to_vec()),
                (b"b".to_vec(), b"3".to_vec()),
            ],
            body: Vec::new(),
        },
        Case {
            id: 6,
            class: "legit".into(),
            site: "shop".into(),
            method: "POST".into(),
            uri: "/ü\0".into(),
            headers: Vec::new(),
            body: "x\n😀".into(),
        },
    ];
    assert_eq!(cases, expected);
}

#[test]
fn a_truncated_or_wrong_import_is_an_error() {
    let end = PUBLIC.len() - 1;
    let more = format!("{PUBLIC}[]");
    for text in [
        &PUBLIC[..end],
        "",
        "{}",
        "[1]",
        r#"[{"method":"GET"}]"#,
        &more,
    ] {
        let result = import(text.as_bytes(), Vec::new(), "s", "c", 1);
        assert!(result.is_err(), "{text:?}");
    }
}

#[test]
fn a_failed_import_leaves_no_output() {
    let dir = scratch("a_failed_import_leaves_no_output");
    let (input, out) = (dir.join("in.json"), dir.join("out.jsonl"));
    let args = [
        "import",
        "--set",
        "shop",
        "--class",
        "legit",
        input.to_str().unwrap(),
        out.to_str().unwrap(),
    ];

    std::fs::write(&input, &PUBLIC[..PUBLIC.len() - 1]).unwrap();
    let output = oas_eval(&args);
    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.is_empty());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    std::fs::write(&input, PUBLIC).unwrap();
    assert_eq!(oas_eval(&args).status.code(), Some(0));
    let text = std::fs::read(&out).unwrap();
    let ids: Vec<_> = read_cases(&text[..]).map(|case| case.unwrap().id).collect();
    assert_eq!(ids, [1, 2]);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
}

/// `OUT.partial` holds the output until it is whole.
#[test]
fn a_conversion_never_writes_over_its_input() {
    let dir = scratch("a_conversion_never_writes_over_its_input");
    let mut cases = Vec::new();
    write_case(&mut cases, &case()).unwrap();
    let import = ["import", "--set", "shop", "--class", "legit"];
    for (command, text) in [
        (&import[..], PUBLIC.as_bytes()),
        (&["decoder-cases"], &cases),
    ] {
        let (out, partial) = (dir.join("out.jsonl"), dir.join("out.jsonl.partial"));
        let (out, partial) = (out.to_str().unwrap(), partial.to_str().unwrap());
        for input in [partial, out] {
            std::fs::write(input, text).unwrap();
            let output = oas_eval(&[command, &[input, out]].concat());
            assert_eq!(output.status.code(), Some(1), "{command:?} {input}");
            assert!(!output.stderr.is_empty());
            assert_eq!(std::fs::read(input).unwrap(), text, "{command:?} {input}");
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            std::fs::remove_file(input).unwrap();
        }
    }
}

#[test]
fn a_conversion_without_inputs_says_so() {
    let dir = scratch("a_conversion_without_inputs_says_so");
    let (input, out) = (dir.join("in"), dir.join("out"));
    let (input, out) = (input.to_str().unwrap(), out.to_str().unwrap());
    let import = ["import", "--set", "shop", "--class", "legit"];
    for (command, none, some) in [
        (&import[..], "[]", PUBLIC),
        (&["decoder-cases"], "", &common::case_line(1, "a", "/?b")),
    ] {
        for (text, message) in [(none, "There were no inputs.\n"), (some, "")] {
            std::fs::write(input, text).unwrap();
            let output = oas_eval(&[command, &[input, out]].concat());
            assert_eq!(output.status.code(), Some(0), "{command:?}");
            assert_eq!(String::from_utf8(output.stderr).unwrap(), message);
        }
    }
}
