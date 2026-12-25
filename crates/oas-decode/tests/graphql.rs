#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, GraphQl, LimitKind, Limits, Outcome, Sink, Skipped, ValueKind};

/// Input, fields, and whether it is well-formed.
type Example<'a> = (&'a [u8], &'a [(&'a [u8], &'a [u8])], bool);

/// Every example of docs/behaviour/graphql.md, in the same order.
#[rustfmt::skip]
const EXAMPLES: &[Example] = &[
    (b"", &[], false),
    (b"{a}", &[(b"a", b"")], true),
    (b"{a b}", &[(b"a", b""), (b"b", b"")], true),
    (b"query Q{a}", &[(b"Q", b""), (b"a", b"")], true),
    (b"query Q($v:Int=5){a(x:$v)}", &[(b"Q", b""), (b"v", b""), (b"Int", b"5"), (b"a", b""), (b"x", b""), (b"v", b"")], true),
    (b"{a(x:1)}", &[(b"a", b""), (b"x", b"1")], true),
    (b"{a(x:[1,2])}", &[(b"a", b""), (b"x", b"1"), (b"x", b"2")], true),
    (b"{a(x:{k:\"v\",j:true})}", &[(b"a", b""), (b"x", b""), (b"k", b"v"), (b"j", b"true")], true),
    (b"{a(x:1.5e3 y:null z:ENUM)}", &[(b"a", b""), (b"x", b"1.5e3"), (b"y", b"null"), (b"z", b"ENUM")], true),
    (b"{b:a}", &[(b"b", b""), (b"a", b"")], true),
    (b"{a@inc(if:false){c}}", &[(b"a", b""), (b"inc", b""), (b"if", b"false"), (b"c", b"")], true),
    (b"{a(x:\"\\u0041\\u0127\\n\")}", &[(b"a", b""), (b"x", b"A\xc4\xa7\n")], true),
    (b"{a(x:\"\\u0000b\")}", &[(b"a", b""), (b"x", b"\x00b")], true),
    (b"{a(x:\"\"\"\n  l1\n   l2\n  \"\"\")}", &[(b"a", b""), (b"x", b"l1\n l2")], true),
    (b"{a(x:\"a\tb\")}", &[], false),
    (b"{a(x:\"\\q\")}", &[], false),
    (b"{}", &[], false),
    (b"type T{a:Int}", &[], false),
    (b"{a # c\n b}", &[(b"a", b""), (b"b", b"")], true),
    (b"{a(x:-1 y:007)}", &[], false),
    (b"{a(x:[])}", &[(b"a", b""), (b"x", b"")], true),
    (b"{a(x:[{k:1}{k:2}])}", &[(b"a", b""), (b"x", b""), (b"k", b"1"), (b"k", b"2")], true),
    (b"{a,b}", &[(b"a", b""), (b"b", b"")], true),
    (b"{a(x:\"\xc3\xa9\")}", &[(b"a", b""), (b"x", b"\xc3\xa9")], true),
    (b"\xef\xbb\xbf{a}", &[(b"a", b"")], true),
    (b"{a} x", &[], false),
    (b"subscription{a}", &[(b"a", b"")], true),
    (b"mutation M @d{a}", &[(b"M", b""), (b"d", b""), (b"a", b"")], true),
    (b"{a(x:$1)}", &[(b"a", b""), (b"x", b""), (b"1", b"")], true),
    (b"query($v:[Int!]!){a}", &[(b"v", b""), (b"Int", b""), (b"a", b"")], true),
    (b"{on}", &[(b"on", b"")], true),
    (b"{a(x:true true:1)}", &[(b"a", b""), (b"x", b"true"), (b"true", b"1")], true),
    (b"{a}\x00junk", &[], false),
    (b"query A{a} query B{b}", &[(b"A", b""), (b"a", b""), (b"B", b""), (b"b", b"")], true),
    (b"{a:b(c:\"\")}", &[(b"a", b""), (b"b", b""), (b"c", b"")], true),
    (b"{a(x:\"\\u00zz\")}", &[], false),
    (b"{a(x:\"a\\/b\\\"\")}", &[(b"a", b""), (b"x", b"a/b\"")], true),
    (b"{a(x:-0.5E-3)}", &[(b"a", b""), (b"x", b"-0.5E-3")], true),
    (b"{a(x:.5)}", &[], false),
    (b"{a&b}", &[], false),
    (b"{fragment}", &[(b"fragment", b"")], true),
    (b"query query{a}", &[(b"query", b""), (b"a", b"")], true),
    (b"{a(x:nullx)}", &[(b"a", b""), (b"x", b"nullx")], true),
    (b"{a(x:\"\"\" a\\\"\"\" \"\"\")}", &[(b"a", b""), (b"x", b" a\"\"\" ")], true),
    (b"{...F} fragment F on T{a}", &[(b"F", b""), (b"F", b""), (b"T", b""), (b"a", b"")], true),
    (b"{...on T{a}}", &[(b"T", b""), (b"a", b"")], true),
    (b"{...on}", &[], false),
];

/// Decodes the pieces. Goes on after an error, which must stay the same.
fn run_pieces(limits: Limits, pieces: &[&[u8]]) -> (Fields, Option<u64>, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = GraphQl::new();
    let mut pushed = Ok(());
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed);
        pushed = result;
    }
    assert_eq!(sink.fields, [], "nothing is known before the end");
    let stopped_at = decoder.stopped_at();
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, stopped_at, outcome)
}

fn run_with(limits: Limits, input: &[u8]) -> (Fields, Outcome) {
    let (fields, _, outcome) = run_pieces(limits, &[input]);
    (fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(Limits::default(), input)
}

/// The value of `x` in `{a(x:` value `)}`.
#[track_caller]
fn value(text: &str) -> String {
    let (mut fields, outcome) = run(format!("{{a(x:{text})}}").as_bytes());
    assert_eq!(outcome, Outcome::Complete, "{text}");
    assert_eq!(fields.len(), 2, "{text}");
    assert_eq!(fields[0], (b"a".to_vec(), vec![]));
    assert_eq!(fields[1].0, b"x");
    String::from_utf8(fields.remove(1).1).unwrap()
}

/// Where the input is malformed. It must have no field then.
#[track_caller]
fn malformed_at(input: &[u8]) -> u64 {
    match run(input) {
        (fields, Outcome::Malformed { offset }) if fields.is_empty() => offset,
        other => panic!("{:?}: {other:?}", input.escape_ascii().to_string()),
    }
}

#[test]
fn the_examples_of_the_text() {
    for (input, fields, is_complete) in EXAMPLES {
        let (found, outcome) = run(input);
        let expected: Fields = fields
            .iter()
            .map(|(a, b)| (a.to_vec(), b.to_vec()))
            .collect();
        let input = input.escape_ascii();
        assert_eq!(found, expected, "{input}");
        assert_eq!(outcome == Outcome::Complete, *is_complete, "{input}");
        assert_eq!(
            matches!(outcome, Outcome::Malformed { .. }),
            !is_complete,
            "{input}"
        );
    }
}

#[test]
fn a_default_value_has_the_name_of_its_type() {
    assert_eq!(
        run(b"query Q($v:Int=5){a(x:$v)}"),
        (
            kv(&[
                ("Q", ""),
                ("v", ""),
                ("Int", "5"),
                ("a", ""),
                ("x", ""),
                ("v", "")
            ]),
            Outcome::Complete
        )
    );
}

#[test]
fn keys_of_an_object_are_names() {
    assert_eq!(
        run(br#"{a(x:{k:"v",j:true})}"#),
        (
            kv(&[("a", ""), ("x", ""), ("k", "v"), ("j", "true")]),
            Outcome::Complete
        )
    );
}

#[test]
fn a_block_string_loses_its_indentation() {
    for (text, expected) in [
        ("\n  l1\n   l2\n  ", "l1\n l2"),
        ("", ""),
        ("a", "a"),
        // The first line does not count and keeps its spaces.
        ("  a\n  b\n    c", "  a\nb\n  c"),
        ("\r\n  a\r  b\r\n\r\n  c\r", "a\nb\n\nc"),
        ("\n\ta\n b", "a\nb"),
        // Blank lines count for nothing, and lose at most what they have.
        ("a\n \n    b\n      \n    c", "a\n\nb\n  \nc"),
        ("\n \n\t\n  a\n\n \n", "a"),
        ("\n \n", ""),
        (r"\n\u0041\ b", r"\n\u0041\ b"),
        (r#"a"b""c\""d\\"""e"#, r#"a"b""c\""d\"""e"#),
    ] {
        assert_eq!(value(&format!("\"\"\"{text}\"\"\"")), expected, "{text:?}");
    }
}

#[test]
fn escapes_are_decoded() {
    for (text, expected) in [
        (r"\u0127", "ħ"),
        (r"\u0100x", "Āx"),
        (r"\u20AC\u20ac", "€€"),
        (r#"\"\\\/\n\t\r\b\f"#, "\"\\/\n\t\r\x08\x0c"),
        (r"\u0000b", "\0b"),
        (r"\ud83d\ude00", "\u{1f600}"),
        (r"\ud83d", "\u{fffd}"),
        (r"\ude00x", "\u{fffd}x"),
        (r"\ud83dx", "\u{fffd}x"),
        (r"\ud83d\n", "\u{fffd}\n"),
        (r"\ud83d\u0041", "\u{fffd}A"),
        (r"\ud83d\ud83d\ude00", "\u{fffd}\u{1f600}"),
    ] {
        assert_eq!(value(&format!("\"{text}\"")), expected, "{text}");
    }
}

#[test]
fn bytes_from_0x7f_on_are_passed_on_in_strings() {
    for quotes in [&b"\""[..], b"\"\"\""] {
        let input = [b"{a(x:", quotes, b"\x7f\xff\xc3", quotes, b")}"].concat();
        let (fields, outcome) = run(&input);
        assert_eq!(outcome, Outcome::Complete);
        assert_eq!(fields[1], (b"x".to_vec(), b"\x7f\xff\xc3".to_vec()));
    }
}

#[test]
fn control_bytes_in_strings_are_malformed() {
    for byte in 0..b' ' {
        let input = [b"{a(x:\"", &[byte][..], b"\")}"].concat();
        assert_eq!(malformed_at(&input), 6, "{byte}");
        let input = [b"{a(x:\"\"\"b", &[byte][..], b"\"\"\")}"].concat();
        if matches!(byte, b'\t' | b'\n' | b'\r') {
            assert_eq!(run(&input).1, Outcome::Complete, "{byte}");
        } else {
            assert_eq!(malformed_at(&input), 9, "{byte}");
        }
    }
}

#[test]
fn a_syntax_error_leaves_no_field() {
    for (input, offset) in [
        (&b""[..], 0),
        (b"{}", 1),
        (b"{a} x", 4),
        (b"{...on}", 6),
        (b"{a(x:.5)}", 6),
        (b"{a&b}", 2),
        (b"type T{a:Int}", 0),
        (b"{a", 2),
        (b"{a(x:\"b", 7),
        (b"{a()}", 3),
        (b"{a(x:1]}", 6),
        (b"{a(x:-b)}", 6),
        (b"{a(x:1.b)}", 7),
        (b"{a(x:1e+b)}", 8),
        (b"{a(x:$ b)}", 6),
        (b"{a(x:\"\\u00g0\")}", 10),
        (b"{a(x:$v:1)}", 7),
        (b"{a:b:c}", 4),
        (b"{a..b}", 4),
        (b"{a}\xef\xbbx", 5),
        (b"query($v:Int=$w){a}", 13),
        (b"query($v:Int=[{k:$w}]){a}", 17),
        (b"query($v:[Int){a}", 13),
        (b"query($v:Int!!){a}", 13),
        (b"query(){a}", 6),
        (b"query Q", 7),
        (b"query Q R{a}", 8),
        (b"fragment on on T{a}", 9),
        (b"fragment F T{a}", 11),
        (b"{... @d}", 7),
        (b"{a{}}", 3),
    ] {
        let text = input.escape_ascii();
        assert_eq!(malformed_at(input), offset, "{text}");
        let length = u64::try_from(input.len()).unwrap();
        let (_, stopped_at, _) = run_pieces(Limits::default(), &[input]);
        // The last name of `{a} x` has not ended before `finish`.
        assert_eq!(
            stopped_at,
            (offset < length && input != b"{a} x").then_some(offset),
            "{text}"
        );
    }
}

#[test]
fn a_nul_outside_a_string_is_malformed() {
    for (input, offset) in [
        (&b"{a}\0junk"[..], 3),
        (b"\0{a}", 0),
        (b"{a\0}", 2),
        (b"{a}#\0", 4),
        (b"{a(x:\"\0\")}", 6),
        (b"{a(x:\"\"\"\0\"\"\")}", 8),
    ] {
        assert_eq!(malformed_at(input), offset, "{input:?}");
    }
}

#[test]
fn the_longest_token_counts() {
    let x = |values: &[&str]| -> Fields {
        let values = values.iter().map(|value| ("x", *value));
        kv(&[("a", "")].into_iter().chain(values).collect::<Vec<_>>())
    };
    for (list, values) in [
        ("007", &["0", "0", "7"][..]),
        ("-01.50", &["-0", "1.50"]),
        ("1e 1.5e 2E5e", &["1", "e", "1.5", "e", "2E5", "e"]),
        ("1e5x", &["1e5", "x"]),
        ("1ex", &["1", "ex"]),
        ("1-2", &["1", "-2"]),
        ("1\"b\"\"c\"\"\"", &["1", "b", "c", ""]),
        ("true1 true", &["true1", "true"]),
    ] {
        let found = run(format!("{{a(x:[{list}])}}").as_bytes());
        assert_eq!(found, (x(values), Outcome::Complete), "{list}");
    }
}

#[test]
fn ignored_bytes_can_stand_between_all_tokens() {
    let gap = "\u{feff} \t,\r\n#\"{\u{feff}\r#x\n";
    let tokens = [
        "query", "Q", "(", "$v", ":", "[", "T", "!", "]", "!", "=", "[", "1", "]", ")", "@", "d",
        "{", "b", ":", "a", "(", "x", ":", "{", "k", ":", "\"s\"", "}", ")", "...", "on", "T", "{",
        "c", "}", "...", "F", "}",
    ];
    let names = ["Q", "v", "T", "d", "b", "a", "x", "k", "T", "c", "F"];
    let mut expected: Vec<_> = names.iter().map(|name| (*name, "")).collect();
    expected[2].1 = "1";
    expected[7].1 = "s";
    for gap in [gap, " "] {
        let input = format!("{gap}{}{gap}", tokens.join(gap));
        assert_eq!(
            run(input.as_bytes()),
            (kv(&expected), Outcome::Complete),
            "{input}"
        );
    }
    assert_eq!(run(b"{a}#").1, Outcome::Complete);
}

#[test]
fn a_keyword_is_a_name_where_a_name_can_stand() {
    for input in [
        "query on($on:on)@on{on:on(on:on)@on ...on on{on}}",
        "fragment fragment on on@on{on}",
        "mutation{query mutation subscription fragment true false null}",
        "query fragment{a} fragment query on fragment{a}",
    ] {
        assert_eq!(run(input.as_bytes()).1, Outcome::Complete, "{input}");
    }
}

#[test]
fn a_later_error_takes_all_fields_back() {
    assert_eq!(malformed_at(b"{a(x:1)} {b} }"), 13);
}

#[test]
fn values_have_the_kind_they_had_in_the_input() {
    struct Kinds(Vec<ValueKind>);
    impl Sink for Kinds {
        fn field(&mut self, _path: &[u8], _value: &[u8], kind: ValueKind) {
            self.0.push(kind);
        }

        fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

        fn external_entity(&mut self, _path: &[u8]) {}
    }
    let mut budget = Budget::new(Limits::default());
    let mut sink = Kinds(vec![]);
    let mut decoder = GraphQl::new();
    let input = br#"{a(x:["1" true false null 1 1.5 ENUM """b"""])}"#;
    decoder.push(input, &mut budget, &mut sink).unwrap();
    assert_eq!(decoder.finish(&mut budget, &mut sink), Outcome::Complete);
    use ValueKind::{Bool, Null, Number, Text};
    assert_eq!(
        sink.0,
        [Text, Text, Bool, Bool, Null, Number, Number, Text, Text]
    );
}

#[test]
fn nesting_up_to_the_depth_limit_is_decoded() {
    let selections = |n: usize| [b"{a".repeat(n), b"}".repeat(n)].concat();
    let lists = |n: usize| [b"{a(x:", &b"[".repeat(n)[..], &b"]".repeat(n), b")}"].concat();
    let types = |n: usize| {
        [
            b"query(",
            &b"$v:"[..],
            &b"[".repeat(n),
            b"T",
            &b"]".repeat(n),
            b"){a}",
        ]
        .concat()
    };
    for (input, fields) in [(selections(40), 40), (lists(38), 2), (types(39), 3)] {
        let (found, outcome) = run(&input);
        assert_eq!((found.len(), outcome), (fields, Outcome::Complete));
    }
    for input in [selections(41), b"{a".repeat(41), lists(39), types(40)] {
        assert_eq!(run(&input).1, Outcome::Incomplete(LimitKind::Depth));
    }
}

#[test]
fn a_limit_keeps_what_was_found_before() {
    let one = |limits: Limits, input: &[u8], fields: &[(&str, &str)], kind| {
        let expected = (kv(fields), Outcome::Incomplete(kind));
        assert_eq!(
            run_with(limits, input),
            expected,
            "{}",
            input.escape_ascii()
        );
    };
    let default = Limits::default();
    let depth = Limits {
        depth: 1,
        ..default
    };
    one(
        depth,
        b"{a b{c}}",
        &[("a", ""), ("b", "")],
        LimitKind::Depth,
    );
    let fields = Limits {
        fields: 2,
        ..default
    };
    one(
        fields,
        b"{a b c d}",
        &[("a", ""), ("b", "")],
        LimitKind::Fields,
    );
    // The third name is only counted at the end.
    one(
        fields,
        b"{a b c}",
        &[("a", ""), ("b", "")],
        LimitKind::Fields,
    );
    let output = Limits {
        output_bytes: 4,
        ..default
    };
    one(
        output,
        b"{a(x:\"bc\" y:1)}",
        &[("a", ""), ("x", "bc")],
        LimitKind::Output,
    );
    let body = |body_bytes| Limits {
        body_bytes,
        ..default
    };
    let kind = LimitKind::Body;
    one(body(5), b"{a b c}", &[("a", ""), ("b", "")], kind);
    one(body(8), b"{a(x:1234)}", &[("a", ""), ("x", "")], kind);
    one(body(8), b"{a(x:[1,2])}", &[("a", ""), ("x", "1")], kind);
}

#[test]
fn a_string_cut_by_a_limit_is_reported_up_to_there() {
    for (text, cut, expected) in [
        (r#""bc\u0041d""#, 1, ""),
        (r#""bc\u0041d""#, 3, "bc"),
        (r#""bc\u0041d""#, 7, "bc"),
        (r#""bc\u0041d""#, 9, "bcA"),
        (r#""b\ud83d\ude00""#, 9, "b"),
        (r#""b\ud83d\ude00""#, 14, "b\u{1f600}"),
        ("\"\"\"b\\\"\"\"c\"\"\"", 5, "b"),
        ("\"\"\"b\\\"\"\"c\"\"\"", 9, "b\"\"\"c"),
        // The indentation is not known before the end, only that of 0.
        ("\"\"\"b\n  c\n d\"\"\"", 8, "b"),
        ("\"\"\"b\nc\n  d\"\"\"", 10, "b\nc\n  d"),
        ("\"\"\"\n  c\n d\"\"\"", 7, ""),
    ] {
        let input = format!("{{a(x:{text})}}");
        let bytes = u64::try_from(cut).unwrap() + 5;
        let body = Limits {
            body_bytes: bytes,
            ..Limits::default()
        };
        let work = Limits {
            work_bytes: bytes,
            ..Limits::default()
        };
        for (limits, kind) in [(body, LimitKind::Body), (work, LimitKind::Work)] {
            assert_eq!(
                run_with(limits, input.as_bytes()),
                (kv(&[("a", ""), ("x", expected)]), Outcome::Incomplete(kind)),
                "{input:?} {cut}"
            );
        }
    }
}

#[test]
fn a_cut_string_that_cannot_stand_there_is_not_reported() {
    let limits = Limits {
        body_bytes: 5,
        ..Limits::default()
    };
    let found = run_with(limits, b"{a \"bcd\"}");
    assert_eq!(
        found,
        (kv(&[("a", "")]), Outcome::Incomplete(LimitKind::Body))
    );
}

#[test]
fn a_limit_counts_more_than_malformed_input() {
    let limits = Limits {
        body_bytes: 6,
        ..Limits::default()
    };
    let input = b"{a} x {b}";
    let found = run_pieces(limits, &[input]);
    assert_eq!(
        found,
        (vec![], Some(4), Outcome::Incomplete(LimitKind::Body))
    );
}

#[test]
fn every_limit_ends_with_incomplete() {
    // `layers` is never charged: only nested decoding uses it. All other limits are here.
    let default = Limits::default();
    // A value is never longer than its source, so only a ratio of 0 can be hit.
    let long = format!("{{a(x:\"{}\")}}", "b".repeat(65 * 1024));
    for (limits, input, kind) in [
        (
            Limits {
                body_bytes: 3,
                ..default
            },
            "{a b}",
            LimitKind::Body,
        ),
        (
            Limits {
                depth: 1,
                ..default
            },
            "{a{b}}",
            LimitKind::Depth,
        ),
        (
            Limits {
                fields: 1,
                ..default
            },
            "{a b}",
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 1,
                ..default
            },
            "{a b}",
            LimitKind::Output,
        ),
        (
            Limits {
                ratio: 0,
                ..default
            },
            &long,
            LimitKind::Ratio,
        ),
        (
            Limits {
                work_bytes: 3,
                ..default
            },
            "{a b}",
            LimitKind::Work,
        ),
    ] {
        assert_eq!(
            run_with(default, input.as_bytes()).1,
            Outcome::Complete,
            "{kind:?}"
        );
        let (fields, outcome) = run_with(limits, input.as_bytes());
        assert_eq!(outcome, Outcome::Incomplete(kind));
        assert!(!fields.is_empty(), "{kind:?}");
    }
    let layers = Limits {
        layers: 0,
        ..default
    };
    assert_eq!(run_with(layers, b"{a}").1, Outcome::Complete);
}

#[test]
fn names_and_values_count_as_output() {
    // Twice `xy` with a value of one byte, and `a`.
    for (output_bytes, is_enough) in [(6, false), (7, true)] {
        let limits = Limits {
            output_bytes,
            ..Limits::default()
        };
        let (_, outcome) = run_with(limits, b"{a(xy:[1,2])}");
        assert_eq!(outcome == Outcome::Complete, is_enough);
    }
}

#[test]
fn a_long_name_before_many_short_values_is_not_a_ratio() {
    let input = format!("{{a({}:[1{}])}}", "k".repeat(500), ",1".repeat(1999));
    let (fields, outcome) = run(input.as_bytes());
    assert_eq!((fields.len(), outcome), (2001, Outcome::Complete));
}

#[test]
fn an_enter_has_a_leave() {
    for input in [
        "{a(x:[{k:1}])}",
        "{a(x:[{k:1",
        "{a(x:[{k:]",
        "{a(x:[{k:[1",
        "query($v:[[T",
        "query($v:[[T}",
        "{a(x:[{k:\"b",
    ] {
        for fields in [1, 100] {
            let mut budget = Budget::new(Limits {
                depth: 5,
                fields,
                ..Limits::default()
            });
            budget.enter().unwrap();
            let mut sink = Collect::default();
            let mut decoder = GraphQl::new();
            let _ = decoder.push(input.as_bytes(), &mut budget, &mut sink);
            let _ = decoder.finish(&mut budget, &mut sink);
            // After the limit was hit, `enter` always fails. Only this output still has the depth.
            let state = format!("{budget:?}");
            assert!(state.contains(" depth: 1, depth_hit: "), "{input}: {state}");
        }
    }
}

/// Inputs whose tokens, escapes and line breaks can be cut anywhere.
const TO_CUT: &[&[u8]] = &[
    b"{a(x:[\"\\ud83d\\ude00\\ud83d\\u0041\\n\\ud83d\"-1.5e+3 1e 1.5ex 007 nullx $v1])}",
    b"{a(x:\"\"\" b\r\n   c\\\"\"\"\"d\"\"\\\r  \"e\\\\ \"\"\" y:\"\")...on T@d(z:{k:[]}){b}...F}",
    b"\xef\xbb\xbf#c\xef\r\nquery Q($v:[T!]!=[1,true])@d{b:a}#",
    b"{a(x:1e+b)}",
    b"{a(x:\"\\u00g0\")}",
    b"{a}\xef\xbbx",
    b"{a}..x",
];

fn to_cut() -> impl Iterator<Item = &'static [u8]> {
    EXAMPLES
        .iter()
        .map(|(input, ..)| *input)
        .chain(TO_CUT.iter().copied())
}

/// The input as a whole must give the same as all of its pieces.
fn assert_cuts_change_nothing(limits: Limits, input: &[u8]) {
    let whole = run_pieces(limits, &[input]);
    let text = input.escape_ascii();
    for at in 0..=input.len() {
        let (start, end) = input.split_at(at);
        let pieces = run_pieces(limits, &[b"", start, b"", end, b""]);
        assert_eq!(pieces, whole, "{text}: cut at {at}, {limits:?}");
    }
    let single: Vec<_> = input.chunks(1).collect();
    assert_eq!(run_pieces(limits, &single), whole, "{text}: {limits:?}");
}

#[test]
fn every_split_gives_the_same_fields() {
    for input in to_cut() {
        assert_cuts_change_nothing(Limits::default(), input);
    }
    assert_eq!(run(TO_CUT[0]).1, Outcome::Complete);
    assert_eq!(run(TO_CUT[1]).1, Outcome::Complete);
    assert_eq!(run(TO_CUT[2]).1, Outcome::Complete);
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    let default = Limits::default();
    for input in to_cut() {
        for n in 0..12_u8 {
            for limits in [
                Limits {
                    depth: n.into(),
                    ..default
                },
                Limits {
                    fields: n.into(),
                    ..default
                },
                Limits {
                    output_bytes: n.into(),
                    ..default
                },
                Limits {
                    fields: n.into(),
                    body_bytes: 20,
                    ..default
                },
            ] {
                assert_cuts_change_nothing(limits, input);
            }
        }
        for n in 0..=input.len() {
            let n = u64::try_from(n).unwrap();
            assert_cuts_change_nothing(
                Limits {
                    body_bytes: n,
                    ..default
                },
                input,
            );
            assert_cuts_change_nothing(
                Limits {
                    work_bytes: n,
                    ..default
                },
                input,
            );
        }
    }
}
