mod common;

use common::{Collect, Fields, JSON_DOES_NOT_FIT, JSON_ENDS_TOO_EARLY, kv};
use oas_decode::{Budget, Decoder, Json, LimitKind, Limits, Outcome, Sink, Skipped, ValueKind};

fn run_with(root: &[u8], limits: Limits, input: &[u8]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Json::new(root);
    let pushed = decoder.push(input, &mut budget, &mut sink);
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(b"json", Limits::default(), input)
}

fn value(input: &[u8]) -> Vec<u8> {
    let (mut fields, outcome) = run(input);
    assert_eq!(outcome, Outcome::Complete, "{input:?}");
    assert_eq!(fields.len(), 1, "{input:?}");
    fields.remove(0).1
}

#[test]
fn keys_are_joined_and_arrays_add_nothing() {
    assert_eq!(
        run(br#"{"a":{"b":[1,"x"]}}"#),
        (
            kv(&[("json.a.b", "1"), ("json.a.b", "x")]),
            Outcome::Complete
        )
    );
}

#[test]
fn the_path_goes_back_when_a_value_ends() {
    assert_eq!(
        run(br#"{"a":{"b":1,"c":[[{"d":2},3],{}],"e":{}},"f":4}"#),
        (
            kv(&[
                ("json.a.b", "1"),
                ("json.a.c.d", "2"),
                ("json.a.c", "3"),
                ("json.f", "4")
            ]),
            Outcome::Complete
        )
    );
}

#[test]
fn every_occurrence_is_reported() {
    assert_eq!(
        run(br#"{"a":1,"a":2}"#).0,
        kv(&[("json.a", "1"), ("json.a", "2")])
    );
}

#[test]
fn a_value_without_a_key_has_the_root_as_path() {
    assert_eq!(run(b"\"x\"").0, kv(&[("json", "x")]));
    assert_eq!(run(b"[1]").0, kv(&[("json", "1")]));
}

#[test]
fn an_empty_key_adds_nothing_to_the_path() {
    assert_eq!(
        run(br#"{"":1,"a":{"":2,"":{"b":3}},"c":""}"#),
        (
            kv(&[
                ("json", "1"),
                ("json.a", "2"),
                ("json.a.b", "3"),
                ("json.c", "")
            ]),
            Outcome::Complete
        )
    );
}

#[test]
fn an_empty_root_adds_no_dot() {
    assert_eq!(
        run_with(b"", Limits::default(), br#"{"a":{"b":1}}"#).0,
        kv(&[("a.b", "1")])
    );
}

#[test]
fn escapes_are_decoded_in_keys_and_values() {
    assert_eq!(run(br#"{"a":"\u003cb\u003e"}"#).0, kv(&[("json.a", "<b>")]));
    assert_eq!(
        run(br#"{"\u0061\n":"x\"\\\/\b\f\n\r\ty"}"#).0,
        kv(&[("json.a\n", "x\"\\/\x08\x0c\n\r\ty")])
    );
    assert_eq!(
        value(br#""\u0000\u00e9\u20AC""#),
        "\0\u{e9}\u{20ac}".as_bytes()
    );
}

#[test]
fn a_surrogate_pair_is_one_character() {
    assert_eq!(value(br#""\ud83d\ude00""#), "\u{1f600}".as_bytes());
}

#[test]
fn lone_surrogate_becomes_replacement_character() {
    assert_eq!(value(br#""\ud800""#), "\u{fffd}".as_bytes());
    assert_eq!(value(br#""\udc00""#), "\u{fffd}".as_bytes());
}

#[test]
fn what_follows_a_lone_surrogate_is_kept() {
    assert_eq!(value(br#""\ud800'x""#), "\u{fffd}'x".as_bytes());
    assert_eq!(value(br#""\ud800\n""#), "\u{fffd}\n".as_bytes());
    assert_eq!(value(br#""\ud800\u0027""#), "\u{fffd}'".as_bytes());
    assert_eq!(
        value(br#""\ud800\ud83d\ude00""#),
        "\u{fffd}\u{1f600}".as_bytes()
    );
}

#[test]
fn invalid_utf8_is_passed_on() {
    assert_eq!(value(b"\"\xff\""), b"\xff");
    assert_eq!(
        run(b"{\"\xc3\":1}").0,
        vec![(b"json.\xc3".to_vec(), b"1".to_vec())]
    );
}

#[test]
fn control_bytes_in_strings_are_passed_on() {
    assert_eq!(
        run(b"\"a\0b\n\t\x7f\""),
        (
            vec![(b"json".to_vec(), b"a\0b\n\t\x7f".to_vec())],
            Outcome::Malformed { offset: 2 }
        )
    );
    assert_eq!(
        run(b"{\"k\0\":\"\0\"}"),
        (
            vec![(b"json.k\0".to_vec(), b"\0".to_vec())],
            Outcome::Malformed { offset: 3 }
        )
    );
}

#[test]
fn literals_and_numbers_are_reported_as_written() {
    assert_eq!(
        run(br#"{"a":true,"b":null,"c":false}"#).0,
        kv(&[("json.a", "true"), ("json.b", "null"), ("json.c", "false")])
    );
    for number in ["0", "-0", "12", "-1.50", "1e5", "1E+05", "0.1e-10"] {
        assert_eq!(
            run(format!("[{number}]").as_bytes()),
            (kv(&[("json", number)]), Outcome::Complete)
        );
    }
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
    let mut decoder = Json::new(b"json");
    decoder
        .push(br#"["1",true,false,null,1] 2"#, &mut budget, &mut sink)
        .unwrap();
    let _ = decoder.finish(&mut budget, &mut sink);
    use ValueKind::{Bool, Null, Number, Text};
    assert_eq!(sink.0, [Text, Bool, Bool, Null, Number, Number]);
}

#[test]
fn whitespace_and_comments_are_skipped() {
    assert_eq!(
        run(b" /* \" * **/ {\t\"a\"\n:\r1 // }\n\x0b,\x0c\"b\"/**/:[ ] , \"c\":2/**/} // end"),
        (kv(&[("json.a", "1"), ("json.c", "2")]), Outcome::Complete)
    );
}

#[test]
fn what_was_found_before_malformed_input_stays() {
    assert_eq!(
        run(br#"{"a":1} x"#),
        (kv(&[("json.a", "1")]), Outcome::Malformed { offset: 8 })
    );
}

/// C++ takes them as valid, whatever stands between them.
#[test]
fn several_values_are_complete() {
    for input in [
        "{\"a\":1}\n{\"b\":2}\n",
        "{\"a\":1}{\"b\":2}",
        "{\"a\":1} /**/ {\"b\":2} // x",
    ] {
        assert_eq!(
            run(input.as_bytes()),
            (kv(&[("json.a", "1"), ("json.b", "2")]), Outcome::Complete),
            "{input}"
        );
    }
    assert_eq!(
        run(b"01-2\"x\"true"),
        (
            kv(&[
                ("json", "0"),
                ("json", "1"),
                ("json", "-2"),
                ("json", "x"),
                ("json", "true")
            ]),
            Outcome::Complete
        )
    );
    // The error is in a later value.
    for (input, offset) in [
        (&br#"{"a":1} {"b":2} x"#[..], 16),
        (br#"{"a":1} {"b":2},{"#, 15),
        (br#"{"a":1} {"b":2} {"#, 17),
    ] {
        assert_eq!(
            run(input),
            (
                kv(&[("json.a", "1"), ("json.b", "2")]),
                Outcome::Malformed { offset }
            ),
            "{input:?}"
        );
    }
}

#[test]
fn the_offset_is_the_first_byte_that_does_not_fit() {
    for &(input, offset) in JSON_DOES_NOT_FIT {
        assert_eq!(run(input).1, Outcome::Malformed { offset }, "{input:?}");
    }
}

#[test]
fn input_that_ends_too_early_is_malformed_at_its_end() {
    for input in JSON_ENDS_TOO_EARLY {
        let offset = u64::try_from(input.len()).unwrap();
        assert_eq!(
            run(input.as_bytes()).1,
            Outcome::Malformed { offset },
            "{input:?}"
        );
    }
}

#[test]
fn an_unfinished_string_is_not_reported() {
    assert_eq!(run(b"[1,\"x").0, kv(&[("json", "1")]));
}

#[test]
fn input_after_a_malformed_byte_is_ignored() {
    let mut budget = Budget::new(Limits::default());
    let mut sink = Collect::default();
    let mut decoder = Json::new(b"json");
    for piece in [&b"[1,x"[..], b"2]", b" 3"] {
        assert_eq!(decoder.push(piece, &mut budget, &mut sink), Ok(()));
    }
    assert_eq!(
        decoder.finish(&mut budget, &mut sink),
        Outcome::Malformed { offset: 3 }
    );
    assert_eq!(sink.fields, kv(&[("json", "1")]));
}

#[test]
fn nesting_up_to_the_depth_limit_is_decoded() {
    let nested = |n: usize| [b"[".repeat(n), b"1".to_vec(), b"]".repeat(n)].concat();
    assert_eq!(run(&nested(40)), (kv(&[("json", "1")]), Outcome::Complete));
    assert_eq!(
        run(&nested(41)),
        (vec![], Outcome::Incomplete(LimitKind::Depth))
    );
    assert_eq!(
        run(&b"[".repeat(41)).1,
        Outcome::Incomplete(LimitKind::Depth)
    );
}

#[test]
fn siblings_do_not_add_to_the_depth() {
    let limits = Limits {
        depth: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b"json", limits, br#"[{},[],{"a":1}]"#),
        (kv(&[("json.a", "1")]), Outcome::Complete)
    );
}

#[test]
fn every_end_gives_the_depth_back() {
    for input in ["[[", "[[x", "[[1]]", "[[[", "[{\"a\":1,\"b\":2"] {
        let mut budget = Budget::new(Limits {
            depth: 3,
            fields: 1,
            ..Limits::default()
        });
        budget.enter().unwrap();
        let mut sink = Collect::default();
        let mut decoder = Json::new(b"json");
        let _ = decoder.push(input.as_bytes(), &mut budget, &mut sink);
        let outcome = decoder.finish(&mut budget, &mut sink);
        let is_too_deep = outcome == Outcome::Incomplete(LimitKind::Depth);
        assert_eq!(is_too_deep, input == "[[[", "{input:?}");
        // After the depth limit was hit, `enter` always fails. Only this output still has the depth.
        let state = format!("{budget:?}");
        assert!(
            state.contains(" depth: 1, depth_hit: "),
            "{input:?}: {state}"
        );
    }
}

#[test]
fn the_field_limit_keeps_what_was_found() {
    let limits = Limits {
        fields: 2,
        ..Limits::default()
    };
    let found = kv(&[("json", "1"), ("json", "2")]);
    assert_eq!(
        run_with(b"json", limits, b"[1,2]"),
        (found.clone(), Outcome::Complete)
    );
    assert_eq!(
        run_with(b"json", limits, b"[1,2,3,4]"),
        (found.clone(), Outcome::Incomplete(LimitKind::Fields))
    );
    assert_eq!(
        run_with(b"json", limits, b"1 2 3"),
        (found, Outcome::Incomplete(LimitKind::Fields))
    );
}

#[test]
fn paths_and_values_count_as_output() {
    let limits = Limits {
        output_bytes: 13,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b"json", limits, br#"{"a":[1,2]}"#).1,
        Outcome::Incomplete(LimitKind::Output)
    );
    let limits = Limits {
        output_bytes: 14,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b"json", limits, br#"{"a":[1,2]}"#).1,
        Outcome::Complete
    );
}

#[test]
fn a_long_path_before_many_short_values_is_not_a_ratio() {
    let input = format!("{{\"{}\":[1{}]}}", "k".repeat(500), ",1".repeat(1999));
    let (fields, outcome) = run(input.as_bytes());
    assert_eq!((fields.len(), outcome), (2000, Outcome::Complete));
}

#[test]
fn a_string_cut_by_a_limit_is_reported_up_to_there() {
    let input = br#"{"a":1,"b":"x\u0041yz"}"#;
    let body = Limits {
        body_bytes: 20,
        ..Limits::default()
    };
    let work = Limits {
        work_bytes: 20,
        ..Limits::default()
    };
    for (limits, kind) in [(body, LimitKind::Body), (work, LimitKind::Work)] {
        assert_eq!(
            run_with(b"json", limits, input),
            (
                kv(&[("json.a", "1"), ("json.b", "xAy")]),
                Outcome::Incomplete(kind)
            )
        );
    }
}

#[test]
fn an_unfinished_escape_or_pair_at_a_limit_is_left_out() {
    let input = br#""x\ud83d\ude00y""#;
    for (body_bytes, found) in [(3, "x"), (6, "x"), (8, "x"), (13, "x"), (14, "x\u{1f600}")] {
        let limits = Limits {
            body_bytes,
            ..Limits::default()
        };
        assert_eq!(
            run_with(b"json", limits, input),
            (kv(&[("json", found)]), Outcome::Incomplete(LimitKind::Body)),
            "{body_bytes}"
        );
    }
}

#[test]
fn input_as_long_as_the_body_limit_is_complete() {
    let limits = Limits {
        body_bytes: 5,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b"json", limits, b"[1,2]"),
        (kv(&[("json", "1"), ("json", "2")]), Outcome::Complete)
    );
}

#[test]
fn a_limit_counts_more_than_malformed_input() {
    let limits = Limits {
        body_bytes: 3,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b"json", limits, b"1 x 2"),
        (kv(&[("json", "1")]), Outcome::Incomplete(LimitKind::Body))
    );
}

#[test]
fn a_string_without_escapes_is_not_copied() {
    struct Pointers(Vec<*const u8>);
    impl Sink for Pointers {
        fn field(&mut self, _path: &[u8], value: &[u8], _kind: ValueKind) {
            self.0.push(value.as_ptr());
        }

        fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

        fn external_entity(&mut self, _path: &[u8]) {}
    }
    let input = br#"["abc",12]"#;
    let mut budget = Budget::new(Limits::default());
    let mut sink = Pointers(vec![]);
    let mut decoder = Json::new(b"json");
    decoder.push(input, &mut budget, &mut sink).unwrap();
    assert_eq!(sink.0, [input[2..].as_ptr(), input[7..].as_ptr()]);
}

#[test]
fn the_byte_that_does_not_fit_is_known_also_after_a_limit() {
    let limits = Limits {
        body_bytes: 4,
        ..Limits::default()
    };
    for (input, stopped_at) in [
        (&b"[1 2]"[..], Some(3)),
        (b"1 2 3", None),
        (b"[1,2 3]", None),
    ] {
        let mut budget = Budget::new(limits);
        let mut sink = Collect::default();
        let mut decoder = Json::new(b"");
        assert_eq!(
            decoder.push(input, &mut budget, &mut sink),
            Err(LimitKind::Body)
        );
        assert_eq!(decoder.stopped_at(), stopped_at, "{input:?}");
    }
}

/// C++ reports an error for them, so that the source is examined too.
#[test]
fn a_control_byte_in_a_string_is_malformed_but_decoding_goes_on() {
    for (input, fields, offset) in [
        (&b"{\"a\":\"x\ny\"}"[..], kv(&[("json.a", "x\ny")]), 7),
        (
            b"{\"a\nb\":1,\"c\":\"\x1f\"}",
            kv(&[("json.a\nb", "1"), ("json.c", "\x1f")]),
            3,
        ),
        // The first byte that does not fit counts, whatever the reason.
        (b"[1 \"\n\"]", kv(&[("json", "1")]), 3),
        (b"1 \"\n\"", kv(&[("json", "1"), ("json", "\n")]), 3),
        (b"\"\n\" 1", kv(&[("json", "\n"), ("json", "1")]), 1),
        (b"[\"\n", kv(&[]), 2),
        (b"\"\\n\n\"", kv(&[("json", "\n\n")]), 3),
        (b"\"a\nb\x01\\n\x02\"", kv(&[("json", "a\nb\x01\n\x02")]), 2),
    ] {
        assert_eq!(
            run(input),
            (fields, Outcome::Malformed { offset }),
            "{input:?}"
        );
    }
}

#[test]
fn exactly_the_bytes_below_the_space_are_control_bytes() {
    for byte in (0x00..=0x20).chain([0x7f]) {
        let outcome = if byte < 0x20 {
            Outcome::Malformed { offset: 1 }
        } else {
            Outcome::Complete
        };
        assert_eq!(
            run(&[b'"', byte, b'"']),
            (vec![(b"json".to_vec(), vec![byte])], outcome),
            "{byte:#04x}"
        );
    }
}

#[test]
fn control_bytes_outside_strings_are_whitespace() {
    assert_eq!(
        run(b"[1,\n\t2 /*\x01*/]"),
        (kv(&[("json", "1"), ("json", "2")]), Outcome::Complete)
    );
}

/// C++ reports an error for them and finds nothing.
#[test]
fn json_of_one_byte_is_decoded_and_malformed() {
    assert_eq!(
        run(b"1"),
        (kv(&[("json", "1")]), Outcome::Malformed { offset: 1 })
    );
    assert_eq!(run(b"1 "), (kv(&[("json", "1")]), Outcome::Complete));
}

#[test]
fn json_knows_an_error_before_its_end() {
    for (input, is_malformed) in [
        (&b"[1}"[..], true),
        (b"\"\n", true),
        (b"\"\n\"", true),
        (b"{\"a\":", false),
        (b"{\"a\":1}", false),
        (b"", false),
        (b"1", false),
        // C++ takes several values as valid.
        (b"1 2", false),
    ] {
        let mut budget = Budget::new(Limits::default());
        let mut decoder = Json::new(b"");
        assert_eq!(
            decoder.push(input, &mut budget, &mut Collect::default()),
            Ok(())
        );
        assert_eq!(decoder.is_malformed(), is_malformed, "{input:?}");
    }
}
