#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, Php, Sink, Skipped, ValueKind};

fn run_pieces(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Php::new();
    let mut pushed = Ok(());
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed);
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run_with(limits: Limits, input: &[u8]) -> (Fields, Outcome) {
    run_pieces(limits, &[input])
}

fn run(input: &str) -> (Fields, Outcome) {
    run_with(Limits::default(), input.as_bytes())
}

fn malformed(offset: u64) -> Outcome {
    Outcome::Malformed { offset }
}

/// An example line of `docs/behaviour/php.md`.
struct Example {
    line: &'static str,
    input: Vec<u8>,
    fields: Fields,
    is_malformed: bool,
}

/// Reads a text in quotes at the start and returns what follows it.
fn quoted(line: &str) -> (Vec<u8>, &str) {
    let mut out = Vec::new();
    let mut chars = line.strip_prefix('"').unwrap().chars();
    loop {
        match chars.next().unwrap() {
            '"' => return (out, chars.as_str()),
            '\\' => match chars.next().unwrap() {
                'x' => {
                    let digits: String = chars.by_ref().take(2).collect();
                    out.push(u8::from_str_radix(&digits, 16).unwrap());
                }
                'n' => out.push(b'\n'),
                'r' => out.push(b'\r'),
                't' => out.push(b'\t'),
                byte @ ('\\' | '"') => out.push(u8::try_from(byte).unwrap()),
                other => panic!("{line}: {other}"),
            },
            char => out.extend_from_slice(char.to_string().as_bytes()),
        }
    }
}

fn examples() -> Vec<Example> {
    let text = include_str!("../../../docs/behaviour/php.md");
    let (_, examples) = text.split_once("```text\n").unwrap();
    let (examples, _) = examples.split_once("```").unwrap();
    let example = |line: &'static str| {
        let (input, rest) = quoted(line);
        let mut rest = rest.strip_prefix(" => ").unwrap();
        let mut fields = Vec::new();
        if let Some(after) = rest.strip_prefix("no field") {
            rest = after;
        } else {
            loop {
                let (path, after) = quoted(rest);
                let (value, after) = quoted(after.strip_prefix(' ').unwrap());
                fields.push((path, value));
                rest = after;
                let Some(after) = rest.strip_prefix(", ") else {
                    break;
                };
                rest = after;
            }
        }
        let (rest, id) = rest.split_once("  [").unwrap_or((rest, "php-]"));
        assert!(id.starts_with("php-") && id.ends_with(']'), "{line}");
        assert!(rest.is_empty() || rest == "; Malformed", "{line}");
        Example {
            line,
            input,
            fields,
            is_malformed: !rest.is_empty(),
        }
    };
    examples.lines().map(example).collect()
}

#[test]
fn the_examples_of_the_text_are_right() {
    let examples = examples();
    assert!(examples.len() >= 90, "{}", examples.len());
    for example in examples {
        let (fields, outcome) = run_with(Limits::default(), &example.input);
        assert_eq!(fields, example.fields, "{}", example.line);
        let is_malformed = outcome != Outcome::Complete;
        assert_eq!(is_malformed, example.is_malformed, "{}", example.line);
    }
}

#[test]
fn elements_have_their_key_as_path() {
    for (input, fields) in [
        (
            r#"a:2:{s:1:"k";i:5;i:7;b:0;}"#,
            &[("k", "5"), ("7", "0")][..],
        ),
        (
            r#"a:1:{i:0;a:1:{i:3;s:1:"y";}}"#,
            &[("0", ""), ("array.3", "y")],
        ),
        (
            r#"O:3:"Foo":1:{s:1:"p";s:1:"v";}"#,
            &[("Foo", ""), ("p", "v")],
        ),
        (r#"s:3:"a\0b";"#, &[("String", "a@b")]),
    ] {
        assert_eq!(run(input), (kv(fields), Outcome::Complete), "{input}");
    }
}

#[test]
fn a_wrong_count_is_malformed_and_reading_goes_on() {
    for (input, fields, offset) in [
        (
            r#"a:5:{i:0;a:1:{i:3;s:1:"y";}}"#,
            &[("0", ""), ("array.3", "y")][..],
            27,
        ),
        // The first byte after the last counted element.
        ("a:1:{i:0;i:1;i:2;i:3;}", &[("0", "1"), ("2", "3")], 13),
        ("a:0:{i:0;i:1;}i:5;", &[("0", "1"), ("Integer", "5")], 5),
        ("a:-1:{}i:5;", &[("Integer", "5")], 6),
        ("a:1:{i:0;}i:5;", &[("0", ""), ("Integer", "5")], 9),
        ("a:2:{i:0;i:1;}", &[("0", "1")], 13),
        ("a:1:{i:0;i:1;", &[("0", "1")], 13),
    ] {
        assert_eq!(run(input), (kv(fields), malformed(offset)), "{input}");
    }
}

#[test]
fn a_class_with_data_is_malformed_at_its_start() {
    let foo = ("Foo", "");
    for (input, fields, offset) in [
        (r#"C:3:"Foo":4:{i:1;}"#, &[foo, ("Integer", "1")][..], 0),
        (
            r#"i:7;C:3:"Foo":4:{i:1;}i:8;"#,
            &[("Integer", "7"), foo, ("Integer", "1"), ("Integer", "8")],
            4,
        ),
        // The Boolean comes after a container in the data.
        (
            r#"C:3:"Foo":10:{a:0:{}b:1;}"#,
            &[foo, ("Boolean", "1"), ("Foo", "a:0:{}b:1;")],
            0,
        ),
        // A key is still open at the end of the data.
        (
            r#"C:3:"Foo":9:{a:1:{i:2;}"#,
            &[foo, ("2", ""), ("Foo", "a:1:{i:2;")],
            0,
        ),
        // A class in the data of a class.
        (
            r#"C:3:"Foo":16:{C:1:"A":4:{i:1;}}i:2;"#,
            &[
                foo,
                ("A", ""),
                ("Integer", "1"),
                ("Foo", r#"C:1:"A":4:{i:1;}"#),
                ("Integer", "2"),
            ],
            0,
        ),
        // The element after the class has its own path again.
        (
            r#"a:1:{i:0;a:2:{i:1;C:3:"Foo":4:{i:1;}i:2;i:3;}}"#,
            &[
                ("0", ""),
                ("array.1", ""),
                foo,
                ("Integer", "1"),
                ("array.2", "3"),
            ],
            18,
        ),
        (r#"C:3:"Foo":-1:{i:1;}"#, &[foo], 0),
    ] {
        assert_eq!(run(input), (kv(fields), malformed(offset)), "{input}");
    }
}

#[test]
fn what_does_not_fit_at_the_top_level_is_malformed() {
    for (input, fields, outcome) in [
        ("}", &[][..], malformed(0)),
        ("a:0:{}b:1;", &[("Boolean", "1")], malformed(6)),
        ("b:1;a:0:{}", &[("Boolean", "1")], Outcome::Complete),
        (
            "a:0:{}i:3;b:1;",
            &[("Integer", "3"), ("Boolean", "1")],
            malformed(10),
        ),
        ("a:0:{}N;a:0:{}", &[("Null", "")], malformed(8)),
        (
            "a:1:{i:0;a:0:{}}b:1;",
            &[("0", ""), ("Boolean", "1")],
            malformed(16),
        ),
    ] {
        assert_eq!(run(input), (kv(fields), outcome), "{input}");
    }
}

#[test]
fn a_length_larger_than_the_input_ends() {
    for input in [
        "s:99999999999:\"",
        "s:99999999999999999999999:\"",
        "s:-99999999999999999999999:\"",
        "C:1:\"A\":99999999999:{",
        "a:99999999999:{",
    ] {
        // A buffer of that size would show as the capacity of the decoder.
        let mut budget = Budget::new(Limits::default());
        let mut decoder = Php::new();
        let mut sink = Collect::default();
        let pushed = decoder.push(input.as_bytes(), &mut budget, &mut sink);
        assert_eq!(pushed, Ok(()));
        let state = format!("{decoder:?}");
        assert!(state.len() < 2000, "{input}: {state}");
        assert!(
            matches!(
                decoder.finish(&mut budget, &mut sink),
                Outcome::Malformed { .. }
            ),
            "{input}"
        );
    }
}

#[test]
fn the_first_byte_that_does_not_fit_ends_reading() {
    for (input, offset) in [
        ("x", 0),
        ("ix", 1),
        ("s:1x:\"a\";", 3),
        ("s: :\"\";", 3),
        ("s:-:\"\";", 3),
        ("s:1 :\"a\";", 3),
        ("s:2:\"a\";", 6),
        ("s:1:\"a\"x", 7),
        ("b:2;", 2),
        ("b:1x;", 3),
        ("a:1:[", 4),
        ("a:1:{b:1;", 5),
        ("O:1:\"A\"x", 7),
        ("i:1;x", 4),
    ] {
        let mut budget = Budget::new(Limits::default());
        let mut sink = Collect::default();
        let mut decoder = Php::new();
        for piece in [input, "i:9;"] {
            let pushed = decoder.push(piece.as_bytes(), &mut budget, &mut sink);
            assert_eq!(pushed, Ok(()));
        }
        assert_eq!(decoder.stopped_at(), Some(offset), "{input}");
        let outcome = decoder.finish(&mut budget, &mut sink);
        assert_eq!(outcome, malformed(offset), "{input}");
        assert!(!sink.fields.contains(&(b"Integer".into(), b"9".into())));
    }
    // Reading goes on after these errors.
    for input in ["}", "a:0:{}b:1;", "a:0:{i:0;", "C:1:\"A\":0:{}"] {
        let mut decoder = Php::new();
        let mut budget = Budget::new(Limits::default());
        let pushed = decoder.push(input.as_bytes(), &mut budget, &mut Collect::default());
        assert_eq!((pushed, decoder.stopped_at()), (Ok(()), None), "{input}");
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
    let mut decoder = Php::new();
    let input = b"N;b:1;i:-1;d:1.5E+3;r:1;i:;i:abc;s:1:\"1\";a:1:{i:0;a:0:{}}";
    decoder.push(input, &mut budget, &mut sink).unwrap();
    assert_eq!(decoder.finish(&mut budget, &mut sink), Outcome::Complete);
    use ValueKind::{Bool, Null, Number, Text};
    assert_eq!(
        sink.0,
        [Null, Bool, Number, Number, Number, Text, Text, Text, Text]
    );
}

/// Inputs that use every state of the decoder.
const RICH: &[&str] = &[
    r#"i:1;d:2.5;N;b:1;r:3;s:3:"abc";s:11:"\0\x00\x0z\x"\"";a:1:{s:1:"k";O:1:"A":1:{s:2:"pq";i:7;}}"#,
    r#"a:2:{i:0;C:3:"Foo":21:{C:1:"A":9:{s:1:"b";x}i:1;x}i:1;N;}}b:1;"#,
    r#"C:1:"A":33:{a:1:{i:0;C:1:"B":8:{s:1:"b";}}i:}i:5;"#,
    r#"a:3:{i:0;a:1:{i:1;a:1:{i:2;}}i:4;"#,
    r#"s: +3:"a\\";"#,
];

fn limits_to_try() -> Vec<Limits> {
    let all = Limits::default();
    let mut limits = vec![all];
    for n in 0..60 {
        limits.push(Limits {
            body_bytes: n,
            ..all
        });
        limits.push(Limits {
            work_bytes: 2 * n,
            ..all
        });
        limits.push(Limits {
            output_bytes: n,
            ..all
        });
    }
    for n in 0..5 {
        limits.push(Limits { depth: n, ..all });
        limits.push(Limits {
            fields: n.into(),
            ..all
        });
    }
    limits
}

#[test]
fn every_split_gives_the_same_fields() {
    let mut inputs: Vec<_> = examples().into_iter().map(|e| e.input).collect();
    inputs.extend(RICH.iter().map(|input| input.as_bytes().to_vec()));
    for input in &inputs {
        for limits in limits_to_try() {
            let whole = run_with(limits, input);
            let context = || format!("{} {limits:?}", input.escape_ascii());
            for at in 0..=input.len() {
                let (start, end) = input.split_at(at);
                let pieces = [&[][..], start, &[], end, &[]];
                assert_eq!(run_pieces(limits, &pieces), whole, "{at} {}", context());
            }
            let bytes: Vec<_> = input.chunks(1).collect();
            assert_eq!(run_pieces(limits, &bytes), whole, "{}", context());
        }
    }
}

/// `layers` is missing here: this decoder never charges it, only nested decoding does.
#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let nested = "a:1:{i:0;a:1:{i:3;s:3:\"xyz\";}}";
    let long = format!("a:1:{{i:0;s:70000:\"{}\";}}", "y".repeat(70_000));
    let body = Limits {
        body_bytes: 25,
        ..all
    };
    let work = Limits {
        work_bytes: 25,
        ..all
    };
    let depth = Limits { depth: 1, ..all };
    let fields = Limits { fields: 1, ..all };
    let output = Limits {
        output_bytes: 8,
        ..all
    };
    let ratio = Limits { ratio: 0, ..all };
    let first = [("0", "")];
    let cut = [("0", ""), ("array.3", "xy")];
    for (limits, input, found, kind) in [
        (body, nested, &cut[..], LimitKind::Body),
        (work, nested, &cut, LimitKind::Work),
        (depth, nested, &first, LimitKind::Depth),
        (fields, nested, &first, LimitKind::Fields),
        (output, nested, &first, LimitKind::Output),
        (ratio, &long, &[], LimitKind::Ratio),
    ] {
        assert_eq!(
            run_with(limits, input.as_bytes()),
            (kv(found), Outcome::Incomplete(kind)),
            "{kind:?}"
        );
    }
}

#[test]
fn the_beginning_of_a_value_is_reported_at_a_limit() {
    for (input, body_bytes, found) in [
        ("i:123;", 4, &[("Integer", "12")][..]),
        (r#"s:3:"abc";"#, 9, &[("String", "abc")]),
        (r#"s:3:"a\x00";"#, 9, &[("String", "a")]),
        ("a:1:{i:12;N;}", 8, &[]),
        ("a:1:{i:12;N;}", 10, &[("12", "")]),
        ("a:1:{i:0;a:9:{", 12, &[("0", "")]),
        (r#"O:3:"Foo":0:{}"#, 10, &[]),
        // The value does not fit any more, whatever limit is hit after it.
        ("i:1;x23", 6, &[("Integer", "1")]),
    ] {
        let limits = Limits {
            body_bytes,
            ..Limits::default()
        };
        assert_eq!(
            run_with(limits, input.as_bytes()),
            (kv(found), Outcome::Incomplete(LimitKind::Body)),
            "{input}"
        );
    }
}

/// The bytes of the data are looked at again.
#[test]
fn the_data_of_a_class_counts_as_work_again() {
    let input = r#"C:3:"Foo":16:{C:1:"A":4:{i:1;}}"#;
    for (work_bytes, is_enough) in [(31 + 16 + 4, true), (31 + 16 + 3, false)] {
        let limits = Limits {
            work_bytes,
            ..Limits::default()
        };
        let outcome = run_with(limits, input.as_bytes()).1;
        let expected = if is_enough {
            malformed(0)
        } else {
            Outcome::Incomplete(LimitKind::Work)
        };
        assert_eq!(outcome, expected);
    }
}

/// `classes` classes inside each other.
fn nested_classes(classes: usize) -> String {
    (0..classes).fold(String::new(), |data, _| {
        format!("C:1:\"A\":{}:{{{data}}}", data.len())
    })
}

#[test]
fn nesting_up_to_the_depth_limit_is_decoded() {
    let arrays = |n: usize| "a:1:{i:0;".repeat(n - 1) + "a:0:{}" + &"}".repeat(n - 1);
    assert_eq!(run(&arrays(40)).1, Outcome::Complete);
    assert_eq!(run(&arrays(41)).1, Outcome::Incomplete(LimitKind::Depth));
    assert_eq!(run(&nested_classes(40)).1, malformed(0));
    assert_eq!(
        run(&nested_classes(41)).1,
        Outcome::Incomplete(LimitKind::Depth)
    );
    let siblings = "a:0:{}".repeat(100);
    assert_eq!(run(&siblings).1, malformed(6));
}

#[test]
fn an_enter_has_a_leave() {
    let mut inputs: Vec<_> = RICH.iter().map(|input| (*input).to_owned()).collect();
    inputs.push("a:1:{i:0;".repeat(10));
    inputs.push(nested_classes(10));
    for input in &inputs {
        for end in 0..=input.len() {
            for limits in limits_to_try() {
                let mut budget = Budget::new(Limits {
                    depth: limits.depth + 1,
                    ..limits
                });
                budget.enter().unwrap();
                let mut sink = Collect::default();
                let mut decoder = Php::new();
                let input = &input.as_bytes()[..end];
                let _ = decoder.push(input, &mut budget, &mut sink);
                let _ = decoder.finish(&mut budget, &mut sink);
                // After the depth limit was hit, `enter` always fails. Only this output still has
                // the depth.
                let state = format!("{budget:?}");
                assert!(
                    state.contains(" depth: 1, depth_hit: "),
                    "{} {limits:?}: {state}",
                    input.escape_ascii()
                );
            }
        }
    }
}
