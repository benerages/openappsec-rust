mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, HeaderValue, LimitKind, Limits, Outcome};

type Row = (&'static [u8], &'static [(&'static [u8], &'static [u8])]);

fn owned(fields: &[(&[u8], &[u8])]) -> Fields {
    let field = |(name, value): &(&[u8], &[u8])| (name.to_vec(), value.to_vec());
    fields.iter().map(field).collect()
}

fn run_with<'a>(limits: Limits, pieces: impl IntoIterator<Item = &'a [u8]>) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = HeaderValue::new();
    let mut hit = None;
    for piece in pieces {
        let pushed = decoder.push(piece, &mut budget, &mut sink).err();
        assert!(hit.is_none() || pushed == hit, "{hit:?}, then {pushed:?}");
        hit = pushed;
    }
    assert_eq!(decoder.stopped_at(), None);
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Some(kind) = hit {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(Limits::default(), [input])
}

/// The examples of `docs/behaviour/header.md`.
const EXAMPLES: &[Row] = &[
    (b"", &[(b"", b"")]),
    (
        b"form-data; name=\"a\"; filename=\"b.txt\"",
        &[
            (b"form-data", b""),
            (b"name", b"a"),
            (b"filename", b"b.txt"),
        ],
    ),
    (
        b"form-data; name=a",
        &[(b"form-data", b""), (b"name", b"a")],
    ),
    (b"a=\"b;c\"", &[(b"a", b"b;c")]),
    (b"a=\"b\"xyz; c=d", &[(b"a", b"b"), (b"c", b"d")]),
    (b"a=\"b", &[(b"a", b"b")]),
    (b"a= \"b\"", &[(b"a", b" \"b\"")]),
    (b"text/html", &[(b"text/html", b"")]),
    (
        b"multipart/form-data; boundary=abc",
        &[(b"multipart/form-data", b""), (b"boundary", b"abc")],
    ),
    (
        b"multipart/form-data;boundary=\"a+b\"",
        &[(b"multipart/form-data", b""), (b"boundary", b"a b")],
    ),
    (b"ab%zcd=1", &[(b"ab%zcd", b"1")]),
    (b"ab%41cd=1", &[(b"abAcd", b"1")]),
    (b"a=%41%zz", &[(b"a", b"A%zz")]),
    (b"a=x%41%zz", &[(b"a", b"xA%zz")]),
    (b"a=%41%4g", &[(b"a", b"A%4g")]),
    (b"a=1+2", &[(b"a", b"1 2")]),
    (b"a+b=1", &[(b"a+b", b"1")]),
    (b"a=%41", &[(b"a", b"A")]),
    (b"%41", &[(b"A", b"")]),
    (b"a=%", &[(b"a", b"%")]),
    (b"a=x%4", &[(b"a", b"x%4")]),
    (b"a=1;", &[(b"a", b"1"), (b"", b"")]),
    (b"a=1;;b=2", &[(b"a", b"1"), (b"", b""), (b"b", b"2")]),
    (b" a b = c ", &[(b"a b ", b" c ")]),
    (b"a=b\"c\"d", &[(b"a", b"b\"c\"d")]),
    (b"a=\"\"", &[(b"a", b"")]),
    (b"a=\"b\"; c=d", &[(b"a", b"b"), (b"c", b"d")]),
    (b"a=\"b\\\"c\"", &[(b"a", b"b\\")]),
    (b"ab=cd", &[(b"ab", b"cd")]),
    (b"=v", &[(b"", b"v")]),
    (b";", &[(b"", b""), (b"", b"")]),
    (b"a=%22x%22", &[(b"a", b"\"x\"")]),
    (b"a%%41=1", &[(b"a%A", b"1")]),
    (b"a=%%41", &[(b"a", b"%A")]),
    (b"a=\x01\n", &[(b"a", b"\x01\n")]),
    (b"%zcd=1", &[(b"%zcd", b"1")]),
    (
        b"a=1; b%zcd=1; e=2",
        &[(b"a", b"1"), (b"b%zcd", b"1"), (b"e", b"2")],
    ),
    (b"abc%4gd=1", &[(b"abc%4gd", b"1")]),
    (b"a=\"b\"c;d=1", &[(b"a", b"b"), (b"d", b"1")]),
    (b"a=x%z%41y", &[(b"a", b"x%zAy")]),
    (b"a=%41%%42", &[(b"a", b"A%B")]),
    (b"a=x%zy", &[(b"a", b"x%zy")]),
];

/// Further inputs of the task.
const MORE: &[Row] = &[
    (b"name=a+%", &[(b"name", b"a %")]),
    (b"a=\"a+%zz\"", &[(b"a", b"a %zz")]),
    (b"a=\"a%\"", &[(b"a", b"a%")]),
    (b" \t\n\x0b\x0c\ra=1", &[(b"a", b"1")]),
    (b"a=%3b%22;b%3d=1", &[(b"a", b";\""), (b"b=", b"1")]),
    (
        b"a=%;b=%4;c=1",
        &[(b"a", b"%"), (b"b", b"%4"), (b"c", b"1")],
    ),
    (b"a=\"b%4\"1;c", &[(b"a", b"b%4"), (b"c", b"")]),
    (b"a%=41", &[(b"a%", b"41")]),
];

fn examples() -> impl Iterator<Item = &'static Row> {
    EXAMPLES.iter().chain(MORE)
}

#[test]
fn the_examples_have_their_fields() {
    for (input, fields) in examples() {
        assert_eq!(
            run(input),
            (owned(fields), Outcome::Complete),
            "{}",
            input.escape_ascii()
        );
    }
}

#[test]
fn a_long_parameter_is_an_ordinary_value() {
    let long = "x".repeat(16_384);
    for input in [
        format!("form-data; name=\"{long}\"; b=1"),
        format!("form-data; name={long}; b=1"),
    ] {
        assert_eq!(
            run(input.as_bytes()),
            (
                kv(&[("form-data", ""), ("name", &long), ("b", "1")]),
                Outcome::Complete
            )
        );
    }
    assert_eq!(run(long.as_bytes()).0, kv(&[(&long, "")]));
}

fn small_limits() -> impl Iterator<Item = Limits> {
    let all = Limits::default();
    let small = (0..=16u8).flat_map(move |n| {
        [
            Limits {
                body_bytes: n.into(),
                ..all
            },
            Limits {
                work_bytes: n.into(),
                ..all
            },
            Limits {
                output_bytes: n.into(),
                ..all
            },
            Limits {
                fields: n.into(),
                ..all
            },
            Limits {
                body_bytes: 9,
                work_bytes: n.into(),
                ..all
            },
        ]
    });
    [all].into_iter().chain(small)
}

#[test]
fn every_split_gives_the_same_fields() {
    for limits in small_limits() {
        for (input, _) in examples() {
            let whole = run_with(limits, [*input]);
            let same = |pieces: &[&[u8]]| {
                assert_eq!(
                    run_with(limits, pieces.iter().copied()),
                    whole,
                    "{pieces:?} with {limits:?}"
                );
            };
            for at in 0..=input.len() {
                let (left, right) = input.split_at(at);
                same(&[left, b"", right]);
            }
            same(&input.chunks(1).collect::<Vec<_>>());
        }
    }
}

/// `depth` and `layers` are never charged: a header value has no levels, and only nested decoding
/// opens layers. The ratio can only be hit if it is below 1, because no output is longer than its
/// input.
#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let long = format!("a={}", "x".repeat(70_000));
    for (limits, input, found, kind) in [
        (
            Limits {
                body_bytes: 5,
                ..all
            },
            "a=1;b=2",
            kv(&[("a", "1"), ("b", "")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 6,
                ..all
            },
            "a=1;b=2",
            kv(&[("a", "1"), ("b", "")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 1, ..all },
            "a=1;b=2",
            kv(&[("a", "1")]),
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 3,
                ..all
            },
            "a=1;b=2",
            kv(&[("a", "1")]),
            LimitKind::Output,
        ),
        (Limits { ratio: 0, ..all }, &long, kv(&[]), LimitKind::Ratio),
    ] {
        assert_eq!(
            run_with(limits, [input.as_bytes()]),
            (found, Outcome::Incomplete(kind))
        );
    }
}

#[test]
fn an_escape_that_a_limit_cuts_is_left_out() {
    let cut = |input: &[u8], body_bytes| {
        let limits = Limits {
            body_bytes,
            ..Limits::default()
        };
        let (fields, outcome) = run_with(limits, [input]);
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Body));
        fields
    };
    assert_eq!(cut(b"a=x%41", 4), kv(&[("a", "x")]));
    assert_eq!(cut(b"a=\"x%41\"", 6), kv(&[("a", "x")]));
    assert_eq!(cut(b"a%41=1", 3), kv(&[("a", "")]));
    // These signs begin no escape, whatever follows.
    assert_eq!(cut(b"a=%%41", 4), kv(&[("a", "%")]));
    assert_eq!(cut(b"a%=1", 3), kv(&[("a%", "")]));
    assert_eq!(cut(b"a=\"x%\"yz", 7), kv(&[("a", "x%")]));
}

#[test]
fn an_enter_has_a_leave() {
    for limits in small_limits() {
        for (input, _) in examples() {
            let mut budget = Budget::new(Limits { depth: 2, ..limits });
            budget.enter().unwrap();
            let mut sink = Collect::default();
            let mut decoder = HeaderValue::new();
            let _ = decoder.push(input, &mut budget, &mut sink);
            let _ = decoder.finish(&mut budget, &mut sink);
            let state = format!("{budget:?}");
            assert!(
                state.contains(" depth: 1, depth_hit: false"),
                "{input:?}: {state}"
            );
        }
    }
}
