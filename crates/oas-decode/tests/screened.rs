//! JSON inside a JSON string.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, ScreenedJson};

fn run_with(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = ScreenedJson::new();
    let mut pushed = Ok(());
    // Goes on after an error: this must give the same error again and no more fields.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed);
        pushed = result;
    }
    assert_eq!(decoder.stopped_at(), None);
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(Limits::default(), &[input])
}

/// Input, fields, and the offset if it is malformed.
type Example = (
    &'static [u8],
    &'static [(&'static [u8], &'static [u8])],
    Option<u64>,
);

/// All examples of docs/behaviour/text.md.
const EXAMPLES: &[Example] = &[
    (b"", &[(b"json_unscreened", b"")], None),
    (
        b"\"{\\\"a\\\":\\\"b\\\"}\"",
        &[(b"json_unscreened", b"{\"a\":\"b\"}")],
        None,
    ),
    (
        b"\"{\\\"a\\\":1}",
        &[(b"json_unscreened", b"{\"a\":1}")],
        None,
    ),
    (b"xab", &[(b"json_unscreened", b"ab")], None),
    (b"\"a\\\\b", &[(b"json_unscreened", b"a\\b")], None),
    (b"\"a\\nb", &[(b"json_unscreened", b"a\\nb")], None),
    (b"\"a\\", &[], Some(3)),
    (b"\"a\"b", &[(b"json_unscreened", b"ab")], None),
    (b"\"", &[(b"json_unscreened", b"")], None),
    (b"\"a\\\"b", &[(b"json_unscreened", b"a\"b")], None),
    (b"\"\\u0041", &[(b"json_unscreened", b"\\u0041")], None),
    (b"\"\\\\\\\"", &[(b"json_unscreened", b"\\\"")], None),
];

#[test]
fn the_examples_of_the_text_are_right() {
    for (input, fields, offset) in EXAMPLES {
        let fields: Fields = fields
            .iter()
            .map(|(path, value)| (path.to_vec(), value.to_vec()))
            .collect();
        let outcome = offset.map_or(Outcome::Complete, |offset| Outcome::Malformed { offset });
        assert_eq!(run(input), (fields, outcome), "{}", input.escape_ascii());
    }
}

#[test]
fn escapes_and_quotes_are_removed() {
    assert_eq!(
        run(br#""{\"a\":\"b\"}""#),
        (
            kv(&[("json_unscreened", r#"{"a":"b"}"#)]),
            Outcome::Complete
        )
    );
}

#[test]
fn an_escape_that_the_end_cuts_leaves_no_field() {
    assert_eq!(run(b"\"a\\"), (vec![], Outcome::Malformed { offset: 3 }));
}

#[test]
fn a_long_screened_value_has_one_name() {
    let value = "a".repeat(20_000);
    let input = format!("\"{value}\"");
    assert_eq!(
        run(input.as_bytes()),
        (kv(&[("json_unscreened", &value)]), Outcome::Complete)
    );
}

#[test]
fn an_escape_that_a_limit_cuts_is_left_out() {
    for (length, value) in [(0, ""), (1, ""), (2, "a"), (3, "a"), (4, "a\"")] {
        let limits = Limits {
            body_bytes: length,
            ..Limits::default()
        };
        assert_eq!(
            run_with(limits, &[b"\"a\\\"b"]),
            (
                kv(&[("json_unscreened", value)]),
                Outcome::Incomplete(LimitKind::Body)
            )
        );
    }
}

#[test]
fn every_split_gives_the_same_fields() {
    let small = [
        Limits::default(),
        Limits {
            body_bytes: 5,
            ..Limits::default()
        },
        Limits {
            work_bytes: 4,
            ..Limits::default()
        },
        Limits {
            output_bytes: 16,
            ..Limits::default()
        },
        Limits {
            fields: 1,
            ..Limits::default()
        },
    ];
    for (input, _, _) in EXAMPLES {
        for limits in small {
            let whole = run_with(limits, &[input]);
            for at in 0..=input.len() {
                let (left, right) = input.split_at(at);
                for pieces in [&[left, right][..], &[&[], left, &[], right, &[]]] {
                    assert_eq!(
                        run_with(limits, pieces),
                        whole,
                        "{} at {at}, {limits:?}",
                        input.escape_ascii()
                    );
                }
            }
            let bytes: Vec<_> = input.chunks(1).collect();
            assert_eq!(run_with(limits, &bytes), whole, "{}", input.escape_ascii());
        }
    }
}

/// This decoder opens no level, so nothing can stay open.
/// The name counts for the ratio at the end, when a limit has cut the input already.
#[test]
fn input_that_was_cut_off_does_not_count_for_the_ratio() {
    let input = vec![b'a'; 70_000];
    for limits in [
        Limits {
            body_bytes: 65_537,
            ratio: 1,
            ..Limits::default()
        },
        Limits {
            work_bytes: 65_537,
            ratio: 1,
            ..Limits::default()
        },
    ] {
        let whole = run_with(limits, &[&input]);
        for size in [1, 7, 65_536, 65_538] {
            let pieces: Vec<_> = input.chunks(size).collect();
            assert_eq!(run_with(limits, &pieces), whole, "pieces of {size}");
        }
    }
}

#[test]
fn an_enter_has_a_leave() {
    let limits = Limits {
        depth: 1,
        ..Limits::default()
    };
    for (input, _, _) in EXAMPLES {
        let mut budget = Budget::new(limits);
        let mut sink = Collect::default();
        let mut decoder = ScreenedJson::new();
        decoder.push(input, &mut budget, &mut sink).unwrap();
        let _ = decoder.finish(&mut budget, &mut sink);
        assert_eq!(budget.enter(), Ok(()), "{}", input.escape_ascii());
    }
}

/// `depth` and `layers` are not in the list: this decoder never charges them. Only nested decoding
/// uses `layers`.
#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let long = vec![b'a'; 70_000];
    for (limits, input, fields, kind) in [
        (
            Limits {
                body_bytes: 3,
                ..all
            },
            &b"\"abc"[..],
            kv(&[("json_unscreened", "ab")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 3,
                ..all
            },
            b"\"abc",
            kv(&[("json_unscreened", "ab")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 0, ..all },
            b"\"abc",
            vec![],
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 17,
                ..all
            },
            b"\"abc",
            vec![],
            LimitKind::Output,
        ),
        (Limits { ratio: 0, ..all }, &long, vec![], LimitKind::Ratio),
    ] {
        let found = run_with(limits, &[input]);
        assert_eq!(found, (fields, Outcome::Incomplete(kind)), "{kind:?}");
    }
    let limits = Limits {
        depth: 0,
        layers: 0,
        ..all
    };
    assert_eq!(run_with(limits, &[b"\"a\""]).1, Outcome::Complete);
}
