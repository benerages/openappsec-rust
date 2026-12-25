//! `%XX` in one value.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, Percent};

fn run_with(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Percent::new();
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
    (b"", &[(b"", b"")], None),
    (b"abc", &[(b"", b"abc")], None),
    (b"a%41b", &[(b"", b"aAb")], None),
    (b"%41%42", &[(b"", b"AB")], None),
    (b"a%4", &[(b"", b"a%4")], None),
    (b"%41%4", &[(b"", b"A%4")], None),
    (b"%41%", &[(b"", b"A%")], None),
    (b"a%", &[(b"", b"a%")], None),
    (b"%zz", &[(b"", b"%zz")], None),
    (b"%%41", &[(b"", b"%A")], None),
    (b"%4%41", &[(b"", b"%4A")], None),
    (b"%4g", &[(b"", b"%4g")], None),
    (b"a+b", &[(b"", b"a+b")], None),
    (b"a%20b", &[(b"", b"a b")], None),
    (b"abcd", &[(b"", b"abcd")], None),
    (b"a\nb", &[(b"", b"a\nb")], Some(1)),
    (b"\xc3\xa9", &[(b"", b"\xc3\xa9")], Some(0)),
    (b"a\x00b", &[(b"", b"a\x00b")], Some(1)),
    (b"%00%ff", &[(b"", b"\x00\xff")], None),
    (b"a b", &[(b"", b"a b")], None),
    (b"%41%zz", &[(b"", b"A%zz")], None),
    (b"a%0ab", &[(b"", b"a\nb")], None),
    (b"ok\x7f", &[(b"", b"ok\x7f")], None),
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
fn escapes_become_bytes_and_plus_stays() {
    assert_eq!(run(b"a%41b+c"), (kv(&[("", "aAb+c")]), Outcome::Complete));
    assert_eq!(run(b"%4%41"), (kv(&[("", "%4A")]), Outcome::Complete));
}

#[test]
fn an_escape_that_the_end_cuts_stays() {
    assert_eq!(run(b"%41%4"), (kv(&[("", "A%4")]), Outcome::Complete));
}

#[test]
fn a_raw_byte_is_malformed_but_decoding_goes_on() {
    assert_eq!(
        run("\u{e9}".as_bytes()),
        (kv(&[("", "\u{e9}")]), Outcome::Malformed { offset: 0 })
    );
    assert_eq!(
        run(b"a%41\n%42"),
        (kv(&[("", "aA\nB")]), Outcome::Malformed { offset: 4 })
    );
}

#[test]
fn an_escape_that_a_limit_cuts_is_left_out() {
    for (length, value) in [(1, "x"), (2, "x"), (3, "x"), (4, "xA")] {
        let limits = Limits {
            body_bytes: length,
            ..Limits::default()
        };
        assert_eq!(
            run_with(limits, &[b"x%41b"]),
            (kv(&[("", value)]), Outcome::Incomplete(LimitKind::Body))
        );
    }
}

#[test]
fn a_limit_counts_more_than_a_raw_byte() {
    let limits = Limits {
        body_bytes: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(limits, &[b"a\nb"]),
        (kv(&[("", "a\n")]), Outcome::Incomplete(LimitKind::Body))
    );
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
            output_bytes: 2,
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
#[test]
fn an_enter_has_a_leave() {
    let limits = Limits {
        depth: 1,
        ..Limits::default()
    };
    for (input, _, _) in EXAMPLES {
        let mut budget = Budget::new(limits);
        let mut sink = Collect::default();
        let mut decoder = Percent::new();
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
                body_bytes: 2,
                ..all
            },
            &b"abc"[..],
            kv(&[("", "ab")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 2,
                ..all
            },
            b"abc",
            kv(&[("", "ab")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 0, ..all },
            b"abc",
            vec![],
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 2,
                ..all
            },
            b"abc",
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
    assert_eq!(run_with(limits, &[b"a%41"]).1, Outcome::Complete);
}
