//! Lists.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, Delimited, LimitKind, Limits, Outcome};

fn run_with(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Delimited::new(b'|', b"pipe");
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
    (b"", &[], Some(0)),
    (b"a|b", &[(b"pipe", b"a"), (b"pipe", b"b")], None),
    (b"abc", &[], Some(3)),
    (b"|a", &[(b"pipe", b"a")], None),
    (b"a|", &[(b"pipe", b"a"), (b"pipe", b"")], None),
    (b"|", &[(b"pipe", b"")], None),
    (b"||", &[(b"pipe", b""), (b"pipe", b"")], None),
    (
        b"a||b",
        &[(b"pipe", b"a"), (b"pipe", b""), (b"pipe", b"b")],
        None,
    ),
    (b"|a|", &[(b"pipe", b"a"), (b"pipe", b"")], None),
    (b"ab|c", &[(b"pipe", b"ab"), (b"pipe", b"c")], None),
    (b"ab", &[], Some(2)),
    (b"a\x00|b", &[(b"pipe", b"a\x00"), (b"pipe", b"b")], None),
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
fn a_separator_at_the_start_ends_no_part() {
    assert_eq!(
        run(b"|a||b"),
        (
            kv(&[("pipe", "a"), ("pipe", ""), ("pipe", "b")]),
            Outcome::Complete
        )
    );
}

#[test]
fn a_text_without_a_separator_is_no_list() {
    assert_eq!(run(b"abc"), (vec![], Outcome::Malformed { offset: 3 }));
}

#[test]
fn the_separator_and_the_name_can_be_chosen() {
    for (input, fields) in [
        (
            &b"/a/b/"[..],
            kv(&[("url", "a"), ("url", "b"), ("url", "")]),
        ),
        (b"//a", kv(&[("url", ""), ("url", "a")])),
    ] {
        let mut budget = Budget::new(Limits::default());
        let mut sink = Collect::default();
        let mut decoder = Delimited::new(b'/', b"url");
        decoder.push(input, &mut budget, &mut sink).unwrap();
        let outcome = decoder.finish(&mut budget, &mut sink);
        assert_eq!((sink.fields, outcome), (fields, Outcome::Complete));
    }
}

/// Nobody knows then whether the text is a list.
#[test]
fn a_limit_before_the_first_separator_leaves_no_field() {
    let limits = Limits {
        body_bytes: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(limits, &[b"abc|d"]),
        (vec![], Outcome::Incomplete(LimitKind::Body))
    );
}

/// The name is no output of the input, however often it is reported.
#[test]
fn many_short_parts_are_not_a_ratio() {
    let limits = Limits {
        fields: 100_000,
        ratio: 1,
        ..Limits::default()
    };
    let (fields, outcome) = run_with(limits, &[&[b'|'; 50_001]]);
    assert_eq!((fields.len(), outcome), (50_001, Outcome::Complete));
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
            output_bytes: 6,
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
        let mut decoder = Delimited::new(b'|', b"pipe");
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
    let long = [&b"|"[..], &[b'1'; 70_000]].concat();
    for (limits, input, fields, kind) in [
        (
            Limits {
                body_bytes: 3,
                ..all
            },
            &b"a|bc"[..],
            kv(&[("pipe", "a"), ("pipe", "b")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 3,
                ..all
            },
            b"a|bc",
            kv(&[("pipe", "a"), ("pipe", "b")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 1, ..all },
            b"a|bc",
            kv(&[("pipe", "a")]),
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 10,
                ..all
            },
            b"a|bc",
            kv(&[("pipe", "a")]),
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
    assert_eq!(run_with(limits, &[b"a|b"]).1, Outcome::Complete);
}
