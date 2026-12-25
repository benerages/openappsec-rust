#![allow(clippy::indexing_slicing)]

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Confluence, Decoder, LimitKind, Limits, Outcome};

fn run_pieces(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Confluence::new();
    let mut pushed = Ok(());
    // Goes on after an error: it must stay, and no further field may come.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed, "{pushed:?}, {result:?}");
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_pieces(Limits::default(), &[input])
}

/// Input, fields, and the offset of the error if there is one.
type Example = (
    &'static str,
    &'static [(&'static str, &'static str)],
    Option<u64>,
);

/// The examples of `docs/behaviour/confluence.md`.
const EXAMPLES: &[Example] = &[
    ("", &[], Some(0)),
    ("{a:b=c|d=e}", &[("a.b", "c"), ("a.d", "e")], None),
    ("{a:b=c|d}", &[("a.b", "c"), ("a.d", "")], None),
    ("{a:b}", &[("a.b", "")], None),
    ("{a:|}", &[("a.", ""), ("a.", "")], None),
    ("{a:b=c=d}", &[("a.b", "c=d")], None),
    ("{a:b=c}x", &[("a.b", "c")], Some(7)),
    ("{a:b=c}xy", &[("a.b", "c")], Some(7)),
    ("{a:b=c}}", &[("a.b", "c")], Some(7)),
    ("{a\"b:c=d}", &[], Some(2)),
    ("{a:b=c", &[], Some(6)),
    ("x", &[], Some(0)),
    ("{}", &[], Some(2)),
    ("{a:b=\"c\"|x=1}", &[("a.b", "\"c\""), ("a.x", "1")], None),
    ("{a:b=c:d}", &[("a.b", "c:d")], None),
    ("{a:=c}", &[("a.", "c")], None),
    ("{a:b=}", &[("a.b", "")], None),
    ("{a:}", &[("a.", "")], None),
    ("{abc:de=f|x=1}", &[("abc.de", "f"), ("abc.x", "1")], None),
    ("{abc:de=f}", &[("abc.de", "f")], None),
    ("{abc:de=fg|h=i}", &[("abc.de", "fg"), ("abc.h", "i")], None),
    ("{abc:de=g}", &[("abc.de", "g")], None),
    ("{abc:de=g}xx", &[("abc.de", "g")], Some(10)),
    ("{abc:de=g}x", &[("abc.de", "g")], Some(10)),
    ("{a:b=\0}", &[("a.b", "\0")], None),
    ("{a:b}x", &[("a.b", "")], Some(5)),
    ("{a:b}xy", &[("a.b", "")], Some(5)),
];

/// The rows of the table that no example shows.
const MORE: &[Example] = &[
    ("{", &[], Some(1)),
    ("{a", &[], Some(2)),
    ("{a:", &[], Some(3)),
    ("{a:b", &[], Some(4)),
    ("{a}b|c=d:e=f}", &[("a}b|c=d.e", "f")], None),
    ("{:b=c}", &[(".b", "c")], None),
    ("{a::\"=c}", &[("a.:\"", "c")], None),
    ("{{:{={}", &[("{.{", "{")], None),
    ("{a:b=c|d=e", &[("a.b", "c")], Some(10)),
    ("{a:b=c|d", &[("a.b", "c")], Some(8)),
    ("{a:b=1|b=2}", &[("a.b", "1"), ("a.b", "2")], None),
    ("{a:b=%41+&amp;}", &[("a.b", "%41+&amp;")], None),
];

fn all() -> impl Iterator<Item = &'static Example> {
    EXAMPLES.iter().chain(MORE)
}

fn expected(example: &Example) -> (Fields, Outcome) {
    let outcome = example
        .2
        .map_or(Outcome::Complete, |offset| Outcome::Malformed { offset });
    (kv(example.1), outcome)
}

#[test]
fn the_examples_have_their_fields() {
    for example in all() {
        let input = example.0;
        assert_eq!(run(input.as_bytes()), expected(example), "{input:?}");
    }
}

#[test]
fn any_byte_is_passed_on() {
    let (fields, outcome) = run(b"{\xff:\x00=\n\xc3|\r=}");
    let expected = [
        (b"\xff.\x00".to_vec(), b"\n\xc3".to_vec()),
        (b"\xff.\r".to_vec(), vec![]),
    ];
    assert_eq!(fields, expected);
    assert_eq!(outcome, Outcome::Complete);
}

#[test]
fn it_stops_only_at_a_byte_that_does_not_fit() {
    for (input, offset) in [
        (&b"x"[..], Some(0)),
        (b"{a\"b", Some(2)),
        (b"{a:b}x", Some(5)),
        (b"{a:b", None),
        (b"{a:b}", None),
    ] {
        let mut budget = Budget::new(Limits::default());
        let mut decoder = Confluence::new();
        let pushed = decoder.push(input, &mut budget, &mut Collect::default());
        assert_eq!((pushed, decoder.stopped_at()), (Ok(()), offset));
    }
}

#[test]
fn every_split_gives_the_same_fields() {
    for example in all() {
        let input = example.0.as_bytes();
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            let pieces = [&b""[..], left, b"", right, b""];
            let found = run_pieces(Limits::default(), &pieces);
            assert_eq!(found, expected(example), "{input:?} split at {at}");
        }
        let bytes: Vec<_> = input.chunks(1).collect();
        assert_eq!(run_pieces(Limits::default(), &bytes), expected(example));
    }
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    for (input, ..) in all() {
        let input = input.as_bytes();
        for n in 0..=16_u8 {
            let mut all = [Limits::default(); 4];
            all[0].body_bytes = n.into();
            all[1].work_bytes = n.into();
            all[2].output_bytes = n.into();
            all[3].fields = n.into();
            for limits in all {
                let whole = run_pieces(limits, &[input]);
                for at in 0..=input.len() {
                    let (left, right) = input.split_at(at);
                    let found = run_pieces(limits, &[left, b"", right]);
                    assert_eq!(found, whole, "{input:?} split at {at} with {limits:?}");
                }
            }
        }
    }
}

/// `depth` and `layers` are never charged: a macro has no levels, and only nested decoding uses
/// layers.
#[test]
fn every_limit_ends_with_incomplete() {
    let input = b"{a:b=cd|e=f}";
    let default = Limits::default();
    let first = &[("a.b", "cd")][..];
    for (limits, fields, kind) in [
        (
            Limits {
                body_bytes: 6,
                ..default
            },
            &[("a.b", "c")][..],
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 6,
                ..default
            },
            &[("a.b", "c")],
            LimitKind::Work,
        ),
        (
            Limits {
                fields: 1,
                ..default
            },
            first,
            LimitKind::Fields,
        ),
        // Names count as well.
        (
            Limits {
                output_bytes: 5,
                ..default
            },
            first,
            LimitKind::Output,
        ),
    ] {
        let found = run_pieces(limits, &[input]);
        assert_eq!(found, (kv(fields), Outcome::Incomplete(kind)));
    }

    let long = [&b"{a:b="[..], &[b'x'; 70_000], b"}"].concat();
    let limits = Limits {
        ratio: 0,
        ..default
    };
    let incomplete = Outcome::Incomplete(LimitKind::Ratio);
    assert_eq!(run_pieces(limits, &[&long]), (vec![], incomplete));

    let limits = Limits {
        depth: 0,
        layers: 0,
        ..default
    };
    assert_eq!(run_pieces(limits, &[input]).1, Outcome::Complete);
}

#[test]
fn a_limit_cuts_values_and_leaves_out_cut_names() {
    for (length, fields) in [
        (2, &[][..]),
        (4, &[]),
        (5, &[("a.b", "")]),
        (7, &[("a.b", "cd")]),
        (8, &[("a.b", "cd")]),
        (9, &[("a.b", "cd")]),
        (10, &[("a.b", "cd"), ("a.e", "")]),
        (12, &[("a.b", "cd"), ("a.e", "f")]),
    ] {
        let limits = Limits {
            body_bytes: length,
            ..Limits::default()
        };
        let found = run_pieces(limits, &[b"{a:b=cd|e=f}x"]);
        let incomplete = Outcome::Incomplete(LimitKind::Body);
        assert_eq!(found, (kv(fields), incomplete), "{length}");
    }
}

#[test]
fn a_limit_counts_more_than_a_byte_that_does_not_fit() {
    let limits = Limits {
        body_bytes: 9,
        ..Limits::default()
    };
    let found = run_pieces(limits, &[b"{a:b=c}xyz"]);
    let incomplete = Outcome::Incomplete(LimitKind::Body);
    assert_eq!(found, (kv(&[("a.b", "c")]), incomplete));
}

/// No level is opened, so all of them are still there afterwards.
#[test]
fn an_enter_has_a_leave() {
    for (input, ..) in all() {
        for body_bytes in [3, 1000] {
            let mut budget = Budget::new(Limits {
                depth: 1,
                layers: 1,
                body_bytes,
                ..Limits::default()
            });
            let mut sink = Collect::default();
            let mut decoder = Confluence::new();
            let _ = decoder.push(input.as_bytes(), &mut budget, &mut sink);
            let _ = decoder.finish(&mut budget, &mut sink);
            assert_eq!(budget.enter(), Ok(()), "{input:?}");
            assert_eq!(budget.enter_layer(), Ok(()), "{input:?}");
        }
    }
}
