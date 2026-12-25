#![allow(clippy::indexing_slicing)]

mod common;

use common::{Collect, Fields};
use oas_decode::{BinaryText, Budget, Decoder, LimitKind, Limits, Outcome};

fn run_pieces(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = BinaryText::new();
    let mut pushed = Ok(());
    // Goes on after an error: it must stay, and nothing further may be found.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed, "{pushed:?}, {result:?}");
        assert_eq!((decoder.stopped_at(), sink.fields.len()), (None, 0));
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn text(value: &str) -> Fields {
    vec![(b"text".to_vec(), value.into())]
}

/// The examples of `docs/behaviour/binary.md` besides the empty input, and the limits of a run.
const EXAMPLES: &[(&[u8], &str)] = &[
    (b"0123456789", "0123456789"),
    (b"012345678", ""),
    (b"012345678\x00", ""),
    (
        b"\x00abcdefghij\x00short\x00klmnopqrst\x00",
        "abcdefghijklmnopqrst",
    ),
    (b"abcdefghij", "abcdefghij"),
    (b"abcdefghi", ""),
    (b"abcdefghijkl\x00", "abcdefghijkl"),
    (b"abc\x00defghijklm", "defghijklm"),
    (b"abcdefghijklmn\x00op", "abcdefghijklmn"),
    (b"abcdefghijkl\x00xyz", "abcdefghijkl"),
    (b"\x00\x01", ""),
    (
        b"line one text\nline two text\ttabbed text here",
        "line one textline two texttabbed text here",
    ),
    (b"\xc3\xa4\xc3\xb6\xc3\xbcabcdefghij", "abcdefghij"),
    (b"abcde\x00fghijklmnop\x00", "fghijklmnop"),
    // The first and the last byte of a text, and the ones next to them.
    (b"\x1f ~ ~ ~ ~ ~\x7f", " ~ ~ ~ ~ ~"),
    (b"abcde\x7ffghij\x1fklmno\xffpqrst", ""),
];

#[test]
fn the_examples_have_their_text() {
    for (input, value) in EXAMPLES {
        let found = run_pieces(Limits::default(), &[input]);
        assert_eq!(found, (text(value), Outcome::Complete), "{input:?}");
    }
}

#[test]
fn empty_input_has_an_empty_field() {
    let empty = (vec![(vec![], vec![])], Outcome::Complete);
    for pieces in [vec![], vec![&b""[..]], vec![b"", b""]] {
        assert_eq!(run_pieces(Limits::default(), &pieces), empty);
    }
}

#[test]
fn a_long_text_stays_as_it_is() {
    let long = "x".repeat(16_384);
    let found = run_pieces(Limits::default(), &[long.as_bytes()]);
    assert_eq!(found, (text(&long), Outcome::Complete));
}

#[test]
fn every_split_gives_the_same_fields() {
    for (input, value) in EXAMPLES {
        let whole = (text(value), Outcome::Complete);
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            let pieces = [&b""[..], left, b"", right, b""];
            let found = run_pieces(Limits::default(), &pieces);
            assert_eq!(found, whole, "{input:?} split at {at}");
        }
        let bytes: Vec<_> = input.chunks(1).collect();
        assert_eq!(run_pieces(Limits::default(), &bytes), whole, "{input:?}");
    }
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    for (input, _) in EXAMPLES {
        for n in 0..=30_u8 {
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

/// The budget can be over a limit before the first byte, then already an empty piece hits it.
#[test]
fn an_empty_piece_changes_nothing_in_a_used_budget() {
    let input = &b"abcdefghijkl"[..];
    for pieces in [&[input][..], &[b"", input], &[b"", b"", input, b""]] {
        let mut budget = Budget::new(Limits {
            body_bytes: 4,
            ..Limits::default()
        });
        assert_eq!(budget.input(5), Err(LimitKind::Body));
        let mut sink = Collect::default();
        let mut decoder = BinaryText::new();
        for piece in pieces {
            let pushed = decoder.push(piece, &mut budget, &mut sink);
            assert_eq!(pushed, Err(LimitKind::Body));
        }
        let outcome = decoder.finish(&mut budget, &mut sink);
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Body));
        assert_eq!(sink.fields, text(""), "{pieces:?}");
    }
}

/// `depth` and `layers` are never charged: there are no levels, and only nested decoding uses
/// layers.
#[test]
fn every_limit_ends_with_incomplete() {
    let input = b"abcdefghijkl";
    let default = Limits::default();
    for (limits, fields, kind) in [
        (
            Limits {
                body_bytes: 11,
                ..default
            },
            text("abcdefghijk"),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 11,
                ..default
            },
            text("abcdefghijk"),
            LimitKind::Work,
        ),
        // A run that is cut before its tenth byte is no text yet.
        (
            Limits {
                body_bytes: 9,
                ..default
            },
            text(""),
            LimitKind::Body,
        ),
        // Nothing was looked at, but the input is not empty.
        (
            Limits {
                body_bytes: 0,
                ..default
            },
            text(""),
            LimitKind::Body,
        ),
        (
            Limits {
                fields: 0,
                ..default
            },
            vec![],
            LimitKind::Fields,
        ),
        // The name counts as well.
        (
            Limits {
                output_bytes: 15,
                ..default
            },
            vec![],
            LimitKind::Output,
        ),
    ] {
        let found = run_pieces(limits, &[input]);
        assert_eq!(found, (fields, Outcome::Incomplete(kind)));
    }
    let limits = Limits {
        output_bytes: 16,
        ..default
    };
    let whole = (text("abcdefghijkl"), Outcome::Complete);
    assert_eq!(run_pieces(limits, &[input]), whole);

    let limits = Limits {
        ratio: 0,
        ..default
    };
    let incomplete = Outcome::Incomplete(LimitKind::Ratio);
    let found = run_pieces(limits, &[&[b'x'; 70_000]]);
    assert_eq!(found, (vec![], incomplete));

    let limits = Limits {
        depth: 0,
        layers: 0,
        ..default
    };
    assert_eq!(run_pieces(limits, &[input]), whole);
}

/// No level is opened, so all of them are still there afterwards.
#[test]
fn an_enter_has_a_leave() {
    for body_bytes in [3, 1000] {
        let mut budget = Budget::new(Limits {
            depth: 1,
            layers: 1,
            body_bytes,
            ..Limits::default()
        });
        let mut sink = Collect::default();
        let mut decoder = BinaryText::new();
        let _ = decoder.push(b"abcdefghijkl", &mut budget, &mut sink);
        let _ = decoder.finish(&mut budget, &mut sink);
        assert_eq!((budget.enter(), budget.enter_layer()), (Ok(()), Ok(())));
    }
}
