//! Pairs whose values can hold brackets.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, Pairs};

fn run_with(limits: Limits, pieces: &[&[u8]]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Pairs::new();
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
    (b"a=1&b=2", &[(b"a", b"1"), (b"b", b"2")], None),
    (b"a=1", &[(b"a", b"1")], None),
    (b"a", &[(b"a", b"")], None),
    (b"a&b=1", &[(b"a", b""), (b"b", b"1")], None),
    (b"a=1&", &[(b"a", b"1"), (b"", b"")], None),
    (b"&a=1", &[(b"", b""), (b"a", b"1")], None),
    (b"a=1&&b=2", &[(b"a", b"1"), (b"", b""), (b"b", b"2")], None),
    (b"=v", &[(b"", b"v")], None),
    (b"a=b=c", &[(b"a", b"b=c")], None),
    (b"a b=1", &[(b"a b", b"1")], None),
    (b" a=1", &[(b" a", b"1")], None),
    (b"a =1", &[(b"a ", b"1")], None),
    (b"ab=1", &[(b"ab", b"1")], None),
    (b"a= 1 ", &[(b"a", b" 1 ")], None),
    (
        b"a={\"x\":1&2}&b=3",
        &[(b"a", b"{\"x\":1&2}"), (b"b", b"3")],
        None,
    ),
    (b"a=[1&b=2", &[(b"a", b"[1&b=2")], None),
    (b"a=]&b=2", &[(b"a", b"]&b=2")], None),
    (b"a=%41+x", &[(b"a", b"%41+x")], None),
    (b"a=x\ny", &[(b"a", b"x\ny")], None),
    (b"a=x\x01y&b=2", &[(b"a", b"x\x01y"), (b"b", b"2")], Some(3)),
    (b"a=\xc3\xa9", &[(b"a", b"\xc3\xa9")], None),
    (b"{=1&b=2", &[(b"{", b"1"), (b"b", b"2")], None),
    (b"a={}&b={&}", &[(b"a", b"{}"), (b"b", b"{&}")], None),
    (b"a\x00=1", &[(b"a\x00", b"1")], Some(1)),
    (b"a=[&", &[(b"a", b"[&")], None),
    (b"a\nb=1", &[(b"a\nb", b"1")], None),
    (
        b"a=%41+x&%62+c=1",
        &[(b"a", b"%41+x"), (b"%62+c", b"1")],
        None,
    ),
    (b"a=%4", &[(b"a", b"%4")], None),
    (b"a=%", &[(b"a", b"%")], None),
    (b"a=%&b=1", &[(b"a", b"%"), (b"b", b"1")], None),
    (b"a=%zz", &[(b"a", b"%zz")], None),
    (b"a=%7b&b=1", &[(b"a", b"%7b"), (b"b", b"1")], None),
    (b"a%20b=1", &[(b"a%20b", b"1")], None),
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
fn brackets_protect_the_separator() {
    assert_eq!(
        run(br#"a={"x":1&2}&b=3"#),
        (kv(&[("a", r#"{"x":1&2}"#), ("b", "3")]), Outcome::Complete)
    );
    // The counter is negative and does not come back to 0.
    assert_eq!(run(b"a=]&b=2"), (kv(&[("a", "]&b=2")]), Outcome::Complete));
    // It is kept for the whole input, so the next name begins only once it is 0 again.
    assert_eq!(
        run(b"a=]&[&b=[&c=2&d]&e"),
        (
            kv(&[("a", "]&["), ("b", "[&c=2&d]"), ("e", "")]),
            Outcome::Complete
        )
    );
}

#[test]
fn the_end_reports_a_field_too() {
    assert_eq!(
        run(b"a=1&"),
        (kv(&[("a", "1"), ("", "")]), Outcome::Complete)
    );
}

#[test]
fn names_keep_their_spaces() {
    assert_eq!(run(b"a b=1"), (kv(&[("a b", "1")]), Outcome::Complete));
}

#[test]
fn only_some_control_characters_are_malformed() {
    for byte in 0..=u8::MAX {
        let is_malformed = byte < b' ' && !(b'\t'..=b'\r').contains(&byte);
        for (input, offset) in [([b'a', b'=', byte], 2), ([b'a', byte, b'b'], 1)] {
            let outcome = if is_malformed {
                Outcome::Malformed { offset }
            } else {
                Outcome::Complete
            };
            assert_eq!(run(&input).1, outcome, "{byte:#x}");
        }
    }
}

#[test]
fn the_field_where_a_limit_cuts_is_reported_so_far() {
    for (length, fields) in [
        (4, kv(&[("a", "1"), ("", "")])),
        (5, kv(&[("a", "1"), ("b", "")])),
        (7, kv(&[("a", "1"), ("b", "2")])),
    ] {
        let limits = Limits {
            body_bytes: length,
            ..Limits::default()
        };
        assert_eq!(
            run_with(limits, &[b"a=1&b=23&c"]),
            (fields, Outcome::Incomplete(LimitKind::Body))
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
        let mut decoder = Pairs::new();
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
    let long = [&b"a="[..], &[b'1'; 70_000]].concat();
    for (limits, input, fields, kind) in [
        (
            Limits {
                body_bytes: 7,
                ..all
            },
            &b"a=1&b=23"[..],
            kv(&[("a", "1"), ("b", "2")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 7,
                ..all
            },
            b"a=1&b=23",
            kv(&[("a", "1"), ("b", "2")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 1, ..all },
            b"a=1&b=23",
            kv(&[("a", "1")]),
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 4,
                ..all
            },
            b"a=1&b=23",
            kv(&[("a", "1")]),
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
    assert_eq!(run_with(limits, &[b"a=[[[1]]]"]).1, Outcome::Complete);
}
