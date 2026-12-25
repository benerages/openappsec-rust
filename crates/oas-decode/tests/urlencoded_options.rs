//! The options of URL-encoded fields.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, UrlEncoded};

/// The separator, and whether `%XX` and `+` are decoded.
type Options = (u8, bool, bool);

fn run_with(
    (separator, percent, plus): Options,
    limits: Limits,
    pieces: &[&[u8]],
) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = UrlEncoded::with_decoding(separator, percent, plus);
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

/// Options, input, fields, and the offset if it is malformed.
type Example = (
    Options,
    &'static [u8],
    &'static [(&'static [u8], &'static [u8])],
    Option<u64>,
);

const USUAL: Options = (b'&', true, true);

const EXAMPLES: &[Example] = &[
    // The table of docs/behaviour/url.md.
    (USUAL, b"", &[(b"", b"")], None),
    (
        USUAL,
        b"a=1&b=x%20y+z",
        &[(b"a", b"1"), (b"b", b"x y z")],
        None,
    ),
    (USUAL, b"a=%2f%2F", &[(b"a", b"//")], None),
    (USUAL, b"%61+b%zz=1", &[(b"a b%zz", b"1")], None),
    (USUAL, b"a=1&a=2", &[(b"a", b"1"), (b"a", b"2")], None),
    (
        USUAL,
        b"=v&k&&",
        &[(b"", b"v"), (b"k", b""), (b"", b""), (b"", b"")],
        None,
    ),
    (USUAL, b"=&k=", &[(b"", b""), (b"k", b"")], None),
    (USUAL, b"&a=1", &[(b"", b""), (b"a", b"1")], None),
    (USUAL, b"a=1&", &[(b"a", b"1"), (b"", b"")], None),
    (USUAL, b"a=%zz%4", &[(b"a", b"%zz%4")], None),
    (USUAL, b"a=%", &[(b"a", b"%")], None),
    (
        USUAL,
        b"a=%&b=%4&c%=%+%%41",
        &[(b"a", b"%"), (b"b", b"%4"), (b"c%", b"% %A")],
        None,
    ),
    (USUAL, b"a%3Db=%26c%2541", &[(b"a=b", b"&c%41")], None),
    (USUAL, b"a=b=c", &[(b"a", b"b=c")], None),
    (USUAL, b"a=%00%ff", &[(b"a", b"\x00\xff")], None),
    (
        USUAL,
        b" \x00\xff=\n\xc3",
        &[(b" \x00\xff", b"\n\xc3")],
        Some(1),
    ),
    (USUAL, b"a+ b=1", &[(b"a  b", b"1")], None),
    // The examples with options after the table.
    (
        (b';', true, true),
        b"a=1&2;b=3",
        &[(b"a", b"1&2"), (b"b", b"3")],
        None,
    ),
    ((b'&', true, false), b"a+b=1+2", &[(b"a+b", b"1+2")], None),
    // More of them.
    (
        (b';', false, false),
        b"a=%41+x;b=2",
        &[(b"a", b"%41+x"), (b"b", b"2")],
        None,
    ),
    (
        (b';', false, true),
        b"a+%41=%41+x;b&c=2",
        &[(b"a %41", b"%41 x"), (b"b&c", b"2")],
        None,
    ),
    (
        (b'|', true, false),
        b"%61+=%2B+|%",
        &[(b"a+", b"++"), (b"%", b"")],
        None,
    ),
    (
        (b'*', true, true),
        b"a=1*b=%2a+*",
        &[(b"a", b"1"), (b"b", b"* "), (b"", b"")],
        None,
    ),
    (
        (b',', false, false),
        b"a=%4,%",
        &[(b"a", b"%4"), (b"%", b"")],
        None,
    ),
    (
        (b'&', false, false),
        b"a=\n%0a",
        &[(b"a", b"\n%0a")],
        Some(2),
    ),
];

#[test]
fn the_examples_are_right() {
    for (options, input, fields, offset) in EXAMPLES {
        let fields: Fields = fields
            .iter()
            .map(|(path, value)| (path.to_vec(), value.to_vec()))
            .collect();
        let outcome = offset.map_or(Outcome::Complete, |offset| Outcome::Malformed { offset });
        assert_eq!(
            run_with(*options, Limits::default(), &[input]),
            (fields, outcome),
            "{options:?} {}",
            input.escape_ascii()
        );
    }
}

/// Without the option `percent` there is no escape.
#[test]
fn a_limit_leaves_out_only_an_escape_that_would_be_decoded() {
    let limits = Limits {
        body_bytes: 4,
        ..Limits::default()
    };
    for (percent, value) in [(false, "x%"), (true, "x")] {
        assert_eq!(
            run_with((b'&', percent, false), limits, &[b"a=x%41"]),
            (kv(&[("a", value)]), Outcome::Incomplete(LimitKind::Body))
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
            output_bytes: 4,
            ..Limits::default()
        },
        Limits {
            fields: 1,
            ..Limits::default()
        },
    ];
    for (options, input, _, _) in EXAMPLES {
        for limits in small {
            let whole = run_with(*options, limits, &[input]);
            for at in 0..=input.len() {
                let (left, right) = input.split_at(at);
                for pieces in [&[left, right][..], &[&[], left, &[], right, &[]]] {
                    assert_eq!(
                        run_with(*options, limits, pieces),
                        whole,
                        "{options:?} {} at {at}, {limits:?}",
                        input.escape_ascii()
                    );
                }
            }
            let bytes: Vec<_> = input.chunks(1).collect();
            assert_eq!(
                run_with(*options, limits, &bytes),
                whole,
                "{}",
                input.escape_ascii()
            );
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
    for (options, input, _, _) in EXAMPLES {
        let mut budget = Budget::new(limits);
        let mut sink = Collect::default();
        let mut decoder = UrlEncoded::with_decoding(options.0, options.1, options.2);
        decoder.push(input, &mut budget, &mut sink).unwrap();
        let _ = decoder.finish(&mut budget, &mut sink);
        assert_eq!(budget.enter(), Ok(()), "{}", input.escape_ascii());
    }
}

/// `depth` and `layers` are not in the list: this decoder never charges them. Only nested decoding
/// uses `layers`.
#[test]
fn every_limit_ends_with_incomplete() {
    const PLAIN: Options = (b';', false, false);
    let all = Limits::default();
    let long = [&b"a="[..], &[b'1'; 70_000]].concat();
    for (limits, input, fields, kind) in [
        (
            Limits {
                body_bytes: 7,
                ..all
            },
            &b"a=1;b=%4"[..],
            kv(&[("a", "1"), ("b", "%")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 7,
                ..all
            },
            b"a=1;b=%4",
            kv(&[("a", "1"), ("b", "%")]),
            LimitKind::Work,
        ),
        (
            Limits { fields: 1, ..all },
            b"a=1;b=%4",
            kv(&[("a", "1")]),
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 4,
                ..all
            },
            b"a=1;b=%4",
            kv(&[("a", "1")]),
            LimitKind::Output,
        ),
        (Limits { ratio: 0, ..all }, &long, vec![], LimitKind::Ratio),
    ] {
        let found = run_with(PLAIN, limits, &[input]);
        assert_eq!(found, (fields, Outcome::Incomplete(kind)), "{kind:?}");
    }
    let limits = Limits {
        depth: 0,
        layers: 0,
        ..all
    };
    assert_eq!(run_with(PLAIN, limits, &[b"a=1"]).1, Outcome::Complete);
}
