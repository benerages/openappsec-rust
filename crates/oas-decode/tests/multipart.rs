mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Multipart, Outcome};

/// Input, fields, and whether the input is complete.
type Row = (
    &'static [u8],
    &'static [(&'static [u8], &'static [u8])],
    bool,
);

fn owned(fields: &[(&[u8], &[u8])]) -> Fields {
    let field = |(name, value): &(&[u8], &[u8])| (name.to_vec(), value.to_vec());
    fields.iter().map(field).collect()
}

fn run_with<'a>(
    boundary: &[u8],
    limits: Limits,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Multipart::new(boundary);
    let mut hit = None;
    for piece in pieces {
        let pushed = decoder.push(piece, &mut budget, &mut sink).err();
        assert!(hit.is_none() || pushed == hit, "{hit:?}, then {pushed:?}");
        hit = pushed;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Some(kind) = hit {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(b"B", Limits::default(), [input])
}

/// The examples of `docs/behaviour/multipart.md`. The boundary is `B`.
const EXAMPLES: &[Row] = &[
(b"", &[], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\ny\r\nz\r\n--B--", &[(b"a", b"x"), (b"b", b"y\r\nz")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--B--", &[(b"a", b"")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B--\r\n", &[], false),
(b"--B\r\n\r\nx\r\n--B--", &[(b"", b"x")], true),
(b"--B\r\n\r\n\r\n--B--", &[(b"", b"")], true),
(b"--B\r\n: a\r\n\r\nx\r\n--B--", &[(b"", b"x")], true),
(b"--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--", &[(b"", b"x")], true),
(b"--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; filename=\"q\"\r\n\r\ny\r\n--B--", &[(b"part-1", b"x"), (b"part-2", b"y")], true),
(b"--B--", &[], false),
(b"\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--", &[], false),
(b"pre\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--", &[], false),
(b"--B\nContent-Disposition: form-data; name=\"a\"\n\nx\n--B--", &[], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx", &[], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B", &[(b"a", b"x")], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B \r\n", &[(b"a", b"x")], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B-x", &[(b"a", b"x")], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BC\r\ny\r\n--B--", &[(b"a", b"x")], false),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\r\n-\r\n--B--", &[(b"a", b"x\r\r\n-")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--trailing", &[(b"a", b"x")], true),
(b"--B\r\ncontent-disposition:form-data;NAME=a\r\n\r\nx\r\n--B--", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name= \"a\"\r\n\r\nx\r\n--B--", &[(b" \"a\"", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a%62+c\"\r\n\r\nx\r\n--B--", &[(b"ab c", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\\\"b\"\r\n\r\nx\r\n--B--", &[(b"a\\", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; name=b\r\n\r\nx\r\n--B--", &[(b"b", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--", &[(b"part-1", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"; name\r\n\r\nx\r\n--B--", &[(b"part-1", b"x")], true),
(b"--B\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\nx\r\n--B--", &[], false),
(b"--B\r\nX_Y: 1\r\n\r\nx\r\n--B--", &[], false),
(b"--B\r\nX1: 1\r\n\r\nx\r\n--B--", &[], false),
(b"--B\r\nContent-Disposition : form-data; name=\"a\"\r\n\r\nx\r\n--B--", &[], false),
(b"--B\r\nfoo\r\nx\r\n--B--", &[(b"", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B\r\n\r\nx\r\n--B--", &[(b"a", b"--B\r\n\r\nx")], true),
(b"--B\r\nfoo\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\ny\r\n--B--", &[(b"", b"x"), (b"a", b"y")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\n\r\ny\r\n--B--", &[(b"a", b"x"), (b"", b"y")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\x00b\"\r\n\r\nx\x00y\r\n--B--", &[(b"a\x00b", b"x\x00y")], true),
(b"--B\r\nContent-Disposition: form-data; name=a+%\r\n\r\nx\r\n--B--", &[(b"a %", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a%zz\r\n\r\nx\r\n--B--", &[(b"a%zz", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a+%zz\"\r\n\r\nx\r\n--B--", &[(b"a %zz", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name*=UTF-8''a\r\n\r\nx\r\n--B--", &[(b"part-1", b"x")], true),
(b"--B\r\nContent-Disposition:\r\n\r\nx\r\n--B--", &[(b"part-1", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; n=b\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; nam=b\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; names=b\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a;\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; \r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; =b\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\";\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a%41\r\n\r\nx\r\n--B--\r\n", &[(b"aA", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a+\r\n\r\nx\r\n--B--\r\n", &[(b"a ", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name =a\r\n\r\nx\r\n--B--\r\n", &[(b"part-1", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a\";;x=1\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; NAM=b\r\n\r\nx\r\n--B--\r\n", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: name=a; form-data\r\n\r\nx\r\n--B--", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\x00z\r\n\r\nx\r\n--B--", &[(b"\x00z", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=a; na\x00e=z\r\n\r\nx\r\n--B--", &[(b"a", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a%\"\r\n\r\nx\r\n--B--", &[(b"a%", b"x")], true),
(b"--B\r\nContent-Disposition: form-data; name=\"a;b\"\r\n\r\nx\r\n--B--", &[(b"a;b", b"x")], true),
];

/// Data that looks like the beginning of a delimiter.
const MORE: &[Row] = &[
    (
        b"--B\r\n\r\nx\r\n-\r\n--\r\n--C\r\n\r\n--B--",
        &[(b"", b"x\r\n-\r\n--\r\n--C\r\n")],
        true,
    ),
    (b"--B\r\n\r\n\r\r\r\n--B--", &[(b"", b"\r\r")], true),
    (b"--B\r\n\r\nx\r\n--B\rx", &[(b"", b"x")], false),
    (
        b"--B\r\n\r\nx\r\n--B--\r\n--B\r\n\r\ny\r\n--B--",
        &[(b"", b"x")],
        true,
    ),
    (b"--B\r\nA: b\rc\r\n\r\nx\r\n--B--", &[], false),
];

fn examples() -> impl Iterator<Item = &'static Row> {
    EXAMPLES.iter().chain(MORE)
}

#[test]
fn the_examples_have_their_fields() {
    for (input, fields, is_complete) in examples() {
        let (found, outcome) = run(input);
        assert_eq!(found, owned(fields), "{}", input.escape_ascii());
        assert_eq!(
            outcome == Outcome::Complete,
            *is_complete,
            "{}: {outcome:?}",
            input.escape_ascii()
        );
    }
}

#[test]
fn the_first_byte_that_does_not_fit_is_named() {
    for (input, offset, is_stopped) in [
        (&b""[..], 0, false),
        (b"--", 2, false),
        (b"x--B", 0, true),
        (b"--Bx", 3, true),
        (b"--B\n", 3, true),
        (b"--B\r\r", 4, true),
        (b"--B\r\nX_Y: 1", 6, true),
        (b"--B\r\nX: 1\r\r", 10, true),
        (b"--B\r\n\r\r", 6, true),
        (b"--B\r\n\r\nxyz", 10, false),
        (b"--B\r\n\r\nx\r\n--B-x\r\n", 14, true),
        (b"--B\r\n\r\nx\r\n--B-", 14, false),
    ] {
        let mut budget = Budget::new(Limits::default());
        let mut sink = Collect::default();
        let mut decoder = Multipart::new(b"B");
        assert_eq!(decoder.push(input, &mut budget, &mut sink), Ok(()));
        let context = input.escape_ascii();
        let stopped = is_stopped.then_some(offset);
        assert_eq!(decoder.stopped_at(), stopped, "{context}");
        assert_eq!(
            decoder.finish(&mut budget, &mut sink),
            Outcome::Malformed { offset },
            "{context}"
        );
    }
}

#[test]
fn the_boundary_can_have_any_bytes() {
    // An empty one leaves the two hyphens.
    for boundary in ["", "a b", "\r\n--", "-----0", "\0"] {
        let input = format!(
            "--{boundary}\r\n\r\nx\r\n-\r\n--{boundary}\r\nContent-Disposition: a; name=b\r\n\r\ny\r\n--{boundary}--"
        );
        assert_eq!(
            run_with(boundary.as_bytes(), Limits::default(), [input.as_bytes()]),
            (kv(&[("", "x\r\n-"), ("b", "y")]), Outcome::Complete),
            "{boundary:?}"
        );
    }
}

#[test]
fn a_long_parameter_is_an_ordinary_value() {
    let long = "n".repeat(16_384);
    let input = format!("--B\r\nContent-Disposition: form-data; name=\"{long}\"\r\n\r\nx\r\n--B--");
    assert_eq!(
        run(input.as_bytes()),
        (kv(&[(&long, "x")]), Outcome::Complete)
    );
}

#[test]
fn a_header_name_cut_in_two_pieces_is_not_kept() {
    // The letters before the line end are the beginning of the name that counts. With the next
    // header they would make it whole.
    let part = |lines: &str| format!("--B\r\n{lines}\r\nx\r\n--B\r\n");
    let input = part("Content-") + "Disposition: form-data; name=a\r\n\r\ny\r\n--B--";
    let expected = (kv(&[("", "x"), ("", "y")]), Outcome::Complete);
    for at in 0..=input.len() {
        let (left, right) = input.as_bytes().split_at(at);
        let found = run_with(b"B", Limits::default(), [left, right]);
        assert_eq!(found, expected, "split at {at}");
    }
}

#[test]
fn only_the_whole_header_name_counts() {
    for name in [
        "Content-Dispositio",
        "Content-Dispositions",
        "XContent-Disposition",
        "",
    ] {
        let input = format!("--B\r\n{name}: form-data; name=a\r\n\r\nx\r\n--B--");
        assert_eq!(run(input.as_bytes()).0, kv(&[("", "x")]), "{name}");
    }
}

fn small_limits() -> impl Iterator<Item = Limits> {
    let all = Limits::default();
    let small = (0..=90u8).flat_map(move |n| {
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
                output_bytes: (n / 8).into(),
                fields: (n % 8).into(),
                ..all
            },
        ]
    });
    [all].into_iter().chain(small)
}

#[test]
fn every_split_gives_the_same_fields() {
    for limits in small_limits() {
        for (input, ..) in examples() {
            let whole = run_with(b"B", limits, [*input]);
            let same = |pieces: &[&[u8]]| {
                assert_eq!(
                    run_with(b"B", limits, pieces.iter().copied()),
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

/// `depth` and `layers` are never charged: parts are not inside each other here, and only nested
/// decoding opens layers. The ratio can only be hit if it is below 1, because no part is longer
/// than its text.
#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let two = "--B\r\n\r\nxy\r\n--B\r\n\r\nz\r\n--B--";
    let long = format!("--B\r\n\r\n{}\r\n--B--", "x".repeat(70_000));
    for (limits, input, found, kind) in [
        // The part in which the limit cuts is reported as far as it is known.
        (
            Limits {
                body_bytes: 8,
                ..all
            },
            two,
            kv(&[("", "x")]),
            LimitKind::Body,
        ),
        (
            Limits {
                work_bytes: 8,
                ..all
            },
            two,
            kv(&[("", "x")]),
            LimitKind::Work,
        ),
        // The line end can belong to a delimiter, so it is left out.
        (
            Limits {
                body_bytes: 12,
                ..all
            },
            two,
            kv(&[("", "xy")]),
            LimitKind::Body,
        ),
        // In the headers there is no data yet.
        (
            Limits {
                body_bytes: 6,
                ..all
            },
            two,
            kv(&[]),
            LimitKind::Body,
        ),
        (
            Limits { fields: 1, ..all },
            two,
            kv(&[("", "xy")]),
            LimitKind::Fields,
        ),
        (
            Limits {
                output_bytes: 2,
                ..all
            },
            two,
            kv(&[("", "xy")]),
            LimitKind::Output,
        ),
        (Limits { ratio: 0, ..all }, &long, kv(&[]), LimitKind::Ratio),
    ] {
        assert_eq!(
            run_with(b"B", limits, [input.as_bytes()]),
            (found, Outcome::Incomplete(kind)),
            "{limits:?}"
        );
    }
}

#[test]
fn the_name_counts_as_output() {
    let input = b"--B\r\nContent-Disposition: a; name=bcd\r\n\r\nx\r\n--B--";
    for (output_bytes, outcome) in [
        (4, Outcome::Complete),
        (3, Outcome::Incomplete(LimitKind::Output)),
    ] {
        let limits = Limits {
            output_bytes,
            ..Limits::default()
        };
        assert_eq!(run_with(b"B", limits, [&input[..]]).1, outcome);
    }
}

#[test]
fn an_enter_has_a_leave() {
    for limits in small_limits() {
        for (input, ..) in examples() {
            let mut budget = Budget::new(Limits { depth: 2, ..limits });
            budget.enter().unwrap();
            let mut sink = Collect::default();
            let mut decoder = Multipart::new(b"B");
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
