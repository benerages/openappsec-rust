#![allow(clippy::indexing_slicing)]

mod common;

use common::Collect;
use oas_decode::{
    Budget, Decoder, FileTail, FileType, LimitKind, Limits, Outcome, PdfTail, SensorData, Skipped,
};

type Found = (Vec<(Skipped, u64)>, Outcome);

fn decode(mut decoder: impl Decoder, limits: Limits, pieces: &[&[u8]]) -> Found {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut pushed = Ok(());
    // Goes on after an error: it must stay.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed, "{pushed:?}, {result:?}");
        // Only the end of the value tells whether it is skipped.
        assert_eq!((decoder.stopped_at(), sink.skipped.len()), (None, 0));
        pushed = result;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    assert!(sink.fields.is_empty());
    (sink.skipped, outcome)
}

fn run(what: Skipped, limits: Limits, pieces: &[&[u8]]) -> Found {
    match what {
        Skipped::Pdf => decode(PdfTail::new(), limits, pieces),
        Skipped::File(kind) => decode(FileTail::new(kind), limits, pieces),
        Skipped::SensorData => decode(SensorData::new(), limits, pieces),
    }
}

/// `offset` is the one of the error, if there is one.
fn expected(what: Skipped, input: &[u8], offset: Option<u64>) -> Found {
    match offset {
        Some(offset) => (vec![], Outcome::Malformed { offset }),
        None => (vec![(what, input.len() as u64)], Outcome::Complete),
    }
}

const PNG: Skipped = Skipped::File(FileType::Png);
const JPEG: Skipped = Skipped::File(FileType::Jpeg);
const PDF_FILE: Skipped = Skipped::File(FileType::Pdf);
const PNG_END: &[u8] = b"IEND\xaeB`\x82";

/// The tables of `docs/behaviour/skipped.md` and the limits of the windows.
fn examples() -> Vec<(Skipped, Vec<u8>, Option<u64>)> {
    let pdf = |end: &[u8]| [b"%PDF-1.4 abc %%EOF", end].concat();
    let png = |end: &[u8]| [b"\x89PNG....", PNG_END, end].concat();
    let sensor = |end: &[u8]| [b"{\"sensor_data\":\"abc", end].concat();
    vec![
        (Skipped::Pdf, pdf(b""), None),
        (Skipped::Pdf, pdf(b"\r\n"), None),
        (Skipped::Pdf, pdf(&[b'\n'; 15]), None),
        (Skipped::Pdf, pdf(b" \0\r\n"), None),
        (Skipped::Pdf, b"abc%%EOF".to_vec(), None),
        (Skipped::Pdf, b"%%EOF%%EOF".to_vec(), None),
        (Skipped::Pdf, b"%%EOFx%%EOF".to_vec(), None),
        (Skipped::Pdf, pdf(&[b'\n'; 16]), Some(34)),
        (Skipped::Pdf, pdf(b"x"), Some(18)),
        (Skipped::Pdf, pdf(b"\nxyz"), Some(19)),
        // The byte after the last whole end counts.
        (Skipped::Pdf, b"%%EOFx%%EOFy%%EO".to_vec(), Some(11)),
        (Skipped::Pdf, pdf(b"\t"), Some(18)),
        (Skipped::Pdf, b"%PDF-1.4 %%%EOF".to_vec(), Some(15)),
        (Skipped::Pdf, b"%PDF-1.4".to_vec(), Some(8)),
        (Skipped::Pdf, b"abc%%EO".to_vec(), Some(7)),
        (Skipped::Pdf, b"".to_vec(), Some(0)),
        (PNG, PNG_END.to_vec(), None),
        (PNG, png(b""), None),
        (PNG, png(&[b'x'; 12]), None),
        (PNG, png(&[b'x'; 13]), Some(29)),
        (PNG, b"\x89PNG....".to_vec(), Some(8)),
        (PNG, b"".to_vec(), Some(0)),
        (JPEG, b"xx\xff\xd9".to_vec(), None),
        (JPEG, [&b"\xff\xd9"[..], &[0; 18]].concat(), None),
        (JPEG, [&b"\xff\xd9"[..], &[0; 19]].concat(), Some(21)),
        (JPEG, b"\xff\xff\xd9".to_vec(), None),
        (JPEG, b"\xff".to_vec(), Some(1)),
        (PDF_FILE, b"%%EOF".to_vec(), None),
        (PDF_FILE, b"%%%EOFx".to_vec(), None),
        (PDF_FILE, PNG_END.to_vec(), Some(8)),
        (Skipped::SensorData, sensor(b"\"}"), None),
        (Skipped::SensorData, sensor(b"\"}\r\n"), None),
        (Skipped::SensorData, sensor(b"\"}   "), None),
        (Skipped::SensorData, sensor(b"\"}    "), Some(25)),
        (Skipped::SensorData, sensor(b"\"}\0"), None),
        (Skipped::SensorData, sensor(b"\"}\0\0\0"), None),
        (Skipped::SensorData, sensor(b"\0\"}"), Some(22)),
        (Skipped::SensorData, sensor(b"\"\0}"), Some(22)),
        // This NUL is not among the last 5 bytes.
        (Skipped::SensorData, sensor(b"\0abc\"}"), None),
        (Skipped::SensorData, sensor(b"\0ab\"}"), Some(24)),
        (Skipped::SensorData, sensor(b"\""), Some(20)),
        (Skipped::SensorData, b"\"}".to_vec(), None),
        (Skipped::SensorData, b"".to_vec(), Some(0)),
    ]
}

#[test]
fn the_examples_are_skipped_or_malformed() {
    for (what, input, offset) in examples() {
        let found = run(what, Limits::default(), &[&input]);
        let expected = expected(what, &input, offset);
        assert_eq!(found, expected, "{what:?} {}", input.escape_ascii());
    }
}

#[test]
fn every_split_gives_the_same_fields() {
    for (what, input, offset) in examples() {
        let whole = expected(what, &input, offset);
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            let pieces = [&b""[..], left, b"", right, b""];
            let found = run(what, Limits::default(), &pieces);
            assert_eq!(found, whole, "{what:?} {input:?} split at {at}");
        }
        for size in 1..=6 {
            let pieces: Vec<_> = input.chunks(size).collect();
            let found = run(what, Limits::default(), &pieces);
            assert_eq!(found, whole, "{what:?} {input:?} in pieces of {size}");
        }
    }
}

/// The end counts from the end of the value, not of the last piece.
#[test]
fn the_window_is_the_end_of_the_whole_value() {
    let late = [b'x'; 13];
    let pieces = [&b"\x89PNG...."[..], PNG_END, &late];
    let found = run(PNG, Limits::default(), &pieces);
    assert_eq!(found, (vec![], Outcome::Malformed { offset: 29 }));
    let pieces = [PNG_END, &late[..6], &late[..6]];
    let found = run(PNG, Limits::default(), &pieces);
    assert_eq!(found, (vec![(PNG, 20)], Outcome::Complete));
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    for (what, input, _) in examples() {
        for n in 0..=40_u8 {
            let mut all = [Limits::default(); 2];
            all[0].body_bytes = n.into();
            all[1].work_bytes = n.into();
            for limits in all {
                let whole = run(what, limits, &[&input]);
                for at in 0..=input.len() {
                    let (left, right) = input.split_at(at);
                    let found = run(what, limits, &[left, b"", right]);
                    assert_eq!(found, whole, "{input:?} split at {at} with {limits:?}");
                }
            }
        }
    }
}

/// `depth`, `fields`, `output_bytes` and `ratio` are never charged, because nothing is reported
/// but one event without content. Only nested decoding uses `layers`.
#[test]
fn every_limit_ends_with_incomplete() {
    let default = Limits::default();
    for (what, end) in [
        (Skipped::Pdf, &b"%%EOF"[..]),
        (PNG, PNG_END),
        (JPEG, b"\xff\xd9"),
        (PDF_FILE, b"%%EOF"),
        (Skipped::SensorData, b"\"}"),
    ] {
        // The part up to the limit ends like a whole value, but it is none.
        let input = [end, b" "].concat();
        let length = end.len() as u64;
        for (limits, kind) in [
            (
                Limits {
                    body_bytes: length,
                    ..default
                },
                LimitKind::Body,
            ),
            (
                Limits {
                    work_bytes: length,
                    ..default
                },
                LimitKind::Work,
            ),
        ] {
            let incomplete = (vec![], Outcome::Incomplete(kind));
            assert_eq!(run(what, limits, &[&input]), incomplete, "{what:?}");
            let whole = (vec![(what, length)], Outcome::Complete);
            assert_eq!(run(what, limits, &[end]), whole, "{what:?}");
        }
        let limits = Limits {
            depth: 0,
            fields: 0,
            layers: 0,
            output_bytes: 0,
            ratio: 0,
            ..default
        };
        let whole = (vec![(what, length)], Outcome::Complete);
        assert_eq!(run(what, limits, &[end]), whole, "{what:?}");
    }
}

/// No level is opened, so all of them are still there afterwards.
#[test]
fn an_enter_has_a_leave() {
    fn check(mut decoder: impl Decoder, input: &[u8], body_bytes: u64) {
        let mut budget = Budget::new(Limits {
            depth: 1,
            layers: 1,
            body_bytes,
            ..Limits::default()
        });
        let mut sink = Collect::default();
        let _ = decoder.push(input, &mut budget, &mut sink);
        let _ = decoder.finish(&mut budget, &mut sink);
        assert_eq!((budget.enter(), budget.enter_layer()), (Ok(()), Ok(())));
    }
    for body_bytes in [1, 1000] {
        check(PdfTail::new(), b"%%EOF", body_bytes);
        check(FileTail::new(FileType::Png), PNG_END, body_bytes);
        check(SensorData::new(), b"\"}", body_bytes);
    }
}
