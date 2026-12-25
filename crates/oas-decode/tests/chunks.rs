//! The result does not depend on how the input was cut into pieces.

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{Budget, LimitKind, Limits, Outcome, UrlEncoded};

fn urlencoded(pieces: &[&[u8]], limits: Limits) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = UrlEncoded::new(b'&');
    for piece in pieces {
        if decoder.push(piece, &mut budget, &mut sink).is_err() {
            break;
        }
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    (sink.0, outcome)
}

const URLENCODED: &[&[u8]] = &[
    b"a=1&b=x%20y+z",
    b"a=1&a=2",
    b"=v&k&&",
    b"a=%zz%4",
    b"a=%00%ff",
    b"",
    b"%61+b%zz=1",
    b"=&k=",
    b"a=%",
    b"a=%&b=%4&c%=%+%%41",
    b"a%3Db=%26c%2541",
    b"a=b=c",
    b" \x00\xff=\n\xc3",
];

#[test]
fn every_split_gives_the_same_fields() {
    for input in URLENCODED {
        let whole = urlencoded(&[input], Limits::default());
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            assert_eq!(
                urlencoded(&[left, right], Limits::default()),
                whole,
                "{input:?} split at {at}"
            );
        }
    }
}

#[test]
fn single_bytes_give_the_same_fields() {
    for input in URLENCODED {
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(
            urlencoded(&bytes, Limits::default()),
            urlencoded(&[input], Limits::default()),
            "{input:?}"
        );
    }
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    let input: &[u8] = b"a=1&b=%323&c=4&d=5";
    let body = Limits {
        body_bytes: 9,
        ..Limits::default()
    };
    let work = Limits {
        work_bytes: 9,
        ..Limits::default()
    };
    let fields = Limits {
        fields: 1,
        ..Limits::default()
    };
    let output = Limits {
        output_bytes: 4,
        ..Limits::default()
    };
    let cut = kv(&[("a", "1"), ("b", "2")]);
    let first = kv(&[("a", "1")]);
    for at in 0..=input.len() {
        let (left, right) = input.split_at(at);
        for (limits, found, kind) in [
            (body, &cut, LimitKind::Body),
            (work, &cut, LimitKind::Work),
            (fields, &first, LimitKind::Fields),
            (output, &first, LimitKind::Output),
        ] {
            assert_eq!(
                urlencoded(&[left, right], limits),
                (found.clone(), Outcome::Incomplete(kind)),
                "split at {at}"
            );
        }
    }
}
