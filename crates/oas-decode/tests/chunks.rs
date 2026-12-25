//! The result does not depend on how the input was cut into pieces.

mod common;

use common::{Collect, Fields, JSON_DOES_NOT_FIT, JSON_ENDS_TOO_EARLY, kv};
use oas_decode::{Budget, Decoder, Json, LimitKind, Limits, Outcome, UrlEncoded};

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
    (sink.fields, outcome)
}

fn json(pieces: &[&[u8]], limits: Limits) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Json::new(b"json");
    for piece in pieces {
        if decoder.push(piece, &mut budget, &mut sink).is_err() {
            break;
        }
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    (sink.fields, outcome)
}

const URLENCODED: &[&[u8]] = &[
    b"a=1&b=x%20y+z",
    b"a=1&a=2",
    b"=v&k&&",
    b"a=%zz%4",
    b"a=%00%ff",
    b"",
    b"&",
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
    // The second input ends right after the field that hits the last two limits.
    for (input, limits, found, kind) in [
        (&b"a=1&b=%323&c=4&d=5"[..], body, &cut, LimitKind::Body),
        (b"a=1&b=%323&c=4&d=5", work, &cut, LimitKind::Work),
        (
            b"a=1&bc=%323",
            body,
            &kv(&[("a", "1"), ("bc", "")]),
            LimitKind::Body,
        ),
        (
            b"a=1&b=%%323",
            work,
            &kv(&[("a", "1"), ("b", "%")]),
            LimitKind::Work,
        ),
        (b"a=1&b=%323&c=4&d=5", fields, &first, LimitKind::Fields),
        (b"a=1&b=%323&c=4&d=5", output, &first, LimitKind::Output),
        (b"a=1&b=%323&", fields, &first, LimitKind::Fields),
        (b"a=1&b=%323&", output, &first, LimitKind::Output),
    ] {
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            assert_eq!(
                urlencoded(&[left, right], limits),
                (found.clone(), Outcome::Incomplete(kind)),
                "{input:?} split at {at}"
            );
        }
    }
}

/// Inputs for JSON, besides the malformed ones in `common`.
const JSON: &[&[u8]] = &[
    br#"{"a":{"b":[1,"x"]}}"#,
    br#"{"a":{"b":1,"c":[[{"d":2},3],{}],"e":{}},"f":4}"#,
    br#"{"a":1,"a":2}"#,
    br#"{"":1,"a":{"":2,"":{"b":3}},"c":""}"#,
    br#"{"a":"\u003cb\u003e"}"#,
    br#"{"\u0061\n":"x\"\\\/\b\f\n\r\ty"}"#,
    br#""\u0000\u00e9\u20AC""#,
    br#""\ud83d\ude00\ud800'\ud800\n\ud800\u0027\ud800\ud83d\ude00\udc00\ud800""#,
    br#"{"a":true,"b":null,"c":false}"#,
    b"[0,-0,12,-1.50,1e5,1E+05,0.1e-10]",
    b"-1.5e+10",
    b" /* \" * **/ {\t\"a\"\n:\r1 // }\n\x0b,\x0c\"b\"/**/:[ ] , \"c\":2/**/} // end",
    br#"{"a":1} x"#,
    br#"{"a":1} {"b":2} x"#,
    b"01-2\"x\"true",
    br#"{"a":"#,
    br#"{"a":"x"#,
    b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
    b"\"\xff\"",
    b"{\"k\0\":\"\0\xc3\"}",
];

fn all_json() -> impl Iterator<Item = &'static [u8]> {
    let malformed = JSON_DOES_NOT_FIT.iter().map(|(input, _)| *input);
    let early = JSON_ENDS_TOO_EARLY.iter().map(|input| input.as_bytes());
    JSON.iter().copied().chain(malformed).chain(early)
}

#[test]
fn every_split_gives_the_same_json_fields() {
    for input in all_json() {
        let whole = json(&[input], Limits::default());
        for at in 0..=input.len() {
            let (left, right) = input.split_at(at);
            assert_eq!(
                json(&[left, right], Limits::default()),
                whole,
                "{input:?} split at {at}"
            );
        }
    }
}

#[test]
fn single_bytes_give_the_same_json_fields() {
    for input in all_json() {
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(
            json(&bytes, Limits::default()),
            json(&[input], Limits::default()),
            "{input:?}"
        );
    }
}

#[test]
fn every_split_of_json_hits_a_limit_at_the_same_place() {
    for input in all_json() {
        for n in 0..=20u8 {
            let all = [
                Limits {
                    body_bytes: n.into(),
                    ..Limits::default()
                },
                Limits {
                    work_bytes: n.into(),
                    ..Limits::default()
                },
                Limits {
                    output_bytes: n.into(),
                    ..Limits::default()
                },
                Limits {
                    fields: n.into(),
                    ..Limits::default()
                },
                Limits {
                    depth: n.into(),
                    ..Limits::default()
                },
            ];
            for limits in all {
                let whole = json(&[input], limits);
                for at in 0..=input.len() {
                    let (left, right) = input.split_at(at);
                    assert_eq!(
                        json(&[left, right], limits),
                        whole,
                        "{input:?} split at {at} with {limits:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_path_repeated_in_many_pieces_is_not_a_ratio() {
    let input = format!("{{\"{}\":[1{}]}}", "k".repeat(500), ",1".repeat(1999));
    let pieces: Vec<&[u8]> = input.as_bytes().chunks(100).collect();
    let (fields, outcome) = json(&pieces, Limits::default());
    assert_eq!((fields.len(), outcome), (2000, Outcome::Complete));
}
