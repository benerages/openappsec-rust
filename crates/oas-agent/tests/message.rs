//! The messages of the module and the digest of a request.
//!
//! The bytes are written by hand from `docs/behaviour/messages.md` and `docs/behaviour/observer.md`.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use oas_agent::{BadMessage, Counters, CppVerdict, Digest, Done, Message, Start, encode, parse};

/// The most bytes that a message has.
const MOST: usize = 65_532;

const START: &str = "
    00 00  03 00 00 00
    08 00  48 54 54 50 2F 31 2E 31
    04 00  50 4F 53 54
    0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D
    08 00  31 30 2E 30 2E 30 2E 32
    50 00
    0A 00  2F 61 25 32 30 62 3F 78 3D 31
    09 00  31 39 32 2E 30 2E 32 2E 37
    40 9C
    0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D
    04 00  2F 61 20 62
    00 00";

const HEADERS: &str = "
    01 00  03 00 00 00  01  00
    04 00  48 6F 73 74
    0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D
    0E 00  43 6F 6E 74 65 6E 74 2D 4C 65 6E 67 74 68
    01 00  33";

const BODY: &str = "02 00  03 00 00 00  01  00  61 3D 31";

const END: &str = "03 00  03 00 00 00";

const ANSWER: &str = "
    01 80  03 00 00 00  00 00  9C 01 00 00  00 10 A5 D4 E8 00 00 00  00";

const ANSWER_WITH_ID: &str = "
    01 80  03 00 00 00  02 00  2C 03 00 00  20 B1 AC D4 E8 00 00 00  24
    30 30 30 30 30 30 30 30 2D 30 30 30 30 2D 34 30 30 30 2D 38 30 30 30 2D
    30 30 30 30 30 30 30 30 30 30 30 31";

const DONE: &str = "02 80  03 00 00 00  05  02 00  93 01";

const COUNTERS: &str = "
    03 80  00 00 00 00
    0A 00 00 00 00 00 00 00  07 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
    01 00 00 00 00 00 00 00  01 00 00 00 00 00 00 00  2C 01 00 00 00 00 00 00";

const VERDICTS: [CppVerdict; 9] = [
    CppVerdict::Inspect,
    CppVerdict::Accept,
    CppVerdict::Drop,
    CppVerdict::Inject,
    CppVerdict::Irrelevant,
    CppVerdict::Reconf,
    CppVerdict::Delayed,
    CppVerdict::LimitResponseHeaders,
    CppVerdict::CustomResponse,
];

fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

/// `bytes` and then `more`.
fn joined(bytes: &[u8], more: &[u8]) -> Vec<u8> {
    [bytes, more].concat()
}

/// A length and its text, as they stand in a message.
fn text(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap();
    joined(&len.to_le_bytes(), bytes)
}

/// An output that a function of `encode` has to clear.
fn used() -> Vec<u8> {
    vec![0xEE; 100]
}

/// Writes what was read once more. `part` is the number of a piece of the body.
fn encoded(message: &Message<'_>, part: u8) -> Vec<u8> {
    let mut out = used();
    match *message {
        Message::Start { session, start } => encode::start(session, &start, &mut out),
        Message::Headers { session, headers } => {
            let all: Vec<_> = headers.iter().collect();
            encode::headers(session, headers.first, headers.last, &all, &mut out);
        }
        Message::Body {
            session,
            last,
            data,
        } => encode::body(session, last, part, data, &mut out),
        Message::End { session } => encode::end(session, &mut out),
        Message::Answer {
            session,
            verdict,
            wait_us,
            at_ns,
            uuid,
        } => encode::answer(session, verdict, wait_us, at_ns, uuid, &mut out),
        Message::Done { session, done } => encode::done(session, &done, &mut out),
        Message::Counters(counters) => encode::counters(&counters, &mut out),
        Message::Other { kind } => panic!("kind {kind} cannot be written"),
    }
    out
}

/// The headers of a packet, after its session, mark and number were compared.
fn headers_of(bytes: &[u8], session: u32, first: u8, last: bool) -> Vec<(&[u8], &[u8])> {
    match parse(bytes) {
        Ok(Message::Headers {
            session: read,
            headers,
        }) => {
            assert_eq!((read, headers.first, headers.last), (session, first, last));
            headers.iter().collect()
        }
        other => panic!("{other:?}"),
    }
}

/// `SplitMix64` with a fixed seed, so that each run has the same messages.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(end).unwrap()).unwrap()
    }

    fn flag(&mut self) -> bool {
        self.next() & 1 == 1
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }

    fn u32(&mut self) -> u32 {
        u32::try_from(self.next() >> 32).unwrap()
    }

    /// Up to `most` bytes of any value.
    fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1)).map(|_| self.byte()).collect()
    }
}

#[test]
fn the_bytes_of_each_kind_are_fixed() {
    let example = Start {
        protocol: b"HTTP/1.1",
        method: b"POST",
        host: b"example.com",
        listening_ip: b"10.0.0.2",
        listening_port: 80,
        uri: b"/a%20b?x=1",
        client_ip: b"192.0.2.7",
        client_port: 40_000,
        parsed_host: b"example.com",
        parsed_uri: b"/a b",
        tag: b"",
    };
    let bytes = hex(START);
    assert_eq!(bytes.len(), 93);
    assert_eq!(
        parse(&bytes),
        Ok(Message::Start {
            session: 3,
            start: example
        })
    );
    let mut out = used();
    encode::start(3, &example, &mut out);
    assert_eq!(out, bytes);

    let headers: [(&[u8], &[u8]); 2] = [(b"Host", b"example.com"), (b"Content-Length", b"3")];
    let bytes = hex(HEADERS);
    assert_eq!(bytes.len(), 46);
    assert_eq!(headers_of(&bytes, 3, 0, true), headers);
    let mut out = used();
    encode::headers(3, 0, true, &headers, &mut out);
    assert_eq!(out, bytes);

    let bytes = hex(BODY);
    assert_eq!(bytes.len(), 11);
    assert_eq!(
        parse(&bytes),
        Ok(Message::Body {
            session: 3,
            last: true,
            data: b"a=1"
        })
    );
    let mut out = used();
    encode::body(3, true, 0, b"a=1", &mut out);
    assert_eq!(out, bytes);
    encode::body(3, false, 5, b"a=1", &mut out);
    assert_eq!(out, hex("02 00  03 00 00 00  00  05  61 3D 31"));

    let bytes = hex(END);
    assert_eq!(bytes.len(), 6);
    assert_eq!(parse(&bytes), Ok(Message::End { session: 3 }));
    let mut out = used();
    encode::end(3, &mut out);
    assert_eq!(out, bytes);

    let bytes = hex(ANSWER);
    assert_eq!(bytes.len(), 21);
    assert_eq!(
        parse(&bytes),
        Ok(Message::Answer {
            session: 3,
            verdict: CppVerdict::Inspect,
            wait_us: 412,
            at_ns: 1_000_000_000_000,
            uuid: b""
        })
    );
    let mut out = used();
    encode::answer(
        3,
        CppVerdict::Inspect,
        412,
        1_000_000_000_000,
        b"",
        &mut out,
    );
    assert_eq!(out, bytes);

    let id = b"00000000-0000-4000-8000-000000000001";
    let bytes = hex(ANSWER_WITH_ID);
    assert_eq!(bytes.len(), 57);
    assert_eq!(
        parse(&bytes),
        Ok(Message::Answer {
            session: 3,
            verdict: CppVerdict::Drop,
            wait_us: 812,
            at_ns: 1_000_000_500_000,
            uuid: id
        })
    );
    let mut out = used();
    encode::answer(3, CppVerdict::Drop, 812, 1_000_000_500_000, id, &mut out);
    assert_eq!(out, bytes);

    let done = Done {
        answered: true,
        inspected: true,
        verdict: 2,
        status: 403,
        ..Done::default()
    };
    let bytes = hex(DONE);
    assert_eq!(bytes.len(), 11);
    assert_eq!(parse(&bytes), Ok(Message::Done { session: 3, done }));
    let mut out = used();
    encode::done(3, &done, &mut out);
    assert_eq!(out, bytes);

    let counters = Counters {
        sessions: 10,
        written: 7,
        unobserved: 0,
        dropped: 1,
        unsent: 1,
        transparent: 300,
    };
    let bytes = hex(COUNTERS);
    assert_eq!(bytes.len(), 54);
    assert_eq!(parse(&bytes), Ok(Message::Counters(counters)));
    let mut out = used();
    encode::counters(&counters, &mut out);
    assert_eq!(out, bytes);
}

/// In the examples some fields have the same value. Here each has its own, and each byte of the
/// session too.
#[test]
fn each_field_has_its_own_place() {
    let bytes = hex("
        00 00  04 03 02 01
        01 00 61  01 00 62  01 00 63  01 00 64  06 05
        01 00 65  01 00 66  08 07
        01 00 67  01 00 68  01 00 69");
    let start = Start {
        protocol: b"a",
        method: b"b",
        host: b"c",
        listening_ip: b"d",
        listening_port: 0x0506,
        uri: b"e",
        client_ip: b"f",
        client_port: 0x0708,
        parsed_host: b"g",
        parsed_uri: b"h",
        tag: b"i",
    };
    let session = 0x0102_0304;
    let message = Message::Start { session, start };
    assert_eq!(parse(&bytes), Ok(message));
    assert_eq!(encoded(&message, 0), bytes);

    let bytes = hex("
        03 80  00 00 00 00
        01 02 03 04 05 06 07 08  02 00 00 00 00 00 00 00  03 00 00 00 00 00 00 00
        04 00 00 00 00 00 00 00  05 00 00 00 00 00 00 00  06 00 00 00 00 00 00 00");
    let message = Message::Counters(Counters {
        sessions: 0x0807_0605_0403_0201,
        written: 2,
        unobserved: 3,
        dropped: 4,
        unsent: 5,
        transparent: 6,
    });
    assert_eq!(parse(&bytes), Ok(message));
    assert_eq!(encoded(&message, 0), bytes);

    for (bytes, message) in [
        (
            "02 00  04 03 02 01  00  00",
            Message::Body {
                session,
                last: false,
                data: b"",
            },
        ),
        ("03 00  04 03 02 01", Message::End { session }),
        (
            "01 80  04 03 02 01  06 00  08 07 06 05  01 02 03 04 05 06 07 08  01 78",
            Message::Answer {
                session,
                verdict: CppVerdict::Delayed,
                wait_us: 0x0506_0708,
                at_ns: 0x0807_0605_0403_0201,
                uuid: b"x",
            },
        ),
        (
            "02 80  04 03 02 01  00  0A 09  0C 0B",
            Message::Done {
                session,
                done: Done {
                    verdict: 0x090A,
                    status: 0x0B0C,
                    ..Done::default()
                },
            },
        ),
    ] {
        let bytes = hex(bytes);
        assert_eq!(parse(&bytes), Ok(message));
        assert_eq!(encoded(&message, 0), bytes);
    }

    let bytes = hex("01 00  04 03 02 01  00  0A");
    assert_eq!(headers_of(&bytes, session, 10, false), []);
    assert_eq!(encoded(&parse(&bytes).unwrap(), 0), bytes);
}

#[test]
fn every_cut_of_a_message_is_an_error() {
    // The results of all shorter beginnings: how many are `Short`, and how many `Length`.
    let count = |bytes: &[u8]| {
        let (mut short, mut length) = (0, 0);
        for end in 0..bytes.len() {
            match parse(&bytes[..end]) {
                Err(BadMessage::Short) => short += 1,
                Err(BadMessage::Length) => length += 1,
                other => panic!("{end} bytes: {other:?}"),
            }
        }
        (short, length)
    };
    assert_eq!(count(&hex(START)), (28, 65));
    assert_eq!(count(&hex(END)), (6, 0));
    assert_eq!(count(&hex(ANSWER)), (21, 0));
    assert_eq!(count(&hex(DONE)), (11, 0));
    assert_eq!(count(&hex(COUNTERS)), (54, 0));

    let answer = hex(ANSWER_WITH_ID);
    for end in 0..answer.len() {
        let expected = if end <= 20 {
            BadMessage::Short
        } else {
            BadMessage::Length
        };
        assert_eq!(parse(&answer[..end]), Err(expected), "{end} bytes");
    }

    let headers = hex(HEADERS);
    let (mut short, mut length) = (0, 0);
    for end in 0..headers.len() {
        let cut = &headers[..end];
        match end {
            8 => assert_eq!(headers_of(cut, 3, 0, true), []),
            27 => {
                let one: [(&[u8], &[u8]); 1] = [(b"Host", b"example.com")];
                assert_eq!(headers_of(cut, 3, 0, true), one);
            }
            _ => match parse(cut) {
                Err(BadMessage::Short) => short += 1,
                Err(BadMessage::Length) => length += 1,
                other => panic!("{end} bytes: {other:?}"),
            },
        }
    }
    // Of the 16 bytes for numbers and marks, two are the first after a whole packet.
    assert_eq!((short, length), (14, 30));

    let body = hex(BODY);
    for end in 0..body.len() {
        let expected = if end < 8 {
            Err(BadMessage::Short)
        } else {
            Ok(Message::Body {
                session: 3,
                last: true,
                data: &b"a=1"[..end - 8],
            })
        };
        assert_eq!(parse(&body[..end]), expected, "{end} bytes");
    }
}

#[test]
fn bytes_after_the_end_are_an_error() {
    for example in [START, END, ANSWER, ANSWER_WITH_ID, DONE, COUNTERS] {
        for more in [0, 1, 0xFF] {
            let bytes = joined(&hex(example), &[more]);
            assert_eq!(parse(&bytes), Err(BadMessage::Rest), "{example}");
        }
    }
    assert_eq!(
        parse(&joined(&hex(BODY), b"2")),
        Ok(Message::Body {
            session: 3,
            last: true,
            data: b"a=12"
        })
    );
    assert_eq!(parse(&joined(&hex(HEADERS), &[0])), Err(BadMessage::Short));
}

#[test]
fn eleven_headers_are_an_error() {
    let begin = hex("01 00  03 00 00 00  01  00");
    let full = [text(b"name"), text(b"value")].concat();
    let empty = vec![0; 4];
    for header in [full, empty] {
        let ten = joined(&begin, &header.repeat(10));
        assert_eq!(headers_of(&ten, 3, 0, true).len(), 10);
        for end in 1..=header.len() {
            let bytes = joined(&ten, &header[..end]);
            assert_eq!(parse(&bytes), Err(BadMessage::TooManyHeaders), "{end}");
        }
    }
}

#[test]
fn a_packet_can_have_no_headers() {
    let bytes = hex("01 00 03 00 00 00 01 00");
    assert_eq!(headers_of(&bytes, 3, 0, true), []);
    let mut out = used();
    encode::headers(3, 0, true, &[], &mut out);
    assert_eq!(out, bytes);
}

#[test]
fn names_and_values_can_have_any_bytes() {
    let every: Vec<u8> = (0..=255).collect();
    let texts: [&[u8]; 6] = [b"", b"\0", b"\xFF", b"\0\0", b"a\0\xFFb\0", &every];
    let port = 0x1234_u16.to_le_bytes();
    for a in texts {
        for b in texts {
            let bytes = [
                hex("00 00  03 00 00 00"),
                text(a),
                text(b),
                text(a),
                text(b),
                port.to_vec(),
                text(a),
                text(b),
                port.to_vec(),
                text(a),
                text(b),
                text(a),
            ]
            .concat();
            let start = Start {
                protocol: a,
                method: b,
                host: a,
                listening_ip: b,
                listening_port: 0x1234,
                uri: a,
                client_ip: b,
                client_port: 0x1234,
                parsed_host: a,
                parsed_uri: b,
                tag: a,
            };
            let message = Message::Start { session: 3, start };
            assert_eq!(parse(&bytes), Ok(message));
            assert_eq!(encoded(&message, 0), bytes);

            for first in [0, 255] {
                let headers = [(a, b), (b, a)];
                let bytes = [
                    hex("01 00  03 00 00 00  00"),
                    vec![first],
                    text(a),
                    text(b),
                    text(b),
                    text(a),
                ]
                .concat();
                assert_eq!(headers_of(&bytes, 3, first, false), headers);
                let mut out = used();
                encode::headers(3, first, false, &headers, &mut out);
                assert_eq!(out, bytes);
            }
        }
    }

    for id in &texts[..5] {
        let len = u8::try_from(id.len()).unwrap();
        let mut bytes = hex(ANSWER);
        bytes[20] = len;
        bytes.extend_from_slice(id);
        let message = parse(&bytes).unwrap();
        assert!(
            matches!(message, Message::Answer { uuid, .. } if uuid == *id),
            "{message:?}"
        );
        assert_eq!(encoded(&message, 0), bytes);
    }

    // 8 bytes before the header and 4 for its lengths.
    let both = MOST - 12;
    for name in [0, 1, both / 2, both - 1, both] {
        let (name, value) = (vec![b'n'; name], vec![b'v'; both - name]);
        let bytes = [hex("01 00  03 00 00 00  01  00"), text(&name), text(&value)].concat();
        assert_eq!(bytes.len(), MOST);
        assert_eq!(
            headers_of(&bytes, 3, 0, true),
            [(name.as_slice(), value.as_slice())]
        );
        assert_eq!(encoded(&parse(&bytes).unwrap(), 0), bytes);
    }
}

#[test]
fn kinds_4_to_10_are_skipped_and_others_are_errors() {
    for (kinds, known) in [
        (&[4_u16, 5, 6, 7, 8, 9, 10][..], true),
        (&[11, 0x7FFF, 0x8000, 0x8004, 0xFFFF][..], false),
    ] {
        for &kind in kinds {
            let mut bytes = joined(&kind.to_le_bytes(), &[3, 0, 0, 0]);
            let expected = if known {
                Ok(Message::Other { kind })
            } else {
                Err(BadMessage::Kind(kind))
            };
            assert_eq!(parse(&bytes), expected);
            for end in 0..bytes.len() {
                assert_eq!(parse(&bytes[..end]), Err(BadMessage::Short));
            }
            bytes.extend_from_slice(&[0xFF; 50]);
            for end in 6..bytes.len() {
                assert_eq!(parse(&bytes[..end]), expected);
            }
        }
    }
}

#[test]
fn an_unknown_verdict_is_an_error() {
    for example in [ANSWER, ANSWER_WITH_ID] {
        let mut bytes = hex(example);
        for (number, expected) in (0_u16..).zip(VERDICTS) {
            bytes[6..8].copy_from_slice(&number.to_le_bytes());
            let message = parse(&bytes).unwrap();
            assert!(
                matches!(message, Message::Answer { verdict, .. } if verdict == expected),
                "{message:?}"
            );
            assert_eq!(encoded(&message, 0), bytes);
        }
        for number in [9_u16, 256, 65_535] {
            bytes[6..8].copy_from_slice(&number.to_le_bytes());
            assert_eq!(parse(&bytes), Err(BadMessage::Verdict(number)));
        }
    }
}

#[test]
fn a_byte_for_flags_that_is_not_known_is_an_error() {
    for example in [HEADERS, BODY] {
        let mut bytes = hex(example);
        for flags in 2..=255 {
            bytes[6] = flags;
            assert_eq!(parse(&bytes), Err(BadMessage::Flags(flags)));
        }
    }

    let none = Done::default();
    let fields = [
        Done {
            answered: true,
            ..none
        },
        Done { lost: true, ..none },
        Done {
            inspected: true,
            ..none
        },
        Done {
            blocked_response: true,
            ..none
        },
        Done {
            internal: true,
            ..none
        },
        Done {
            waited: true,
            ..none
        },
    ];
    let bytes = |flags: u8| joined(&hex("02 80  03 00 00 00"), &[flags, 0, 0, 0, 0]);
    for (flags, done) in [0, 1, 2, 4, 8, 16, 32]
        .into_iter()
        .zip([none].into_iter().chain(fields))
    {
        let message = Message::Done { session: 3, done };
        assert_eq!(parse(&bytes(flags)), Ok(message));
        assert_eq!(encoded(&message, 0), bytes(flags));
    }
    for flags in 0..64 {
        let bytes = bytes(flags);
        assert_eq!(encoded(&parse(&bytes).unwrap(), 0), bytes);
    }
    for flags in 64..=255 {
        assert_eq!(parse(&bytes(flags)), Err(BadMessage::Flags(flags)));
    }
}

#[test]
fn counters_belong_to_no_session() {
    let mut bytes = hex(COUNTERS);
    for session in [3, 1, 0x0100_0000, u32::MAX] {
        bytes[2..6].copy_from_slice(&session.to_le_bytes());
        assert_eq!(parse(&bytes), Err(BadMessage::Session(session)));
    }
}

#[test]
fn an_id_has_at_most_64_bytes() {
    let with = |len: u8, bytes: usize| {
        let mut message = hex(ANSWER);
        message[20] = len;
        message.resize(21 + bytes, b'0');
        message
    };
    let bytes = with(64, 64);
    let message = parse(&bytes).unwrap();
    assert!(
        matches!(message, Message::Answer { uuid, .. } if uuid == [b'0'; 64]),
        "{message:?}"
    );
    assert_eq!(encoded(&message, 0), bytes);

    for len in [65, 255] {
        for bytes in [0, 64, usize::from(len), 300] {
            assert_eq!(parse(&with(len, bytes)), Err(BadMessage::Length));
        }
    }
}

#[test]
fn the_first_error_counts() {
    use BadMessage::{Flags, Kind, Length, Rest, Session, Short, TooManyHeaders, Verdict};

    // The table of the text.
    for (bytes, expected) in [
        ("03 00 03 00 00", Short),
        ("03 00 03 00 00 00 00", Rest),
        ("0B 00 03 00 00 00", Kind(11)),
        ("0B 00", Short),
        ("01 00 03 00 00 00 01", Short),
        ("01 00 03 00 00 00 01 00 01", Short),
        ("01 00 03 00 00 00 01 00 05 00 41", Length),
        ("01 00 03 00 00 00 01 00 01 00 41", Short),
        ("02 00 03 00 00 00 02 00", Flags(2)),
    ] {
        assert_eq!(parse(&hex(bytes)), Err(expected), "{bytes}");
    }
    let none = hex("01 00 03 00 00 00 01 00");
    assert_eq!(headers_of(&none, 3, 0, true), []);
    assert_eq!(
        parse(&hex("02 00 03 00 00 00 00 05")),
        Ok(Message::Body {
            session: 3,
            last: false,
            data: b""
        })
    );
    assert_eq!(
        parse(&hex("04 00 03 00 00 00 FF")),
        Ok(Message::Other { kind: 4 })
    );

    // Messages with two errors.
    for (bytes, expected) in [
        ("", Short),
        ("01 00 03 00 00 00 02", Flags(2)),
        ("02 00 03 00 00 00 02", Flags(2)),
        ("01 00 03 00 00 00 02 00 05 00", Flags(2)),
        ("01 80 03 00 00 00 09", Short),
        ("01 80 03 00 00 00 09 00", Verdict(9)),
        (
            "01 80 03 00 00 00 09 00 00 00 00 00 00 00 00 00 00 00 00 00 41",
            Verdict(9),
        ),
        ("02 80 03 00 00 00 40", Flags(64)),
        ("02 80 03 00 00 00 40 00 00 00 00 00", Flags(64)),
        ("03 80 03 00 00 00", Session(3)),
        ("00 00 03 00 00 00 05 00 41 00 00", Length),
    ] {
        assert_eq!(parse(&hex(bytes)), Err(expected), "{bytes}");
    }
    let mut eleven = none;
    eleven.extend([0; 40]);
    eleven.extend([0xFF, 0xFF]);
    assert_eq!(parse(&eleven), Err(TooManyHeaders));
}

#[test]
fn encode_cuts_what_is_too_long() {
    let long: Vec<u8> = (0..=255).cycle().take(65_536).collect();
    let cut = &long[..65_535];
    let start = |text| Start {
        protocol: text,
        method: text,
        host: text,
        listening_ip: text,
        listening_port: 1,
        uri: text,
        client_ip: text,
        client_port: 2,
        parsed_host: text,
        parsed_uri: text,
        tag: text,
    };
    let mut out = used();
    encode::start(3, &start(&long), &mut out);
    assert_eq!(out.len(), 28 + 9 * 65_535);
    assert_eq!(
        parse(&out),
        Ok(Message::Start {
            session: 3,
            start: start(cut)
        })
    );

    encode::headers(3, 0, true, &[(&long, &long)], &mut out);
    assert_eq!(headers_of(&out, 3, 0, true), [(cut, cut)]);

    encode::answer(3, CppVerdict::Drop, 1, 2, &long[..65], &mut out);
    assert_eq!(out.len(), 21 + 64);
    assert_eq!(
        parse(&out),
        Ok(Message::Answer {
            session: 3,
            verdict: CppVerdict::Drop,
            wait_us: 1,
            at_ns: 2,
            uuid: &long[..64]
        })
    );

    // The data of a body has no length of its own.
    encode::body(3, true, 0, &long, &mut out);
    assert_eq!(out.len(), 8 + 65_536);

    let headers: [(&[u8], &[u8]); 11] = [(b"a", b"b"); 11];
    encode::headers(3, 0, true, &headers, &mut out);
    assert_eq!(
        out,
        joined(
            &hex("01 00  03 00 00 00  01  00"),
            &hex("01 00 61 01 00 62").repeat(11)
        )
    );
}

#[test]
fn random_messages_are_the_same_after_encode_and_parse() {
    const EACH: usize = 10_000;
    let mut random = Random(9);
    let mut out = Vec::new();

    for _ in 0..EACH {
        let texts: Vec<_> = (0..9).map(|_| random.bytes(40)).collect();
        let message = Message::Start {
            session: random.u32(),
            start: Start {
                protocol: &texts[0],
                method: &texts[1],
                host: &texts[2],
                listening_ip: &texts[3],
                listening_port: random.u16(),
                uri: &texts[4],
                client_ip: &texts[5],
                client_port: random.u16(),
                parsed_host: &texts[6],
                parsed_uri: &texts[7],
                tag: &texts[8],
            },
        };
        assert_eq!(parse(&encoded(&message, 0)), Ok(message));
    }

    for _ in 0..EACH {
        let texts: Vec<_> = (0..random.below(11))
            .map(|_| (random.bytes(40), random.bytes(40)))
            .collect();
        let headers: Vec<_> = texts
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice()))
            .collect();
        let (session, first, last) = (random.u32(), random.byte(), random.flag());
        encode::headers(session, first, last, &headers, &mut out);
        assert_eq!(headers_of(&out, session, first, last), headers);
    }

    for _ in 0..EACH {
        let data = random.bytes(300);
        let message = Message::Body {
            session: random.u32(),
            last: random.flag(),
            data: &data,
        };
        assert_eq!(parse(&encoded(&message, random.byte())), Ok(message));
    }

    for _ in 0..EACH {
        let message = Message::End {
            session: random.u32(),
        };
        assert_eq!(parse(&encoded(&message, 0)), Ok(message));
    }

    for _ in 0..EACH {
        let id = random.bytes(64);
        let message = Message::Answer {
            session: random.u32(),
            verdict: VERDICTS[random.below(9)],
            wait_us: random.u32(),
            at_ns: random.next(),
            uuid: &id,
        };
        assert_eq!(parse(&encoded(&message, 0)), Ok(message));
    }

    for _ in 0..EACH {
        let message = Message::Done {
            session: random.u32(),
            done: Done {
                answered: random.flag(),
                lost: random.flag(),
                inspected: random.flag(),
                blocked_response: random.flag(),
                internal: random.flag(),
                waited: random.flag(),
                verdict: random.u16(),
                status: random.u16(),
            },
        };
        assert_eq!(parse(&encoded(&message, 0)), Ok(message));
    }

    for _ in 0..EACH {
        let message = Message::Counters(Counters {
            sessions: random.next(),
            written: random.next(),
            unobserved: random.next(),
            dropped: random.next(),
            unsent: random.next(),
            transparent: random.next(),
        });
        assert_eq!(parse(&encoded(&message, 0)), Ok(message));
    }
}

/// The digest of a request whose body is one piece.
fn digest(method: &[u8], uri: &[u8], headers: &[(&[u8], &[u8])], body: &[u8]) -> [u8; 16] {
    let mut digest = Digest::new(method, uri);
    for (name, value) in headers {
        digest.header(name, value);
    }
    digest.body(body);
    digest.finish()
}

#[test]
fn the_digest_of_the_examples() {
    let get = hex("63 7a 30 5a a9 75 31 14 fe 3f 97 61 95 d6 66 34");
    assert_eq!(Digest::new(b"GET", b"/").finish().as_slice(), get);

    let post = hex("b9 75 b1 59 53 58 e5 fb 0a a5 a3 bd cb d0 6b a5");
    let headers: [(&[u8], &[u8]); 2] = [(b"Host", b"example.com"), (b"Content-Length", b"3")];
    assert_eq!(
        digest(b"POST", b"/a%20b?x=1", &headers, b"a=1").as_slice(),
        post
    );
}

#[test]
fn the_digest_does_not_depend_on_the_pieces() {
    let mut random = Random(10);
    let headers: [(&[u8], &[u8]); 1] = [(b"Host", b"example.com")];
    for _ in 0..1000 {
        let body = random.bytes(300);
        let expected = digest(b"POST", b"/", &headers, &body);

        let mut pieces = Digest::new(b"POST", b"/");
        pieces.header(b"Host", b"example.com");
        for _ in 0..random.below(3) {
            pieces.begin_body();
        }
        let mut rest = body.as_slice();
        while !rest.is_empty() {
            // Also 0, which is an empty piece.
            let (piece, after) = rest.split_at(random.below(rest.len().min(40) + 1));
            pieces.body(piece);
            if random.flag() {
                pieces.begin_body();
            }
            rest = after;
        }
        assert_eq!(pieces.finish(), expected);
    }

    // No body at all, and one that is empty.
    let without = Digest::new(b"POST", b"/");
    let mut begun = without.clone();
    begun.begin_body();
    let mut empty = without.clone();
    empty.body(b"");
    let without = without.finish();
    assert_eq!(begun.finish(), without);
    assert_eq!(empty.finish(), without);
}

#[test]
fn moved_bytes_change_the_digest() {
    let differ = |all: &[[u8; 16]]| {
        for (at, one) in all.iter().enumerate() {
            assert!(!all[..at].contains(one), "number {at}");
        }
    };
    differ(&[
        digest(b"GET", b"/", &[(b"ab", b"c")], b""),
        digest(b"GET", b"/", &[(b"a", b"bc")], b""),
        digest(b"GET", b"/", &[(b"abc", b"")], b""),
        digest(b"GET", b"/", &[(b"", b"abc")], b""),
        digest(b"GET", b"/", &[], b"abc"),
        digest(b"GET", b"/abc", &[], b""),
    ]);
    differ(&[
        digest(b"GET", b"/a", &[], b""),
        digest(b"GET/", b"a", &[], b""),
        digest(b"GE", b"T/a", &[], b""),
    ]);
    differ(&[
        digest(b"GET", b"/", &[(b"a", b"1"), (b"b", b"2")], b""),
        digest(b"GET", b"/", &[(b"b", b"2"), (b"a", b"1")], b""),
    ]);
    differ(&[
        digest(b"GET", b"/", &[], b""),
        digest(b"GET", b"/", &[(b"", b"")], b""),
        digest(b"GET", b"/", &[(b"", b""), (b"", b"")], b""),
    ]);
}

#[test]
fn a_header_after_the_body_has_begun_has_no_effect() {
    let headers: [(&[u8], &[u8]); 1] = [(b"a", b"1")];
    let expected = digest(b"POST", b"/", &headers, b"xy");

    let mut late = Digest::new(b"POST", b"/");
    late.header(b"a", b"1");
    late.begin_body();
    late.header(b"b", b"2");
    late.body(b"x");
    late.header(b"c", b"3");
    late.body(b"y");
    late.header(b"d", b"4");
    assert_eq!(late.finish(), expected);

    // An empty piece begins the body too.
    let mut late = Digest::new(b"POST", b"/");
    late.header(b"a", b"1");
    late.body(b"");
    late.header(b"b", b"2");
    late.body(b"xy");
    assert_eq!(late.finish(), expected);
}
