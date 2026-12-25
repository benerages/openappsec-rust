//! Gzip and zlib. The rules are in `docs/behaviour/gzip.md`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use std::io::{Read, Write};

use common::{Collect, Fields};
use flate2::read::GzDecoder;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, Crc, Decompress, FlushDecompress, Status};
use oas_decode::{Budget, Decoder, Gzip, LimitKind, Limits, Outcome, Sink, Skipped, ValueKind};

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn crc(data: &[u8]) -> [u8; 4] {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum().to_le_bytes()
}

/// A member with `hello`, these flags and what belongs to them in the header.
fn with_header(flags: u8, parts: &[u8]) -> Vec<u8> {
    let plain = gzip(b"hello");
    [&plain[..3], &[flags], &plain[4..10], parts, &plain[10..]].concat()
}

/// A member with a checksum of its header.
fn with_header_checksum(change: u8) -> Vec<u8> {
    let plain = gzip(b"hello");
    let header = [
        &plain[..3],
        &[0x1e],
        &plain[4..10],
        b"\x03\0abcname\0text\0",
    ]
    .concat();
    let sum = crc(&header);
    [&header[..], &[sum[0] ^ change, sum[1]], &plain[10..]].concat()
}

/// `data` with another last byte but `back`.
fn changed(mut data: Vec<u8>, back: usize) -> Vec<u8> {
    let at = data.len() - 1 - back;
    data[at] ^= 1;
    data
}

fn without_last(data: &[u8], count: usize) -> Vec<u8> {
    data[..data.len() - count].to_vec()
}

fn decode(pieces: &[&[u8]], limits: Limits) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Gzip::new();
    let mut before = Ok(());
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(before.is_ok() || result == before);
        before = result;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    (sink.fields, outcome)
}

fn field(value: &[u8]) -> Fields {
    vec![(b"gzip".to_vec(), value.to_vec())]
}

#[track_caller]
fn check(input: &[u8], value: &[u8], outcome: Outcome) {
    assert_eq!(
        decode(&[input], Limits::default()),
        (field(value), outcome),
        "{}",
        input.escape_ascii()
    );
}

fn malformed(offset: usize) -> Outcome {
    Outcome::Malformed {
        offset: offset.try_into().unwrap(),
    }
}

// What the library does. The decoder is built on this.

/// Unpacks raw Deflate data with `flate2` in one call.
fn raw(data: &[u8], out: usize) -> (Vec<u8>, u64, Option<Status>) {
    let mut inflater = Decompress::new(false);
    let mut value = vec![0; out];
    let status = inflater.decompress(data, &mut value, FlushDecompress::None);
    value.truncate(inflater.total_out().try_into().unwrap());
    (value, inflater.total_in(), status.ok())
}

#[test]
fn flate2_leaves_what_follows_the_end() {
    let data = deflate(b"hello");
    let more = [&data[..], b"more"].concat();
    let end = Some(Status::StreamEnd);
    assert_eq!(raw(&more, 100), (b"hello".to_vec(), data.len() as u64, end));
    // Its reader for one member says nothing about the rest.
    let mut text = Vec::new();
    let more = [gzip(b"hello"), b"more".to_vec()].concat();
    let read = GzDecoder::new(&more[..]).read_to_end(&mut text);
    assert_eq!((read.unwrap(), &text[..]), (5, &b"hello"[..]));
}

#[test]
fn flate2_keeps_the_data_before_an_error_if_there_is_room() {
    // A stored block that is not the last one, then a block of the type that does not exist.
    let data = b"\0\x05\0\xfa\xffhello\x07";
    assert_eq!(raw(data, 100), (b"hello".to_vec(), 11, None));
    // The rest is not available after the error.
    assert_eq!(raw(data, 3).0, b"hel");
}

#[test]
fn flate2_reads_zeros_before_the_start() {
    // So the decoder uses the library below it, with a buffer that holds all of the member.
    assert_eq!(raw(BEFORE_START, 100).0, [0; 3]);
}

#[test]
fn flate2_tests_the_header_checksum_and_gives_no_data() {
    for (change, is_right) in [(0, true), (1, false)] {
        let data = with_header_checksum(change);
        let mut text = Vec::new();
        let result = GzDecoder::new(&data[..]).read_to_end(&mut text);
        assert_eq!((result.is_ok(), text.is_empty()), (is_right, !is_right));
    }
}

#[test]
fn flate2_asks_for_no_dictionary() {
    let data = with_dictionary();
    let mut inflater = Decompress::new(true);
    let result = inflater.decompress(&data, &mut [0; 100], FlushDecompress::None);
    let error = result.unwrap_err();
    assert_eq!((error.needs_dictionary(), inflater.total_out()), (None, 0));
}

/// Deflate data that begins with a match: three bytes at distance 1.
const BEFORE_START: &[u8] = &[0x03, 0x02, 0x00];

/// zlib data that needs a dictionary.
fn with_dictionary() -> Vec<u8> {
    [b"\x78\xbb\x06\x2c\x02\x15", &zlib(b"hello")[2..]].concat()
}

// The decoder.

#[test]
fn both_formats_are_unpacked() {
    check(&gzip(b"hello"), b"hello", Outcome::Complete);
    check(&zlib(b"hello"), b"hello", Outcome::Complete);
}

#[test]
fn deflate_without_a_header_is_malformed() {
    check(&deflate(b"hello"), b"", malformed(0));
}

#[test]
fn data_of_length_0_is_complete() {
    check(&gzip(b""), b"", Outcome::Complete);
    check(&zlib(b""), b"", Outcome::Complete);
}

#[test]
fn members_are_joined() {
    let one = gzip(b"hello");
    let two = [&one[..], &gzip(b" world")].concat();
    check(&two, b"hello world", Outcome::Complete);
    let three = [&one[..], &gzip(b""), &one].concat();
    check(&three, b"hellohello", Outcome::Complete);
}

#[test]
fn an_error_in_a_later_member_is_an_error_of_the_input() {
    let one = gzip(b"hello");
    let end = one.len();
    let two = |second: Vec<u8>| [&one[..], &second].concat();
    check(&two(b"\x1f\x8b\x08".to_vec()), b"hello", malformed(end + 3));
    check(&two(b"\x1f\x8b\x07".to_vec()), b"hello", malformed(end + 2));
    let wrong = two(changed(gzip(b"abc"), 4));
    check(&wrong, b"helloabc", malformed(wrong.len() - 8));
    // A member cannot use the data of the one before.
    let before = two([&one[..10], BEFORE_START, &[0; 8]].concat());
    let (fields, outcome) = decode(&[&before], Limits::default());
    assert_eq!(fields, field(b"hello"));
    assert!(matches!(outcome, Outcome::Malformed { .. }));
}

#[test]
fn other_bytes_after_a_member_are_malformed() {
    let one = gzip(b"hello");
    for more in [&b"x"[..], b"\0", b"\x1f", b"\x1fx", b"junk", &zlib(b"a")] {
        let input = [&one[..], more].concat();
        check(&input, b"hello", malformed(one.len()));
    }
}

#[test]
fn any_byte_after_zlib_data_is_malformed() {
    let one = zlib(b"hello");
    for more in [&b"x"[..], b"\0", &one, &gzip(b"a")] {
        let input = [&one[..], more].concat();
        check(&input, b"hello", malformed(one.len()));
    }
}

#[test]
fn wrong_checksums_and_lengths_are_malformed() {
    let (one, two) = (gzip(b"hello"), zlib(b"hello"));
    for back in 0..4 {
        let length = changed(one.clone(), back);
        check(&length, b"hello", malformed(one.len() - 4));
        let checksum = changed(one.clone(), back + 4);
        check(&checksum, b"hello", malformed(one.len() - 8));
        // The length is not needed for this.
        let cut = without_last(&checksum, 4);
        check(&cut, b"hello", malformed(one.len() - 8));
        let checksum = changed(two.clone(), back);
        check(&checksum, b"hello", malformed(two.len() - 4));
    }
}

#[test]
fn a_missing_end_is_malformed() {
    let (one, two) = (gzip(b"hello"), zlib(b"hello"));
    for count in 1..=8 {
        let cut = without_last(&one, count);
        check(&cut, b"hello", malformed(cut.len()));
    }
    for count in 1..=4 {
        let cut = without_last(&two, count);
        check(&cut, b"hello", malformed(cut.len()));
    }
    for len in 1..=10 {
        check(&one[..len], b"", malformed(len));
    }
    check(&two[..1], b"", malformed(1));
    check(&two[..2], b"", malformed(2));
}

#[test]
fn empty_input_has_no_field() {
    for pieces in [&[][..], &[&b""[..]], &[b"", b""]] {
        let expected = (Vec::new(), malformed(0));
        assert_eq!(decode(pieces, Limits::default()), expected);
    }
}

#[test]
fn one_byte_is_malformed() {
    for byte in 0..=u8::MAX {
        check(&[byte], b"", malformed(1));
    }
}

#[test]
fn the_parts_of_a_gzip_header_are_skipped() {
    for (flags, parts) in [
        (0x01, &b""[..]),
        (0x04, b"\0\0"),
        (0x04, b"\x03\0abc"),
        (0x08, b"name\0"),
        (0x10, b"\0"),
        (0x1d, b"\x01\0anb\0c\0"),
    ] {
        check(&with_header(flags, parts), b"hello", Outcome::Complete);
    }
    let long = [&b"\x01\x02"[..], &[7; 0x201]].concat();
    check(&with_header(0x04, &long), b"hello", Outcome::Complete);
    // Time, extra flags and system.
    let mut other = gzip(b"hello");
    other[4..10].fill(0xff);
    check(&other, b"hello", Outcome::Complete);
}

#[test]
fn the_checksum_of_the_header_is_tested() {
    check(&with_header_checksum(0), b"hello", Outcome::Complete);
    // 10 bytes, 5 of extra data, the name and the comment.
    check(&with_header_checksum(1), b"", malformed(25));
}

#[test]
fn a_wrong_gzip_header_is_malformed() {
    let mut method = gzip(b"hello");
    method[2] = 7;
    check(&method, b"", malformed(2));
    for flag in [0x20, 0x40, 0x80] {
        check(&with_header(flag, b""), b"", malformed(3));
    }
    check(b"\x1f\x8c\x08\0", b"", malformed(0));
}

#[test]
fn a_zlib_header_follows_its_rules() {
    let good = zlib(b"hello");
    let with = |b0: u8, b1: u8| [&[b0, b1], &good[2..]].concat();
    // A smaller window, and each value of the top two bits.
    for (b0, b1) in [(0x08, 0x1d), (0x78, 0x01), (0x78, 0x5e), (0x78, 0xda)] {
        check(&with(b0, b1), b"hello", Outcome::Complete);
    }
    // Method, window, check, dictionary.
    for ((b0, b1), offset) in [
        ((0x77, 0x02), 0),
        ((0x88, 0x1c), 0),
        ((0x78, 0x9d), 1),
        ((0x78, 0xbb), 1),
    ] {
        check(&with(b0, b1), b"", malformed(offset));
    }
    check(&with_dictionary(), b"", malformed(1));
}

#[test]
fn a_smaller_window_allows_every_distance() {
    let text: Vec<u8> = (0..20_000u32).flat_map(|n| n.to_le_bytes()).collect();
    let text = [&text[..30_000], &text[..30_000]].concat();
    let mut data = zlib(&text);
    data[..2].copy_from_slice(&[0x08, 0x1d]);
    check(&data, &text, Outcome::Complete);
}

#[test]
fn data_before_an_error_is_kept() {
    let header = &gzip(b"")[..10];
    let start = [header, b"\0\x05\0\xfa\xffhello"].concat();
    let (fields, outcome) = decode(&[&start, b"\x07 more"], Limits::default());
    assert_eq!((fields, outcome), (field(b"hello"), malformed(21)));
    // Stored bytes count one by one.
    for cut in 0..5 {
        let input = without_last(&start, cut);
        check(&input, &b"hello"[..5 - cut], malformed(input.len()));
    }
    let before = [header, BEFORE_START].concat();
    let (fields, outcome) = decode(&[&before], Limits::default());
    assert_eq!(fields, field(b""));
    assert!(matches!(outcome, Outcome::Malformed { .. }));
}

#[test]
fn cut_data_gives_a_beginning() {
    let text = "a=1&b=2;".repeat(100);
    let data = gzip(text.as_bytes());
    let mut before = 0;
    for len in 10..data.len() - 8 {
        let (fields, outcome) = decode(&[&data[..len]], Limits::default());
        let value = &fields[0].1;
        assert!(text.as_bytes().starts_with(value) && value.len() >= before);
        before = value.len();
        assert_eq!(outcome, malformed(len));
    }
    assert!(before > 0);
}

#[test]
fn stopped_at_is_the_first_byte_that_does_not_fit() {
    let long = [gzip(b"hello"), vec![b'x'; 5000]].concat();
    let mut budget = Budget::new(Limits::default());
    let mut sink = Collect::default();
    let mut decoder = Gzip::new();
    assert_eq!(decoder.stopped_at(), None);
    assert_eq!(decoder.push(&long, &mut budget, &mut sink), Ok(()));
    assert_eq!(decoder.stopped_at(), Some(25));
    assert_eq!(decoder.finish(&mut budget, &mut sink), malformed(25));
}

// Limits.

const NO_RATIO: Limits = Limits {
    body_bytes: 1024 * 1024,
    depth: 40,
    fields: 10_000,
    layers: 7,
    output_bytes: 8 * 1024 * 1024,
    ratio: u32::MAX,
    work_bytes: 64 * 1024 * 1024,
};

/// Counts what it gets.
#[derive(Default)]
struct Count {
    fields: usize,
    bytes: usize,
}

impl Sink for Count {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.fields += 1;
        self.bytes += path.len() + value.len();
    }

    fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

    fn external_entity(&mut self, _path: &[u8]) {}
}

#[test]
fn a_hundred_mebibytes_end_at_the_limit() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    let zeros = vec![0; 1024 * 1024];
    for _ in 0..100 {
        encoder.write_all(&zeros).unwrap();
    }
    let data = encoder.finish().unwrap();
    assert!((90_000..120_000).contains(&data.len()), "{}", data.len());
    for (limits, kind, most) in [
        (Limits::default(), LimitKind::Ratio, data.len() * 32 + 4),
        (NO_RATIO, LimitKind::Output, 8 * 1024 * 1024),
    ] {
        let (mut budget, mut sink) = (Budget::new(limits), Count::default());
        let mut decoder = Gzip::new();
        assert_eq!(decoder.push(&data, &mut budget, &mut sink), Err(kind));
        let outcome = decoder.finish(&mut budget, &mut sink);
        assert_eq!(outcome, Outcome::Incomplete(kind));
        assert_eq!(sink.fields, 1);
        assert!(sink.bytes <= most && sink.bytes > 64 * 1024);
        if kind == LimitKind::Output {
            assert_eq!(sink.bytes, most);
        }
    }
}

#[test]
fn a_good_ratio_is_no_error() {
    let text = vec![b'a'; 100_000];
    let data = gzip(&text);
    assert_eq!(
        decode(&[&data], NO_RATIO),
        (field(&text), Outcome::Complete)
    );
    let (fields, outcome) = decode(&[&data], Limits::default());
    assert_eq!(outcome, Outcome::Incomplete(LimitKind::Ratio));
    assert_eq!(fields, field(&text[..64 * 1024]));
}

#[test]
fn every_limit_ends_with_incomplete() {
    let data = gzip(b"hello");
    let usual = Limits::default();
    let cut_at = data.len() as u64 - 1;
    for (limits, kind, fields) in [
        (
            Limits {
                body_bytes: cut_at,
                ..usual
            },
            LimitKind::Body,
            field(b"hello"),
        ),
        (
            Limits {
                body_bytes: 0,
                ..usual
            },
            LimitKind::Body,
            vec![],
        ),
        (
            Limits {
                work_bytes: cut_at,
                ..usual
            },
            LimitKind::Work,
            field(b"hello"),
        ),
        (Limits { fields: 0, ..usual }, LimitKind::Fields, vec![]),
        // The path has four bytes.
        (
            Limits {
                output_bytes: 3,
                ..usual
            },
            LimitKind::Output,
            vec![],
        ),
        (
            Limits {
                output_bytes: 4,
                ..usual
            },
            LimitKind::Output,
            field(b""),
        ),
        (
            Limits {
                output_bytes: 8,
                ..usual
            },
            LimitKind::Output,
            field(b"hell"),
        ),
    ] {
        let expected = (fields, Outcome::Incomplete(kind));
        assert_eq!(decode(&[&data], limits), expected, "{limits:?}");
    }
    let limits = Limits { ratio: 0, ..usual };
    let (_, outcome) = decode(&[&gzip(&[b'a'; 70_000])], limits);
    assert_eq!(outcome, Outcome::Incomplete(LimitKind::Ratio));
    // Exactly at the limit. This decoder opens no levels and no layers.
    let limits = Limits {
        body_bytes: cut_at + 1,
        work_bytes: cut_at + 1,
        output_bytes: 9,
        fields: 1,
        depth: 0,
        layers: 0,
        ..usual
    };
    let expected = (field(b"hello"), Outcome::Complete);
    assert_eq!(decode(&[&data], limits), expected);
}

#[test]
fn a_limit_is_named_also_if_the_input_is_malformed() {
    let limits = Limits {
        body_bytes: 100,
        ..Limits::default()
    };
    let input = [gzip(b"hello"), vec![b'x'; 200]].concat();
    let expected = (field(b"hello"), Outcome::Incomplete(LimitKind::Body));
    assert_eq!(decode(&[&input], limits), expected);
}

#[test]
fn an_enter_has_a_leave() {
    let limits = Limits {
        depth: 1,
        layers: 1,
        ..Limits::default()
    };
    for input in [
        gzip(b"hello"),
        without_last(&gzip(b"hello"), 9),
        b"x".to_vec(),
    ] {
        let (mut budget, mut sink) = (Budget::new(limits), Collect::default());
        let mut decoder = Gzip::new();
        assert_eq!(decoder.push(&input, &mut budget, &mut sink), Ok(()));
        let _ = decoder.finish(&mut budget, &mut sink);
        assert_eq!(budget.enter(), Ok(()));
        assert_eq!(budget.enter_layer(), Ok(()));
    }
}

/// The work that a further block or member counts.
const SETUP: u64 = 4096;

/// `count` times five bytes with four empty blocks. They have the fixed codes, and none is the
/// last one.
fn empty_blocks(count: usize) -> Vec<u8> {
    b"\x02\x08\x20\x80\0".repeat(count)
}

#[test]
fn further_blocks_and_members_count_as_work() {
    let one = gzip(b"hello");
    let blocks = [&one[..10], &empty_blocks(1), &one[10..]].concat();
    let members = [&one[..], &one, &one].concat();
    for (data, further, value) in [
        (&one, 0, &b"hello"[..]),
        (&blocks, 4, b"hello"),
        (&members, 2, b"hellohellohello"),
    ] {
        let work_bytes = data.len() as u64 + further * SETUP;
        let limits = |work_bytes| Limits {
            work_bytes,
            ..Limits::default()
        };
        let expected = (field(value), Outcome::Complete);
        assert_eq!(decode(&[data], limits(work_bytes)), expected);
        let (_, outcome) = decode(&[data], limits(work_bytes - 1));
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Work));
    }
}

#[test]
fn many_empty_blocks_or_members_end_at_the_limit() {
    let size = Limits::default().body_bytes as usize;
    let nothing = gzip(b"");
    let blocks = [&nothing[..10], &empty_blocks((size - 10) / 5)].concat();
    let members = nothing.repeat(size / nothing.len());
    for data in [blocks, members] {
        let whole = decode(&[&data], Limits::default());
        let expected = (field(b""), Outcome::Incomplete(LimitKind::Work));
        assert_eq!(whole, expected);
        for size in [7, 1000, 1025] {
            let pieces: Vec<&[u8]> = data.chunks(size).collect();
            assert_eq!(decode(&pieces, Limits::default()), whole, "{size}");
        }
    }
}

// Pieces.

fn inputs() -> Vec<Vec<u8>> {
    let (one, two) = (gzip(b"hello"), zlib(b"hello"));
    let text = "{\"a\":[1,2]}&b=c".repeat(20);
    vec![
        vec![],
        b"\x1f".to_vec(),
        b"other bytes".to_vec(),
        one.clone(),
        two.clone(),
        deflate(b"hello"),
        [&one[..], &one].concat(),
        [&one[..], b"\x1f"].concat(),
        [&one[..], b"junk"].concat(),
        [&two[..], &two].concat(),
        changed(one.clone(), 0),
        changed(one.clone(), 5),
        changed(two, 0),
        without_last(&one, 1),
        without_last(&one, 9),
        with_header_checksum(0),
        with_header_checksum(1),
        with_dictionary(),
        gzip(text.as_bytes()),
        [&one[..10], b"\0\x05\0\xfa\xffhello\x07x"].concat(),
    ]
}

#[test]
fn every_split_gives_the_same_fields() {
    let small = |n: u8| {
        let n = u64::from(n);
        let usual = Limits::default();
        [
            Limits {
                body_bytes: n,
                ..usual
            },
            Limits {
                work_bytes: n,
                ..usual
            },
            Limits {
                output_bytes: n,
                ..usual
            },
        ]
    };
    let mut all = vec![Limits::default()];
    all.extend((0..40).flat_map(small));
    for input in inputs() {
        for &limits in &all {
            let whole = decode(&[&input], limits);
            let bytes: Vec<&[u8]> = input.chunks(1).collect();
            assert_eq!(decode(&bytes, limits), whole);
            for at in 0..=input.len() {
                let (left, right) = input.split_at(at);
                let pieces = [b"", left, b"", right, b""];
                assert_eq!(decode(&pieces, limits), whole, "split at {at}");
            }
        }
    }
}

#[test]
fn the_ratio_does_not_depend_on_the_pieces() {
    // Much output from the first bytes, and then many bytes that give little.
    let noise: Vec<u8> = (0..20_000u32)
        .map(|n| (n.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for zeros in [60_000, 90_000, 200_000] {
        let data = gzip(&[&vec![0; zeros][..], &noise].concat());
        for ratio in [1, 4, 32, 100] {
            let limits = Limits {
                ratio,
                ..Limits::default()
            };
            let whole = decode(&[&data], limits);
            for size in [1, 7, 1000, 1024, 1025, 5000] {
                let pieces: Vec<&[u8]> = data.chunks(size).collect();
                assert_eq!(decode(&pieces, limits).1, whole.1, "{size}");
                assert!(decode(&pieces, limits) == whole, "{size}");
            }
        }
    }
}

#[test]
fn a_limit_inside_a_block_does_not_depend_on_the_pieces() {
    // Bytes that do not get smaller (xorshift).
    let mut state = 1u32;
    let mut noise = |count: usize| -> Vec<u8> {
        let next = |_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        };
        (0..count).map(next).collect()
    };
    let data = gzip(&[noise(2060), vec![0; 80_000], noise(9000)].concat());
    assert!(data.len() > 11_000);
    let usual = Limits::default();
    for limit in [1, 1023, 1024, 1025, 2100, 2400, 2500, 3000] {
        for limits in [
            Limits {
                body_bytes: limit,
                ..usual
            },
            Limits {
                work_bytes: limit,
                ..usual
            },
            Limits {
                body_bytes: limit,
                work_bytes: limit,
                ..usual
            },
        ] {
            let whole = decode(&[&data], limits);
            for size in [1, 7, 500, 1024, 1025, 5000] {
                let pieces: Vec<&[u8]> = data.chunks(size).collect();
                let (fields, outcome) = decode(&pieces, limits);
                assert_eq!(outcome, whole.1, "{limits:?} {size}");
                assert!(fields == whole.0, "{limits:?} {size}");
            }
        }
    }
}
