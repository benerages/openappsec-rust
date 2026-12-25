//! Differences in compressed data.
//!
//! `find` unpacks in the simplest way, bit by bit and with no library.

use std::collections::BTreeSet;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

const MEMBERS: &str = "gzip-members";
const DAMAGED: &str = "gzip-damaged";

pub(crate) const IDS: &[&str] = &[MEMBERS, DAMAGED];

/// C++ unpacks into blocks of this size.
const CPP_BLOCK: usize = 4096;

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    if input.is_empty() {
        return Some(Found {
            fields: Vec::new(),
            is_complete: false,
        });
    }
    let mut value = Vec::new();
    let mut rest = input;
    let is_complete = loop {
        let stream = Stream::read(rest);
        value.extend_from_slice(&stream.data);
        match stream.end {
            Ok([]) => break true,
            Ok(after) if is_gzip(rest) && is_gzip(after) => rest = after,
            _ => break false,
        }
    };
    Some(Found {
        fields: vec![(b"gzip".to_vec(), value)],
        is_complete,
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    // C++ reads the first member or stream and nothing after it.
    let first = Stream::read(c.input);
    let (id, cpp, cpp_error) = match (first.end, first.cpp_len) {
        (Ok([]), _) => return BTreeSet::new(),
        (Ok(_), _) => (MEMBERS, first.data, false),
        // C++ has given all input to zlib and does not ask for the rest of the output.
        (Err(_), Some(len)) => {
            let start = first.data.get(..len).unwrap_or_default();
            (DAMAGED, start.to_vec(), true)
        }
        (Err(Bad::Wrong), None) => (DAMAGED, Vec::new(), true),
        // It reports what was unpacked, like the decoder.
        (Err(Bad::Cut), None) => return BTreeSet::new(),
    };
    let expected = [(b"gzip".to_vec(), cpp)];
    if allowed.contains(id) && c.cpp == expected && c.cpp_error == cpp_error {
        BTreeSet::from([id])
    } else {
        BTreeSet::new()
    }
}

fn is_gzip(data: &[u8]) -> bool {
    data.starts_with(b"\x1f\x8b")
}

/// Why a stream has no end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bad {
    /// The input ends too early.
    Cut,
    Wrong,
}

/// One gzip member or zlib stream.
struct Stream<'a> {
    /// What was unpacked before the end or the error.
    data: Vec<u8>,
    /// How much of `data` C++ keeps, if that was decided before the decoder stopped.
    cpp_len: Option<usize>,
    /// What follows the stream.
    end: Result<&'a [u8], Bad>,
}

impl<'a> Stream<'a> {
    fn read(input: &'a [u8]) -> Self {
        let mut stream = Self {
            data: Vec::new(),
            cpp_len: None,
            end: Err(Bad::Cut),
        };
        stream.end = stream.read_all(input);
        stream
    }

    fn read_all(&mut self, input: &'a [u8]) -> Result<&'a [u8], Bad> {
        let is_gzip = is_gzip(input);
        let after = if is_gzip {
            after_gzip_header(input)?
        } else {
            after_zlib_header(input)?
        };
        let mut bits = Bits { data: after, at: 0 };
        while !self.block(&mut bits)? {}
        let (sum, after) = bits.after().split_first_chunk::<4>().ok_or(Bad::Cut)?;
        if !is_gzip {
            right(u32::from_be_bytes(*sum) == adler32(&self.data))?;
            return Ok(after);
        }
        right(u32::from_le_bytes(*sum) == crc32(&self.data))?;
        let (len, after) = after.split_first_chunk::<4>().ok_or(Bad::Cut)?;
        // Nothing here is as long as 4 GiB.
        right(u32::try_from(self.data.len()) == Ok(u32::from_le_bytes(*len)))?;
        Ok(after)
    }

    /// Unpacks a block. Says whether it is the last one.
    fn block(&mut self, bits: &mut Bits<'_>) -> Result<bool, Bad> {
        let is_last = bits.take(1)? == 1;
        let (literals, distances) = match bits.take(2)? {
            0 => {
                let stored = bits.after();
                let ([a, b, c, d], after) = stored.split_first_chunk::<4>().ok_or(Bad::Cut)?;
                right([*a, *b] == [!*c, !*d])?;
                let len = usize::from(u16::from_le_bytes([*a, *b]));
                let bytes = after.get(..len).unwrap_or(after);
                self.data.extend_from_slice(bytes);
                *bits = Bits {
                    data: after.get(len..).ok_or(Bad::Cut)?,
                    at: 0,
                };
                return Ok(is_last);
            }
            1 => {
                let lengths = [(8, 144), (9, 112), (7, 24), (8, 8)];
                let lengths: Vec<_> = lengths
                    .into_iter()
                    .flat_map(|(length, count)| std::iter::repeat_n(length, count))
                    .collect();
                (Code::new(&lengths), Code::new(&[5; 32]))
            }
            2 => self.dynamic(bits)?,
            _ => return Err(Bad::Wrong),
        };
        loop {
            match literals.next(bits)? {
                256 => return Ok(is_last),
                symbol => match u8::try_from(symbol) {
                    Ok(byte) => {
                        self.code_ended(bits, 1);
                        self.data.push(byte);
                    }
                    Err(_) => {
                        let len = extended(LENGTHS, symbol.saturating_sub(257), bits)?;
                        let distance = extended(DISTANCES, distances.next(bits)?, bits)?;
                        let start = self.data.len().checked_sub(distance).ok_or(Bad::Wrong)?;
                        self.code_ended(bits, len);
                        for at in (start..).take(len) {
                            let byte = self.data.get(at).copied().ok_or(Bad::Wrong)?;
                            self.data.push(byte);
                        }
                    }
                },
            }
        }
    }

    /// A code that gives `len` more bytes was read. C++ stops when a block is full and zlib has
    /// taken all of the input, and this is so if the code ends in the last byte.
    fn code_ended(&mut self, bits: &Bits<'_>, len: usize) {
        let now = self.data.len();
        let full = now.next_multiple_of(CPP_BLOCK);
        let is_full = full > 0 && full < now.saturating_add(len);
        if is_full && bits.after().is_empty() {
            self.cpp_len.get_or_insert(full);
        }
    }

    /// The codes in front of a block.
    fn dynamic(&mut self, bits: &mut Bits<'_>) -> Result<(Code, Code), Bad> {
        let literals = bits.take(5)?.saturating_add(257);
        let distances = bits.take(5)?.saturating_add(1);
        let count = bits.take(4)?.saturating_add(4);
        right(literals <= 286 && distances <= 30)?;
        let mut lengths = [0; 19];
        for at in LENGTH_ORDER.into_iter().take(count) {
            let length = bits.take(3)?;
            if let Some(place) = lengths.get_mut(at) {
                *place = length;
            }
        }
        let code = Code::new(&lengths);
        right(code.is_whole)?;
        let all = literals.saturating_add(distances);
        let mut lengths = Vec::new();
        while lengths.len() < all {
            let (length, count) = match code.next(bits)? {
                16 => {
                    let count = bits.take(2)?.saturating_add(3);
                    (*lengths.last().ok_or(Bad::Wrong)?, count)
                }
                17 => (0, bits.take(3)?.saturating_add(3)),
                18 => (0, bits.take(7)?.saturating_add(11)),
                length => (length, 1),
            };
            lengths.extend(std::iter::repeat_n(length, count));
        }
        right(lengths.len() == all)?;
        let (literals, distances) = lengths.split_at_checked(literals).ok_or(Bad::Wrong)?;
        if literals.get(256) == Some(&0) {
            // This block has no end. For C++ that is an error here.
            self.cpp_len.get_or_insert(0);
        }
        let codes = (Code::new(literals), Code::new(distances));
        right(codes.0.is_usable() && codes.1.is_usable())?;
        Ok(codes)
    }
}

fn right(is_right: bool) -> Result<(), Bad> {
    if is_right { Ok(()) } else { Err(Bad::Wrong) }
}

/// RFC 1952.
fn after_gzip_header(input: &[u8]) -> Result<&[u8], Bad> {
    let ([_, _, method, flags, ..], mut rest) = input.split_first_chunk::<10>().ok_or(Bad::Cut)?;
    right(*method == 8 && flags & 0xe0 == 0)?;
    if flags & 0x04 != 0 {
        let (len, after) = rest.split_first_chunk::<2>().ok_or(Bad::Cut)?;
        let len = usize::from(u16::from_le_bytes(*len));
        rest = after.get(len..).ok_or(Bad::Cut)?;
    }
    for flag in [0x08, 0x10] {
        if flags & flag != 0 {
            let mut parts = rest.splitn(2, |byte| *byte == 0);
            rest = parts.nth(1).ok_or(Bad::Cut)?;
        }
    }
    if flags & 0x02 != 0 {
        let header = input.len().saturating_sub(rest.len());
        let sum = crc32(input.get(..header).unwrap_or_default());
        let (expected, after) = rest.split_first_chunk::<2>().ok_or(Bad::Cut)?;
        right(sum.to_le_bytes().starts_with(expected))?;
        rest = after;
    }
    Ok(rest)
}

/// RFC 1950.
fn after_zlib_header(input: &[u8]) -> Result<&[u8], Bad> {
    let (header, rest) = input.split_first_chunk::<2>().ok_or(Bad::Cut)?;
    let [first, second] = *header;
    let is_checked = u16::from_be_bytes(*header).is_multiple_of(31);
    right(first & 0x8f == 8 && is_checked && second & 0x20 == 0)?;
    Ok(rest)
}

fn crc32(data: &[u8]) -> u32 {
    let sum = data.iter().fold(u32::MAX, |sum, byte| {
        (0..8).fold(sum ^ u32::from(*byte), |sum, _| {
            let half = sum >> 1;
            if sum & 1 == 1 {
                half ^ 0xedb8_8320
            } else {
                half
            }
        })
    });
    !sum
}

fn adler32(data: &[u8]) -> u32 {
    let add = |a: u32, b: u32| a.wrapping_add(b) % 65521;
    let (a, b) = data.iter().fold((1, 0), |(a, b), byte| {
        let a = add(a, u32::from(*byte));
        (a, add(b, a))
    });
    (b << 16) | a
}

/// The input, read from the lowest bit of each byte on.
struct Bits<'a> {
    data: &'a [u8],
    /// Bits that were read.
    at: usize,
}

impl<'a> Bits<'a> {
    fn bit(&mut self) -> Result<usize, Bad> {
        let byte = self.data.get(self.at / 8).ok_or(Bad::Cut)?;
        let is_set = (0..8)
            .map(|shift| byte >> shift & 1 == 1)
            .nth(self.at % 8)
            .unwrap_or_default();
        self.at = self.at.saturating_add(1);
        Ok(usize::from(is_set))
    }

    /// A number with its lowest bit first.
    fn take(&mut self, count: usize) -> Result<usize, Bad> {
        let mut number = 0;
        for place in (0..16).map(|shift| 1 << shift).take(count) {
            if self.bit()? == 1 {
                number |= place;
            }
        }
        Ok(number)
    }

    /// The bytes of which nothing was read.
    fn after(&self) -> &'a [u8] {
        self.data.get(self.at.div_ceil(8)..).unwrap_or_default()
    }
}

/// For each symbol from the first one on: the smallest number and how many bits are added.
type Table = &'static [(usize, usize)];

#[rustfmt::skip]
const LENGTHS: Table = &[
    (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1),
    (17, 1), (19, 2), (23, 2), (27, 2), (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4),
    (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5), (227, 5), (258, 0),
];

#[rustfmt::skip]
const DISTANCES: Table = &[
    (1, 0), (2, 0), (3, 0), (4, 0), (5, 1), (7, 1), (9, 2), (13, 2), (17, 3), (25, 3), (33, 4),
    (49, 4), (65, 5), (97, 5), (129, 6), (193, 6), (257, 7), (385, 7), (513, 8), (769, 8),
    (1025, 9), (1537, 9), (2049, 10), (3073, 10), (4097, 11), (6145, 11), (8193, 12), (12289, 12),
    (16385, 13), (24577, 13),
];

/// The order in which the lengths of the first code are written.
const LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn extended(table: Table, symbol: usize, bits: &mut Bits<'_>) -> Result<usize, Bad> {
    let (base, count) = *table.get(symbol).ok_or(Bad::Wrong)?;
    Ok(base.saturating_add(bits.take(count)?))
}

/// A Huffman code.
struct Code {
    /// For each length from 1 on: the symbols with it, in order.
    symbols: Vec<Vec<usize>>,
    /// More symbols than there is room for.
    is_too_full: bool,
    /// Every row of bits is a symbol.
    is_whole: bool,
}

impl Code {
    fn new(lengths: &[usize]) -> Self {
        let longest = lengths.iter().copied().max().unwrap_or_default();
        let with = |length| {
            let symbols = lengths.iter().enumerate();
            let symbols = symbols.filter(move |(_, l)| **l == length);
            symbols.map(|(symbol, _)| symbol).collect::<Vec<_>>()
        };
        // Without a symbol, one bit is read before the error.
        let symbols: Vec<_> = (1..=longest.max(1)).map(with).collect();
        let mut room = Some(1_usize);
        for symbols in &symbols {
            room = room.and_then(|room| room.saturating_mul(2).checked_sub(symbols.len()));
        }
        Self {
            symbols,
            is_too_full: room.is_none(),
            is_whole: room == Some(0),
        }
    }

    /// Only a code with a single length of 1, or without symbols, can have room left.
    fn is_usable(&self) -> bool {
        self.is_whole || (!self.is_too_full && self.symbols.len() == 1)
    }

    fn next(&self, bits: &mut Bits<'_>) -> Result<usize, Bad> {
        // How far the bits so far are behind the first symbol of this length.
        let mut place = 0_usize;
        for symbols in &self.symbols {
            place = place.saturating_mul(2).saturating_add(bits.bit()?);
            if let Some(symbol) = symbols.get(place) {
                return Ok(*symbol);
            }
            place = place.saturating_sub(symbols.len());
        }
        Err(Bad::Wrong)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Field, Parser, decode};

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

    #[track_caller]
    fn check_same(input: &[u8]) {
        let args = Args::default();
        let found = find(&args, input).unwrap();
        let decoded = decode(Parser::Gzip, &args, &[input]);
        let is_complete = decoded.outcome == Outcome::Complete;
        assert!(!matches!(decoded.outcome, Outcome::Incomplete(_)));
        let input = input.escape_ascii();
        assert_eq!(found.fields, decoded.fields, "{input}");
        assert_eq!(found.is_complete, is_complete, "{input}");
    }

    #[test]
    fn values_and_ends_are_found() {
        let one = gzip(b"hello");
        let mut wrong = one.clone();
        *wrong.last_mut().unwrap() ^= 1;
        for (input, value, is_complete) in [
            (one.clone(), "hello", true),
            (zlib(b"hello"), "hello", true),
            ([&one[..], &one].concat(), "hellohello", true),
            ([&one[..], b"x"].concat(), "hello", false),
            (wrong, "hello", false),
            (one[..one.len() - 1].to_vec(), "hello", false),
            (b"x".to_vec(), "", false),
        ] {
            let found = find(&Args::default(), &input).unwrap();
            let expected = vec![(b"gzip".to_vec(), value.into())];
            assert_eq!((found.fields, found.is_complete), (expected, is_complete));
        }
        let found = find(&Args::default(), b"").unwrap();
        assert_eq!((found.fields, found.is_complete), (Vec::new(), false));
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same_in_rows_of_pieces() {
        let member = gzip(b"hello");
        let pieces: [&[u8]; 14] = [
            &member,
            &member[..10],
            &member[10..],
            &member[10..17],
            &zlib(b"hello"),
            b"\x1f",
            b"\x8b\x08",
            b"\x1f\x8b\x08\x1f\0\0\0\0\0\0",
            b"\x78\x9c",
            b"\0\x02\0\xfd\xffab",
            b"\x03\x00",
            b"\x03\x02\x00",
            b"\0",
            b"a\x01",
        ];
        let mut rows = vec![Vec::new()];
        for _ in 0..4 {
            let next = |row: &Vec<u8>| pieces.map(|piece| [&row[..], piece].concat());
            rows = rows.iter().flat_map(next).collect();
            rows.iter().for_each(|row| check_same(row));
        }
    }

    /// Every block type, with each bit changed and cut at each place.
    #[test]
    fn the_decoder_finds_the_same_in_damaged_data() {
        let text: Vec<u8> = (0..600_u32)
            .flat_map(|n| (n.wrapping_mul(n) % 977).to_string().into_bytes())
            .collect();
        let mut stored = GzEncoder::new(Vec::new(), Compression::none());
        stored.write_all(b"hello").unwrap();
        for data in [
            gzip(b"hello hello hello"),
            stored.finish().unwrap(),
            zlib(&b"a=1&b=2;".repeat(30)),
            gzip(&text),
        ] {
            check_same(&data);
            for at in 0..data.len() {
                check_same(&data[..at]);
                for bit in 0..8 {
                    let mut changed = data.clone();
                    changed[at] ^= 1 << bit;
                    check_same(&changed);
                }
            }
        }
    }

    fn explained(input: &[u8], value: &[u8], cpp_error: bool) -> BTreeSet<&'static str> {
        let allowed = IDS.iter().map(|id| (*id, Consent::NotNeeded)).collect();
        let args = Args::default();
        let cpp: [Field; 1] = [(b"gzip".to_vec(), value.to_vec())];
        let compared = Compared {
            parser: Parser::Gzip,
            input,
            chunks: &[input.to_vec()],
            args: &args,
            cpp: &cpp,
            cpp_error,
            ours: &decode(Parser::Gzip, &args, &[input]),
        };
        explain(&compared, &Allowed(allowed))
    }

    #[test]
    fn only_what_cpp_does_is_explained() {
        let one = gzip(b"hello");
        let two = [&one[..], &one].concat();
        let none = BTreeSet::new();
        assert_eq!(explained(&two, b"hello", false), [MEMBERS].into());
        assert_eq!(explained(&two, b"hello", true), none);
        assert_eq!(explained(&two, b"hell", false), none);
        assert_eq!(explained(&two, b"", true), none);
        let mut wrong = one.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert_eq!(explained(&wrong, b"", true), [DAMAGED].into());
        assert_eq!(explained(&wrong, b"", false), none);
        assert_eq!(explained(&wrong, b"hell", true), none);
        // C++ gives all of cut data as well.
        assert_eq!(explained(&one[..one.len() - 1], b"", true), none);
        assert_eq!(explained(&one, b"", false), none);
    }

    #[test]
    fn cpp_can_lose_what_the_last_byte_gives() {
        // Matches of 258 bytes with two bits each, so some end a block in the last byte.
        let text = [b'a'; 100_000];
        let data = gzip(&text);
        let mut shorter = 0;
        for len in 20..data.len() - 8 {
            let stream = Stream::read(&data[..len]);
            assert_eq!(stream.end, Err(Bad::Cut));
            if let Some(kept) = stream.cpp_len {
                shorter += 1;
                assert!(kept % CPP_BLOCK == 0 && stream.data.len() - kept <= 5 * 258);
                let input = &data[..len];
                if stream.data.len() <= 64 * 1024 {
                    let value = &text[..kept];
                    assert_eq!(explained(input, value, true), [DAMAGED].into());
                    let value = &text[..kept - 1];
                    assert_eq!(explained(input, value, true), BTreeSet::new());
                }
            }
        }
        assert!(shorter > 0);
    }
}
