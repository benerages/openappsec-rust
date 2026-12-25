//! Compressed data.

use std::fmt;
use std::mem;

use flate2::Crc;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

const PATH: &[u8] = b"gzip";

/// The input is unpacked in blocks of this size, counted from its start.
const BLOCK: usize = 1024;
/// The inflater writes at most this much in one call.
const PIECE: usize = 4096;
/// Each further block or member counts this much work, also if it is empty: the inflater prepares
/// its tables again.
const SETUP: usize = 2048;

/// There can be more input, and the output holds all data of the member so far. With this the
/// inflater refuses distances that go back beyond the start of the member. `flate2` does not offer
/// it, so its backend is called directly. It stops after each block, so that blocks can be counted.
const INFLATE_FLAGS: u32 = inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
    | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
    | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;

const TEXT: u8 = 0x01;
const HEADER_CHECKSUM: u8 = 0x02;
const EXTRA: u8 = 0x04;
const NAME: u8 = 0x08;
const COMMENT: u8 = 0x10;

/// Decompresses gzip and zlib. Reports one field with the path `gzip`.
///
/// - Several gzip members are joined. Anything else after the end is malformed.
/// - All checksums and lengths are tested. The data before an error is reported all the same.
/// - The field is reported by `finish`, and for all input of at least one byte. It is missing only
///   if the budget does not allow a field or the path.
///
/// The ratio of output to input must not depend on how the input is cut into pieces. So the input
/// is collected and unpacked in blocks of 1 KiB. `stopped_at` can tell of a byte that does not fit
/// only after its block was unpacked.
#[derive(Debug)]
pub struct Gzip {
    /// The beginning of a block that is not unpacked yet.
    block: Vec<u8>,
    /// Number of input bytes before the ones that are decoded next.
    offset: u64,
    state: State,
    inflater: Inflater,
    /// The data of all members.
    value: Vec<u8>,
    /// Where the data of this member starts in `value`.
    member: usize,
    /// The budget has allowed the field.
    has_field: bool,
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

/// What comes next.
#[derive(Clone, Copy, Debug)]
enum State {
    /// The first byte of the input.
    Start,
    /// The second byte of the input.
    Second(u8),
    /// Bytes 2 to 9 of a gzip header.
    Header {
        at: u8,
        flags: u8,
    },
    /// The first or second byte of the length of the extra data.
    ExtraLength {
        low: Option<u8>,
        flags: u8,
    },
    Extra {
        left: u16,
        flags: u8,
    },
    /// A name or comment. `flags` has what comes after it.
    Text {
        flags: u8,
    },
    HeaderChecksum {
        sum: u16,
        low: Option<u8>,
    },
    Deflate(Format),
    Trailer {
        field: Field,
        seen: u8,
        value: [u8; 4],
    },
    /// The end of a member. Another one can follow.
    MemberEnd,
    /// The second byte of a further member.
    MemberSecond,
    ZlibEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Gzip,
    Zlib,
}

/// A number after the Deflate data.
#[derive(Clone, Copy, Debug)]
enum Field {
    Crc,
    Length,
    Adler,
}

enum Stop {
    Limit(LimitKind),
    /// The offset of the first byte that does not fit.
    Malformed(u64),
}

/// The Deflate decoder and the checksums of what it gave.
struct Inflater {
    /// It is large, so there is none before it is needed.
    core: Option<Box<DecompressorOxide>>,
    /// The checksum of the header, and after it of the data.
    crc: Crc,
    adler: Adler,
}

impl fmt::Debug for Inflater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inflater").finish_non_exhaustive()
    }
}

impl Default for Gzip {
    fn default() -> Self {
        Self::new()
    }
}

impl Gzip {
    pub fn new() -> Self {
        Self {
            block: Vec::new(),
            offset: 0,
            state: State::Start,
            inflater: Inflater {
                core: None,
                crc: Crc::new(),
                adler: Adler::default(),
            },
            value: Vec::new(),
            member: 0,
            has_field: false,
            malformed: None,
            hit: None,
        }
    }

    /// Decodes what was collected.
    fn end_block(&mut self, budget: &mut Budget) -> Result<(), LimitKind> {
        let mut block = mem::take(&mut self.block);
        let result = self.decode(&block, budget);
        block.clear();
        self.block = block;
        result
    }

    fn decode(&mut self, data: &[u8], budget: &mut Budget) -> Result<(), LimitKind> {
        if data.is_empty() || self.malformed.is_some() {
            return Ok(());
        }
        if !self.has_field {
            budget.field()?;
            budget.repeat(PATH.len())?;
            self.has_field = true;
        }
        let mut rest = data;
        while let Some((&byte, after)) = rest.split_first() {
            let step = if let State::Deflate(format) = self.state {
                self.inflate(format, rest, budget)
            } else {
                self.byte(byte, budget).map(|()| after)
            };
            match step {
                Ok(left) => {
                    let read = bytes(rest.len()).saturating_sub(bytes(left.len()));
                    self.offset = self.offset.saturating_add(read);
                    rest = left;
                }
                Err(Stop::Limit(kind)) => return Err(kind),
                Err(Stop::Malformed(offset)) => {
                    self.malformed = Some(offset);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Reads one byte outside the Deflate data.
    fn byte(&mut self, byte: u8, budget: &mut Budget) -> Result<(), Stop> {
        let here = Stop::Malformed(self.offset);
        let before = |count| Stop::Malformed(self.offset.saturating_sub(count));
        self.state = match self.state {
            State::Start => State::Second(byte),
            State::Second(0x1f) if byte == 0x8b => self.start_member(),
            State::Second(first) => {
                // RFC 1950: the method, the window, the check and no dictionary.
                if first & 0x0f != 8 || first >> 4 > 7 {
                    return Err(before(1));
                }
                if u16::from_be_bytes([first, byte]) % 31 != 0 || byte & 0x20 != 0 {
                    return Err(here);
                }
                State::Deflate(Format::Zlib)
            }
            State::Header { at, flags } => {
                self.inflater.crc.update(&[byte]);
                let flags = if at == 3 { byte } else { flags };
                let known = TEXT | HEADER_CHECKSUM | EXTRA | NAME | COMMENT;
                if (at == 2 && byte != 8) || flags & !known != 0 {
                    return Err(here);
                }
                if at < 9 {
                    let at = at.saturating_add(1);
                    State::Header { at, flags }
                } else {
                    self.next_part(flags)
                }
            }
            State::ExtraLength { low, flags } => {
                self.inflater.crc.update(&[byte]);
                match low {
                    None => State::ExtraLength {
                        low: Some(byte),
                        flags,
                    },
                    Some(low) => match u16::from_le_bytes([low, byte]) {
                        0 => self.next_part(flags),
                        left => State::Extra { left, flags },
                    },
                }
            }
            State::Extra { left, flags } => {
                self.inflater.crc.update(&[byte]);
                match left.saturating_sub(1) {
                    0 => self.next_part(flags),
                    left => State::Extra { left, flags },
                }
            }
            State::Text { flags } => {
                self.inflater.crc.update(&[byte]);
                match byte {
                    0 => self.next_part(flags),
                    _ => State::Text { flags },
                }
            }
            State::HeaderChecksum { sum, low } => match low {
                None => State::HeaderChecksum {
                    sum,
                    low: Some(byte),
                },
                Some(low) if u16::from_le_bytes([low, byte]) == sum => self.start_data(),
                Some(_) => return Err(before(1)),
            },
            // `decode` does not come here with it.
            state @ State::Deflate(_) => state,
            State::Trailer {
                field,
                seen,
                mut value,
            } => {
                if let Some(place) = value.get_mut(usize::from(seen)) {
                    *place = byte;
                }
                if seen < 3 {
                    let seen = seen.saturating_add(1);
                    State::Trailer { field, seen, value }
                } else {
                    let crc = &self.inflater.crc;
                    let (is_right, next) = match field {
                        Field::Crc => (
                            u32::from_le_bytes(value) == crc.sum(),
                            State::trailer(Field::Length),
                        ),
                        Field::Length => {
                            // `amount` counts modulo 2^32 too.
                            let is_right = u32::from_le_bytes(value) == crc.amount();
                            (is_right, State::MemberEnd)
                        }
                        Field::Adler => (
                            u32::from_be_bytes(value) == self.inflater.adler.sum(),
                            State::ZlibEnd,
                        ),
                    };
                    if !is_right {
                        return Err(before(3));
                    }
                    next
                }
            }
            State::MemberEnd if byte == 0x1f => State::MemberSecond,
            State::MemberSecond if byte == 0x8b => {
                budget.work(SETUP).map_err(Stop::Limit)?;
                self.start_member()
            }
            State::MemberSecond => return Err(before(1)),
            State::MemberEnd | State::ZlibEnd => return Err(here),
        };
        Ok(())
    }

    /// The first two bytes of a gzip member are read.
    fn start_member(&mut self) -> State {
        self.inflater.crc.reset();
        self.inflater.crc.update(&[0x1f, 0x8b]);
        State::Header { at: 2, flags: 0 }
    }

    /// The next part of a gzip header whose flag is still set.
    fn next_part(&mut self, flags: u8) -> State {
        for (flag, next) in [
            (
                EXTRA,
                State::ExtraLength {
                    low: None,
                    flags: flags & !EXTRA,
                },
            ),
            (
                NAME,
                State::Text {
                    flags: flags & !NAME,
                },
            ),
            (
                COMMENT,
                State::Text {
                    flags: flags & !COMMENT,
                },
            ),
        ] {
            if flags & flag != 0 {
                return next;
            }
        }
        if flags & HEADER_CHECKSUM != 0 {
            let [low, high, ..] = self.inflater.crc.sum().to_le_bytes();
            let sum = u16::from_le_bytes([low, high]);
            return State::HeaderChecksum { sum, low: None };
        }
        self.start_data()
    }

    /// The header of a gzip member has ended.
    fn start_data(&mut self) -> State {
        self.member = self.value.len();
        self.inflater.crc.reset();
        if let Some(core) = &mut self.inflater.core {
            core.init();
        }
        State::Deflate(Format::Gzip)
    }

    /// Unpacks `data` up to the end of the Deflate data. Returns what follows it.
    fn inflate<'a>(
        &mut self,
        format: Format,
        mut data: &'a [u8],
        budget: &mut Budget,
    ) -> Result<&'a [u8], Stop> {
        let Inflater { core, crc, adler } = &mut self.inflater;
        let core = core.get_or_insert_default();
        let mut offset = self.offset;
        loop {
            let start = self.value.len();
            self.value.resize(start.saturating_add(PIECE), 0);
            let out = self.value.get_mut(self.member..).unwrap_or_default();
            let at = start.saturating_sub(self.member);
            let (status, read, written) = decompress(core, data, out, at, INFLATE_FLAGS);
            // Nothing is kept before the budget allows it. Byte by byte, so that the value ends
            // exactly at the limit.
            let kept = (0..written)
                .take_while(|_| budget.output(1).is_ok())
                .count();
            self.value.truncate(start.saturating_add(kept));
            if kept < written {
                // The budget names the limit again.
                budget.output(0).map_err(Stop::Limit)?;
            }
            let new = self.value.get(start..).unwrap_or_default();
            match format {
                Format::Gzip => crc.update(new),
                Format::Zlib => adler.update(new),
            }
            data = data.get(read..).unwrap_or_default();
            offset = offset.saturating_add(bytes(read));
            match status {
                TINFLStatus::Done => {
                    self.state = State::trailer(match format {
                        Format::Gzip => Field::Crc,
                        Format::Zlib => Field::Adler,
                    });
                    return Ok(data);
                }
                TINFLStatus::BlockBoundary => budget.work(SETUP).map_err(Stop::Limit)?,
                TINFLStatus::NeedsMoreInput if data.is_empty() => return Ok(data),
                TINFLStatus::HasMoreOutput | TINFLStatus::NeedsMoreInput
                    if read > 0 || written > 0 => {}
                _ => return Err(Stop::Malformed(offset)),
            }
        }
    }
}

impl Decoder for Gzip {
    fn push(
        &mut self,
        mut data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        while !data.is_empty() {
            if let Some(kind) = self.hit {
                return Err(kind);
            }
            let room = BLOCK.saturating_sub(self.block.len());
            let (part, rest) = data.split_at_checked(room).unwrap_or((data, &[]));
            data = rest;
            // Byte by byte, so that the ratio counts the same input for all pieces if a limit is
            // hit: `accept` counts also the bytes that it cuts off.
            let accepted = part.chunks(1).try_for_each(|byte| {
                let (byte, accepted) = budget.accept(byte);
                self.block.extend_from_slice(byte);
                accepted
            });
            if self.block.len() >= BLOCK || accepted.is_err() {
                self.hit = self.end_block(budget).and(accepted).err();
            }
        }
        self.hit.map_or(Ok(()), Err)
    }

    /// Tells it only after the block of 1 KiB with this byte was unpacked.
    fn stopped_at(&self) -> Option<u64> {
        self.malformed
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.hit.is_none() {
            self.hit = self.end_block(budget).err();
        }
        if self.has_field {
            sink.field(PATH, &self.value, ValueKind::Text);
        }
        if let Some(kind) = self.hit {
            return Outcome::Incomplete(kind);
        }
        let end = match self.state {
            State::MemberEnd | State::ZlibEnd => None,
            // A single byte after a member is no member.
            State::MemberSecond => Some(self.offset.saturating_sub(1)),
            _ => Some(self.offset),
        };
        match self.malformed.or(end) {
            Some(offset) => Outcome::Malformed { offset },
            None => Outcome::Complete,
        }
    }
}

impl State {
    fn trailer(field: Field) -> Self {
        Self::Trailer {
            field,
            seen: 0,
            value: [0; 4],
        }
    }
}

/// The Adler-32 of RFC 1950.
struct Adler {
    a: u32,
    b: u32,
}

impl Default for Adler {
    fn default() -> Self {
        Self { a: 1, b: 0 }
    }
}

impl Adler {
    const MODULUS: u32 = 65521;
    /// After so many bytes the sums still fit 32 bits.
    const RUN: usize = 5552;

    fn update(&mut self, data: &[u8]) {
        for run in data.chunks(Self::RUN) {
            for &byte in run {
                self.a = self.a.wrapping_add(byte.into());
                self.b = self.b.wrapping_add(self.a);
            }
            self.a %= Self::MODULUS;
            self.b %= Self::MODULUS;
        }
    }

    fn sum(&self) -> u32 {
        (self.b << 16) | self.a
    }
}
