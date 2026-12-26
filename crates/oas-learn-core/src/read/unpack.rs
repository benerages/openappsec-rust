//! The bytes of a file after unpacking, piece by piece.

use std::io::{BufRead, ErrorKind};

use flate2::{Crc, Decompress, FlushDecompress, Status};

use crate::{Encoding, LimitKind, ReadError};

/// The window of the packed data. A piece ends where the window of the decoder starts again, so a call
/// of the decoder always gives all that it has unpacked, also before an error.
const PIECE: usize = 32 << 10;

const MAGIC: [u8; 2] = [0x1f, 0x8b];
const DEFLATE: u8 = 8;
const HAS_CRC: u8 = 2;
const HAS_EXTRA: u8 = 4;
const HAS_NAME: u8 = 8;
const HAS_COMMENT: u8 = 16;

/// The longest name or comment with its zero byte.
const NAME: usize = 512;

/// What each member after the first one counts for besides its content, as the decoder starts again.
const MEMBER: u64 = 4 << 10;

/// A packed file can be larger than its content by this: headers, and what does not get smaller.
const PACKED: u64 = 1 << 20;

enum Stage {
    Plain,
    /// Within the packed data of a member.
    Packed,
    /// Before the checksum of a member.
    Checksum,
    End,
}

pub(super) struct Unpack<'a> {
    from: &'a mut dyn BufRead,
    decoder: Option<Decompress>,
    stage: Stage,
    crc: Crc,
    piece: Vec<u8>,
    /// The part of the piece that was not read yet.
    at: usize,
    end: usize,
    /// How much may still be unpacked.
    left: u64,
    /// How much of a packed file may still be read.
    packed: u64,
    /// What comes after the piece.
    failed: Option<ReadError>,
}

/// The end of the file, or what is wrong with it.
enum Stop {
    /// The file ends too early.
    Cut,
    Error(ReadError),
}

impl From<ReadError> for Stop {
    fn from(error: ReadError) -> Self {
        Self::Error(error)
    }
}

impl<'a> Unpack<'a> {
    pub fn new(from: &'a mut dyn BufRead, limit: u64) -> Result<Self, ReadError> {
        let mut unpack = Self {
            from,
            decoder: None,
            stage: Stage::Plain,
            crc: Crc::new(),
            piece: vec![0; PIECE],
            at: 0,
            end: 0,
            left: limit,
            packed: limit.saturating_add(PACKED),
            failed: None,
        };
        // No JSON begins with the first byte of gzip.
        let first = feed(unpack.from, |input| (0, input.first().copied()))?;
        if first == Some(MAGIC[0]) {
            match unpack.header() {
                Ok(()) => {}
                Err(Stop::Cut) => return Err(ReadError::Damaged),
                Err(Stop::Error(error)) => return Err(error),
            }
            unpack.decoder = Some(Decompress::new(false));
            unpack.stage = Stage::Packed;
        }
        Ok(unpack)
    }

    pub fn encoding(&self) -> Encoding {
        match self.decoder {
            Some(_) => Encoding::Gzip,
            None => Encoding::Plain,
        }
    }

    /// The bytes that are there already.
    pub fn ready(&self) -> &[u8] {
        self.piece.get(self.at..self.end).unwrap_or_default()
    }

    /// The first `count` bytes of [`Self::ready`] are done.
    pub fn consume(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.end);
    }

    /// The next byte, which stays. `None` at the end of the file.
    #[inline]
    pub fn peek(&mut self) -> Result<Option<u8>, ReadError> {
        if self.at >= self.end && !self.fill()? {
            return Ok(None);
        }
        Ok(self.piece.get(self.at).copied())
    }

    /// Gets the next piece. `false` at the end of the file.
    fn fill(&mut self) -> Result<bool, ReadError> {
        self.at = 0;
        self.end = 0;
        while self.end == 0 {
            if let Some(error) = self.failed {
                return Err(error);
            }
            match self.stage {
                Stage::Plain => self.copy()?,
                Stage::Packed => self.unpack()?,
                Stage::Checksum => match self.next_member() {
                    Ok(()) => self.stage = Stage::Packed,
                    Err(Stop::Cut) => self.stage = Stage::End,
                    Err(Stop::Error(error)) => return Err(error),
                },
                Stage::End => return Ok(false),
            }
            // What is within the limit is read first, so the result does not depend on the pieces.
            let size = length(self.end);
            if size > self.left {
                self.end = usize::try_from(self.left).unwrap_or(self.end);
                self.failed = Some(ReadError::Limit(LimitKind::Unpacked));
            }
            self.left = self.left.saturating_sub(size);
        }
        Ok(true)
    }

    fn copy(&mut self) -> Result<(), ReadError> {
        let piece = &mut self.piece;
        self.end = feed(self.from, |input| {
            let count = input.len().min(piece.len());
            if let (Some(to), Some(from)) = (piece.get_mut(..count), input.get(..count)) {
                to.copy_from_slice(from);
            }
            (count, count)
        })?;
        if self.end == 0 {
            self.stage = Stage::End;
        }
        Ok(())
    }

    fn unpack(&mut self) -> Result<(), ReadError> {
        let Some(decoder) = &mut self.decoder else {
            return Err(ReadError::Damaged);
        };
        let before = decoder.total_out();
        let window = usize::try_from(before).unwrap_or(0) % PIECE;
        let room = self.piece.get_mut(..PIECE.saturating_sub(window));
        let room = room.unwrap_or_default();
        let packed = self.packed;
        // Without input too: the decoder can have more to give when the file is at its end.
        let (cut, consumed, status) = feed(self.from, |all| {
            let input = first(all, packed);
            let start = decoder.total_in();
            let status = decoder.decompress(input, room, FlushDecompress::None);
            let consumed = decoder.total_in().saturating_sub(start);
            let consumed = usize::try_from(consumed).unwrap_or(usize::MAX);
            let consumed = consumed.min(input.len());
            (consumed, (all.is_empty(), consumed, status))
        })?;
        self.packed = packed.saturating_sub(length(consumed));
        let count = decoder.total_out().saturating_sub(before);
        self.end = usize::try_from(count).unwrap_or(usize::MAX).min(PIECE);
        self.crc
            .update(self.piece.get(..self.end).unwrap_or_default());
        match status {
            Ok(Status::StreamEnd) => self.stage = Stage::Checksum,
            Ok(_) if self.end > 0 || consumed > 0 => {}
            Ok(_) if cut => self.stage = Stage::End,
            Ok(_) if self.packed == 0 => self.failed = Some(LimitKind::Unpacked.into()),
            _ => self.failed = Some(ReadError::Damaged),
        }
        Ok(())
    }

    /// Checks the end of a member, and reads the header of the next one.
    fn next_member(&mut self) -> Result<(), Stop> {
        let [a, b, c, d, size @ ..] = self.bytes::<8>()?;
        if u32::from_le_bytes([a, b, c, d]) != self.crc.sum()
            || u32::from_le_bytes(size) != self.crc.amount()
        {
            return Err(ReadError::Damaged.into());
        }
        self.header()?;
        let left = self.left.checked_sub(MEMBER);
        self.left = left.ok_or(ReadError::Limit(LimitKind::Unpacked))?;
        self.crc.reset();
        if let Some(decoder) = &mut self.decoder {
            decoder.reset(false);
        }
        Ok(())
    }

    fn header(&mut self) -> Result<(), Stop> {
        let mut crc = Crc::new();
        let start = self.bytes::<10>()?;
        let [first, second, method, flags, ..] = start;
        if [first, second] != MAGIC || method != DEFLATE {
            return Err(ReadError::Damaged.into());
        }
        crc.update(&start);
        if flags & HAS_EXTRA != 0 {
            let length = self.bytes::<2>()?;
            crc.update(&length);
            for _ in 0..u16::from_le_bytes(length) {
                crc.update(&self.bytes::<1>()?);
            }
        }
        for field in [HAS_NAME, HAS_COMMENT] {
            if flags & field != 0 {
                self.name(&mut crc)?;
            }
        }
        if flags & HAS_CRC != 0 {
            let [low, high, ..] = crc.sum().to_le_bytes();
            if self.bytes::<2>()? != [low, high] {
                return Err(ReadError::Damaged.into());
            }
        }
        Ok(())
    }

    /// Reads a name or a comment up to its zero byte.
    fn name(&mut self, crc: &mut Crc) -> Result<(), Stop> {
        for _ in 0..NAME {
            let byte = self.bytes::<1>()?;
            crc.update(&byte);
            if byte == [0] {
                return Ok(());
            }
        }
        Err(ReadError::Damaged.into())
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Stop> {
        let mut bytes = [0; N];
        let mut rest = bytes.as_mut_slice();
        while !rest.is_empty() {
            let packed = self.packed;
            let (cut, count) = feed(self.from, |all| {
                let input = first(all, packed);
                let count = input.len().min(rest.len());
                if let (Some(to), Some(from)) = (rest.get_mut(..count), input.get(..count)) {
                    to.copy_from_slice(from);
                }
                (count, (all.is_empty(), count))
            })?;
            if cut {
                return Err(Stop::Cut);
            }
            if count == 0 {
                return Err(ReadError::Limit(LimitKind::Unpacked).into());
            }
            self.packed = packed.saturating_sub(length(count));
            rest = rest.get_mut(count..).unwrap_or_default();
        }
        Ok(bytes)
    }
}

/// The first `count` bytes, or all if there are fewer.
fn first(bytes: &[u8], count: u64) -> &[u8] {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    bytes.get(..count).unwrap_or(bytes)
}

fn length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Gives the next bytes to `take`, or none at the end of the file. It says how many of them are done.
fn feed<R>(from: &mut dyn BufRead, take: impl FnOnce(&[u8]) -> (usize, R)) -> Result<R, ReadError> {
    loop {
        match from.fill_buf() {
            Ok(input) => {
                let (done, result) = take(input);
                from.consume(done);
                return Ok(result);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(ReadError::Io(error.kind())),
        }
    }
}
