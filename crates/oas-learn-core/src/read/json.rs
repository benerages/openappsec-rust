//! The tokens of JSON, with the rules of Go for texts, names and numbers.
//!
//! Nothing here calls itself, so the depth of a file does not use the stack.

use std::io::BufRead;

use super::unpack::Unpack;
use crate::{Budget, Encoding, LimitKind, ReadError};

type Result<T> = std::result::Result<T, ReadError>;

/// So many arrays and objects can be open at the same time.
const DEPTH: usize = 10_000;

/// Longer than each known name of a field, also with characters of three bytes.
const NAME: usize = 64;

/// So many digits decide what the nearest number is. Of all others only counts whether one is not 0.
const DIGITS: usize = 800;

const REPLACEMENT: &str = "\u{fffd}";

pub struct Reader<'a> {
    unpack: Unpack<'a>,
    pub(super) budget: &'a mut Budget,
    text_bytes: usize,
    /// The arrays and objects that are open, without those that are skipped.
    depth: usize,
    /// Those that are skipped: whether it is an object.
    skipped: Vec<bool>,
    /// The last string, before bytes that are no text are replaced.
    raw: Vec<u8>,
    /// The last text.
    text: String,
}

struct Number {
    negative: bool,
    /// Without a point and an exponent, and in the range of 64 bits.
    whole: Option<i64>,
    /// Digits without zeros in front.
    digits: String,
    /// The power of ten of the last digit.
    power: i64,
}

impl<'a> Reader<'a> {
    pub(super) fn new(from: &'a mut dyn BufRead, budget: &'a mut Budget) -> Result<Self> {
        let limits = *budget.limits();
        Ok(Self {
            unpack: Unpack::new(from, limits.unpacked_bytes)?,
            budget,
            text_bytes: usize::try_from(limits.text_bytes).unwrap_or(usize::MAX),
            depth: 0,
            skipped: Vec::new(),
            raw: Vec::new(),
            text: String::new(),
        })
    }

    pub(super) fn encoding(&self) -> Encoding {
        self.unpack.encoding()
    }

    /// The text that was read last.
    pub(super) fn last(&self) -> &str {
        &self.text
    }

    /// The text that was read last, and the budget that counts it.
    pub(super) fn last_and_budget(&mut self) -> (&str, &mut Budget) {
        (&self.text, self.budget)
    }

    #[inline]
    fn next(&mut self) -> Result<u8> {
        let byte = self.unpack.peek()?.ok_or(ReadError::Damaged)?;
        self.unpack.consume(1);
        Ok(byte)
    }

    /// The next byte that is no white space. It stays.
    #[inline]
    fn token(&mut self) -> Result<Option<u8>> {
        loop {
            match self.unpack.peek()? {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.unpack.consume(1),
                other => return Ok(other),
            }
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.token()? != Some(byte) {
            return Err(ReadError::Damaged);
        }
        self.unpack.consume(1);
        Ok(())
    }

    /// Reads to the end of the file, so that all of it is checked.
    pub(super) fn finish(&mut self) -> Result<()> {
        match self.token()? {
            None => Ok(()),
            Some(_) => Err(ReadError::Damaged),
        }
    }

    fn word(&mut self, word: &[u8]) -> Result<()> {
        for byte in word {
            if self.next()? != *byte {
                return Err(ReadError::Damaged);
            }
        }
        Ok(())
    }

    /// Reads `null`, if that is the next value.
    pub(super) fn null(&mut self) -> Result<bool> {
        if self.token()? != Some(b'n') {
            return Ok(false);
        }
        self.word(b"null")?;
        Ok(true)
    }

    pub(super) fn boolean(&mut self) -> Result<()> {
        match self.token()? {
            Some(b't') => self.word(b"true"),
            Some(b'f') => self.word(b"false"),
            _ => Err(ReadError::Damaged),
        }
    }

    fn open(&mut self, byte: u8) -> Result<()> {
        self.expect(byte)?;
        self.depth = self.depth.saturating_add(1);
        self.check_depth()
    }

    fn check_depth(&self) -> Result<()> {
        if self.depth.saturating_add(self.skipped.len()) > DEPTH {
            return Err(ReadError::Damaged);
        }
        Ok(())
    }

    /// Whether another element comes. `first` says that there was none yet.
    fn more(&mut self, first: &mut bool, end: u8) -> Result<bool> {
        let was_first = std::mem::replace(first, false);
        match self.token()? {
            Some(byte) if byte == end => {
                self.unpack.consume(1);
                self.depth = self.depth.saturating_sub(1);
                Ok(false)
            }
            _ if was_first => Ok(true),
            Some(b',') => {
                self.unpack.consume(1);
                // An end after a comma is no value and no name, so what comes next refuses it.
                Ok(true)
            }
            _ => Err(ReadError::Damaged),
        }
    }

    /// Reads an array. `element` reads one element.
    pub(super) fn array(&mut self, mut element: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.open(b'[')?;
        let mut first = true;
        while self.more(&mut first, b']')? {
            element(self)?;
        }
        Ok(())
    }

    /// Reads an object whose names are data. `entry` finds the name in [`Self::last`] and reads the
    /// value.
    pub(super) fn entries(&mut self, mut entry: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.open(b'{')?;
        let mut first = true;
        while self.more(&mut first, b'}')? {
            self.text()?;
            self.expect(b':')?;
            entry(self)?;
        }
        Ok(())
    }

    /// Reads an object. `field` gets the place of the name in `names` and reads the value. All other
    /// fields are skipped.
    pub(super) fn object(
        &mut self,
        names: &[&str],
        mut field: impl FnMut(&mut Self, usize) -> Result<()>,
    ) -> Result<()> {
        self.open(b'{')?;
        let mut first = true;
        while self.more(&mut first, b'}')? {
            let known = self.name(names)?;
            self.expect(b':')?;
            match known {
                Some(place) => field(self, place)?,
                None => self.skip()?,
            }
        }
        Ok(())
    }

    /// The place of the next name in `names`.
    fn name(&mut self, names: &[&str]) -> Result<Option<usize>> {
        if !self.string(NAME)? {
            return Ok(None);
        }
        // No known name has U+FFFD, so what is no text is no known name.
        let Ok(name) = std::str::from_utf8(&self.raw) else {
            return Ok(None);
        };
        Ok(names.iter().position(|known| same_name(name, known)))
    }

    /// Reads a text, which is in [`Self::last`] then.
    pub(super) fn text(&mut self) -> Result<()> {
        if !self.string(self.text_bytes)? {
            return Err(LimitKind::Text.into());
        }
        self.text.clear();
        for part in self.raw.utf8_chunks() {
            self.text.push_str(part.valid());
            for _ in part.invalid() {
                self.text.push_str(REPLACEMENT);
            }
        }
        if self.text.len() > self.text_bytes {
            return Err(LimitKind::Text.into());
        }
        Ok(())
    }

    /// Reads a string into `raw`, with its escapes decoded. `false` if it is longer than `limit`; then
    /// it was read to its end, but `raw` has only the begin.
    fn string(&mut self, limit: usize) -> Result<bool> {
        self.expect(b'"')?;
        self.raw.clear();
        let mut fits = true;
        // The first half of a character, for which the second half can still come.
        let mut half = None;
        loop {
            let ready = self.unpack.ready();
            let count = ready
                .iter()
                .position(|byte| matches!(byte, b'"' | b'\\' | 0..0x20))
                .unwrap_or(ready.len());
            if count > 0 {
                if half.take().is_some() {
                    fits = fits && append(&mut self.raw, REPLACEMENT.as_bytes(), limit);
                }
                let run = ready.get(..count).unwrap_or_default();
                fits = fits && append(&mut self.raw, run, limit);
                self.unpack.consume(count);
            }
            let Some(byte) = self.unpack.peek()? else {
                return Err(ReadError::Damaged);
            };
            // The next piece can begin with more of the run.
            if !matches!(byte, b'"' | b'\\' | 0..0x20) {
                continue;
            }
            self.unpack.consume(1);
            let unit = match byte {
                b'"' => {
                    if half.is_some() {
                        fits = fits && append(&mut self.raw, REPLACEMENT.as_bytes(), limit);
                    }
                    return Ok(fits);
                }
                b'\\' => self.escape()?,
                _ => return Err(ReadError::Damaged),
            };
            // Without a second half, the first one is no character.
            let high = half.take();
            if let Some(high) = high {
                let pair = char::decode_utf16([high, unit]).next().and_then(|c| c.ok());
                if let Some(pair) = pair {
                    fits = fits && append(&mut self.raw, encode(pair, &mut [0; 4]), limit);
                    continue;
                }
                fits = fits && append(&mut self.raw, REPLACEMENT.as_bytes(), limit);
            }
            if matches!(unit, 0xd800..0xdc00) {
                half = Some(unit);
                continue;
            }
            // A second half without a first one is no character.
            let one = char::from_u32(unit.into()).unwrap_or(char::REPLACEMENT_CHARACTER);
            fits = fits && append(&mut self.raw, encode(one, &mut [0; 4]), limit);
        }
    }

    /// The unit of UTF-16 that an escape means.
    fn escape(&mut self) -> Result<u16> {
        Ok(match self.next()? {
            byte @ (b'"' | b'\\' | b'/') => byte.into(),
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => 0x0a,
            b'r' => 0x0d,
            b't' => 0x09,
            b'u' => {
                let mut unit = 0;
                for _ in 0..4 {
                    let digit = char::from(self.next()?).to_digit(16);
                    let digit = digit.and_then(|digit| u16::try_from(digit).ok());
                    unit = (unit << 4) | digit.ok_or(ReadError::Damaged)?;
                }
                unit
            }
            _ => return Err(ReadError::Damaged),
        })
    }

    /// A whole number. It has no point and no exponent.
    pub(super) fn whole(&mut self) -> Result<i64> {
        self.number()?.whole.ok_or(ReadError::Damaged)
    }

    /// The nearest 64-bit number.
    pub(super) fn float(&mut self) -> Result<f64> {
        let number = self.number()?;
        let value: f64 = if number.digits.is_empty() {
            0.0
        } else {
            // Beyond this, a number is 0 or too large in any case.
            let power = number.power.clamp(-100_000, 100_000);
            let text = format!("{}e{power}", number.digits);
            text.parse().map_err(|_| ReadError::Damaged)?
        };
        if value.is_infinite() {
            return Err(ReadError::Damaged);
        }
        Ok(if number.negative { -value } else { value })
    }

    fn number(&mut self) -> Result<Number> {
        let mut number = Number {
            negative: false,
            whole: Some(0),
            digits: String::new(),
            power: 0,
        };
        let mut byte = self.token()?;
        if byte == Some(b'-') {
            number.negative = true;
            self.unpack.consume(1);
            byte = self.unpack.peek()?;
        }
        let mut dropped = false;
        if byte == Some(b'0') {
            self.unpack.consume(1);
        } else {
            self.digits(|digit| {
                number.whole = number.whole.and_then(|whole| {
                    // The smallest number has no positive one, so the sign counts from the start.
                    let digit = i64::from(digit.wrapping_sub(b'0'));
                    let digit = if number.negative {
                        digit.saturating_neg()
                    } else {
                        digit
                    };
                    whole.checked_mul(10)?.checked_add(digit)
                });
                if number.digits.len() < DIGITS {
                    number.digits.push(char::from(digit));
                } else {
                    dropped |= digit != b'0';
                    number.power = number.power.saturating_add(1);
                }
            })?;
        }
        if self.unpack.peek()? == Some(b'.') {
            self.unpack.consume(1);
            number.whole = None;
            self.digits(|digit| {
                if number.digits.len() >= DIGITS {
                    dropped |= digit != b'0';
                    return;
                }
                if digit != b'0' || !number.digits.is_empty() {
                    number.digits.push(char::from(digit));
                }
                number.power = number.power.saturating_sub(1);
            })?;
        }
        if matches!(self.unpack.peek()?, Some(b'e' | b'E')) {
            self.unpack.consume(1);
            number.whole = None;
            let sign = self.unpack.peek()?;
            if matches!(sign, Some(b'+' | b'-')) {
                self.unpack.consume(1);
            }
            let mut power = 0_i64;
            self.digits(|digit| {
                let digit = i64::from(digit.wrapping_sub(b'0'));
                power = power.saturating_mul(10).saturating_add(digit);
            })?;
            if sign == Some(b'-') {
                power = power.saturating_neg();
            }
            number.power = number.power.saturating_add(power);
        }
        if dropped {
            // Something behind the last digit decides in which direction a half is rounded.
            number.digits.push('1');
            number.power = number.power.saturating_sub(1);
        }
        Ok(number)
    }

    /// Reads one digit or more.
    fn digits(&mut self, mut digit: impl FnMut(u8)) -> Result<()> {
        let mut any = false;
        while let Some(byte @ b'0'..=b'9') = self.unpack.peek()? {
            self.unpack.consume(1);
            digit(byte);
            any = true;
        }
        if any { Ok(()) } else { Err(ReadError::Damaged) }
    }

    /// Checks a value without keeping it.
    pub(super) fn skip(&mut self) -> Result<()> {
        loop {
            match self.token()? {
                Some(open @ (b'{' | b'[')) => {
                    self.unpack.consume(1);
                    self.skipped.push(open == b'{');
                    self.check_depth()?;
                    let end = if open == b'{' { b'}' } else { b']' };
                    if self.token()? != Some(end) {
                        self.skip_name()?;
                        continue;
                    }
                }
                Some(b'"') => {
                    self.string(0)?;
                }
                Some(b't' | b'f') => self.boolean()?,
                Some(b'n') => self.word(b"null")?,
                _ => {
                    self.number()?;
                }
            }
            // After a value: the ends of what is open, or a comma.
            loop {
                let Some(object) = self.skipped.last() else {
                    return Ok(());
                };
                let end = if *object { b'}' } else { b']' };
                match self.token()? {
                    Some(b',') => {
                        self.unpack.consume(1);
                        self.skip_name()?;
                        break;
                    }
                    Some(byte) if byte == end => {
                        self.unpack.consume(1);
                        self.skipped.pop();
                    }
                    _ => return Err(ReadError::Damaged),
                }
            }
        }
    }

    /// In an object, a name comes before each value.
    fn skip_name(&mut self) -> Result<()> {
        if self.skipped.last() == Some(&true) {
            self.string(0)?;
            self.expect(b':')?;
        }
        Ok(())
    }
}

/// Adds bytes, unless there are more than `limit` then.
fn append(to: &mut Vec<u8>, bytes: &[u8], limit: usize) -> bool {
    if bytes.len() > limit.saturating_sub(to.len()) {
        return false;
    }
    to.extend_from_slice(bytes);
    true
}

fn encode(one: char, buffer: &mut [u8; 4]) -> &[u8] {
    one.encode_utf8(buffer).as_bytes()
}

/// Whether a name is `known`, which is in small letters, `_` and capital letters of ASCII. The case is
/// ignored, and two more characters are letters: U+017F is an `s`, and U+212A is a `k`.
fn same_name(name: &str, known: &str) -> bool {
    let name = name.chars().map(|one| match one {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        _ => one.to_ascii_lowercase(),
    });
    name.eq(known.chars().map(|one| one.to_ascii_lowercase()))
}
