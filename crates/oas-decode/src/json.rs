//! JSON, read as a stream.

use std::mem;

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Decodes JSON without recursion.
///
/// - The path of a field is the root and the keys around it, joined with `.`. Arrays and empty
///   keys add nothing to it. An object or array without values is not a field.
/// - Numbers, `true`, `false` and `null` are reported as they are written.
/// - Strings are reported decoded. A surrogate without its partner becomes U+FFFD. All other
///   bytes are passed on, also control characters and invalid UTF-8. The input counts as malformed
///   from the first control character on.
/// - Comments (`/* */` and `//` up to the end of the line) are skipped like whitespace.
/// - If more values follow the first one they are reported too, but the input counts as malformed
///   from the second value on.
/// - Input of one byte is always malformed.
///
/// Nothing is decoded after the first byte that does not fit. After a limit was hit, `finish`
/// still reports the beginning of the string value where the input was cut, as far as the budget
/// allows. An escape or a surrogate pair that is cut in the middle is left out of it. If the input
/// is malformed and a limit was hit, the outcome names the limit.
#[derive(Debug)]
pub struct Json {
    path: Vec<u8>,
    root_len: usize,
    levels: Vec<Level>,
    expect: Expect,
    token: Token,
    /// What is known of a string or number that has not ended yet. Strings are already decoded.
    open: Vec<u8>,
    /// Number of input bytes before the ones that are decoded next.
    offset: u64,
    /// Where a further value starts after the first one.
    second_value: Option<u64>,
    /// The first control character in a string.
    control_byte: Option<u64>,
    /// Where decoding stopped at a byte that does not fit.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

/// An open object or array.
#[derive(Clone, Copy, Debug)]
struct Level {
    container: Container,
    /// Length of its path.
    path_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Container {
    Object,
    Array,
}

/// What may come next, besides whitespace and comments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Value,
    /// A value or the end of the array.
    FirstItem,
    Key,
    /// A key or the end of the object.
    FirstKey,
    Colon,
    /// What follows a value: a comma, the end of the object or array, or at the top another value.
    Next,
}

/// The token that has begun but not ended.
#[derive(Clone, Copy, Debug)]
enum Token {
    None,
    Text {
        is_key: bool,
        escape: Escape,
    },
    Number(Number),
    /// `rest` is still missing.
    Literal {
        rest: &'static [u8],
        name: &'static [u8],
        kind: ValueKind,
    },
    /// A slash that begins a comment.
    Slash,
    LineComment,
    BlockComment {
        star: bool,
    },
}

/// Where a string stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Escape {
    /// Outside an escape. `high` is a high surrogate that waits for its partner.
    Outside { high: Option<u16> },
    /// After a backslash.
    Backslash { high: Option<u16> },
    /// After `\u` and `digits` hexadecimal digits.
    Unicode {
        high: Option<u16>,
        digits: u8,
        unit: u16,
    },
}

/// The part of a number that was read last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Number {
    Start,
    Minus,
    Zero,
    Integer,
    Point,
    Fraction,
    Exponent,
    ExponentSign,
    ExponentDigits,
}

enum Stop<'a> {
    Limit(LimitKind),
    /// The input that begins with the byte that does not fit.
    Malformed(&'a [u8]),
}

impl From<LimitKind> for Stop<'_> {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

/// The input that is left after a step.
type Step<'a> = Result<&'a [u8], Stop<'a>>;

impl Json {
    /// Every path begins with `root`.
    pub fn new(root: &[u8]) -> Self {
        Self {
            path: root.to_vec(),
            root_len: root.len(),
            levels: Vec::new(),
            expect: Expect::Value,
            token: Token::None,
            open: Vec::new(),
            offset: 0,
            second_value: None,
            control_byte: None,
            malformed: None,
            hit: None,
        }
    }

    /// Whether a byte in the input so far does not fit, also if decoding went on after it. Input
    /// that only stops early and further values are no error here.
    pub fn is_malformed(&self) -> bool {
        self.malformed.or(self.control_byte).is_some()
    }

    /// Reports what is known of the last value.
    fn last(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        if self.malformed.is_some() {
            return Ok(());
        }
        let kind = match self.token {
            Token::Number(number) if number.can_end() && self.hit.is_none() => ValueKind::Number,
            Token::Text { is_key: false, .. } if self.hit.is_some() => ValueKind::Text,
            _ => return Ok(()),
        };
        self.token = Token::None;
        self.report_open(kind, budget, sink)
    }

    fn decode(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if self.malformed.is_some() {
            return Ok(());
        }
        let mut rest = data;
        while !rest.is_empty() {
            match self.step(rest, budget, sink) {
                Ok(left) => {
                    self.offset = self.offset.saturating_add(distance(rest, left));
                    rest = left;
                }
                Err(Stop::Limit(kind)) => return Err(kind),
                Err(Stop::Malformed(at)) => {
                    self.malformed = Some(self.offset.saturating_add(distance(rest, at)));
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Decodes one token or a part of it. `data` is not empty. Each step takes at least one byte
    /// or ends the token.
    fn step<'a>(&mut self, data: &'a [u8], budget: &mut Budget, sink: &mut dyn Sink) -> Step<'a> {
        match self.token {
            Token::None => self.start(data, budget),
            Token::Text { is_key, escape } => self.text(is_key, escape, data, budget, sink),
            Token::Number(number) => self.number(number, data, budget, sink),
            Token::Literal { rest, name, kind } => {
                let (rest, data) = match (rest, data) {
                    ([expected, rest @ ..], [byte, data @ ..]) if byte == expected => (rest, data),
                    _ => return Err(Stop::Malformed(data)),
                };
                if rest.is_empty() {
                    self.token = Token::None;
                    self.report(name, kind, budget, sink)?;
                } else {
                    self.token = Token::Literal { rest, name, kind };
                }
                Ok(data)
            }
            Token::Slash => match data.split_first() {
                Some((b'/', rest)) => {
                    self.token = Token::LineComment;
                    Ok(rest)
                }
                Some((b'*', rest)) => {
                    self.token = Token::BlockComment { star: false };
                    Ok(rest)
                }
                _ => Err(Stop::Malformed(data)),
            },
            Token::LineComment => Ok(match split_at_byte(data, |b| b == b'\n') {
                Some((_, _, rest)) => {
                    self.token = Token::None;
                    rest
                }
                None => &[],
            }),
            Token::BlockComment { star } => Ok(match data.split_first() {
                Some((b'/', rest)) if star => {
                    self.token = Token::None;
                    rest
                }
                _ => {
                    let star = split_at_byte(data, |b| b == b'*');
                    self.token = Token::BlockComment {
                        star: star.is_some(),
                    };
                    star.map_or(&[], |(_, _, rest)| rest)
                }
            }),
        }
    }

    /// Begins the next token, or skips whitespace.
    fn start<'a>(&mut self, data: &'a [u8], budget: &mut Budget) -> Step<'a> {
        let Some((&byte, rest)) = data.split_first() else {
            return Ok(data);
        };
        match (self.expect, byte) {
            (_, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) => {
                return Ok(rest.trim_ascii_start());
            }
            (_, b'/') => self.token = Token::Slash,
            (Expect::Key | Expect::FirstKey, b'"') => self.token = Token::text(true),
            (Expect::FirstKey, b'}') | (Expect::FirstItem, b']') => self.close(budget),
            (Expect::Colon, b':') => self.expect = Expect::Value,
            (Expect::Value | Expect::FirstItem, _) => return self.value(data, budget),
            (Expect::Next, _) => match (self.levels.last().map(|l| l.container), byte) {
                (Some(Container::Object), b',') => self.expect = Expect::Key,
                (Some(Container::Array), b',') => self.expect = Expect::Value,
                (Some(Container::Object), b'}') | (Some(Container::Array), b']') => {
                    self.close(budget);
                }
                (None, _) => {
                    let rest = self.value(data, budget)?;
                    self.second_value.get_or_insert(self.offset);
                    return Ok(rest);
                }
                _ => return Err(Stop::Malformed(data)),
            },
            _ => return Err(Stop::Malformed(data)),
        }
        Ok(rest)
    }

    /// Begins a value.
    fn value<'a>(&mut self, data: &'a [u8], budget: &mut Budget) -> Step<'a> {
        let Some((&byte, rest)) = data.split_first() else {
            return Ok(data);
        };
        match byte {
            b'{' => self.enter(Container::Object, Expect::FirstKey, budget)?,
            b'[' => self.enter(Container::Array, Expect::FirstItem, budget)?,
            b'"' => self.token = Token::text(false),
            b't' => self.token = Token::literal(b"rue", b"true", ValueKind::Bool),
            b'f' => self.token = Token::literal(b"alse", b"false", ValueKind::Bool),
            b'n' => self.token = Token::literal(b"ull", b"null", ValueKind::Null),
            b'-' | b'0'..=b'9' => {
                self.token = Token::Number(Number::Start);
                return Ok(data);
            }
            _ => return Err(Stop::Malformed(data)),
        }
        Ok(rest)
    }

    fn enter(
        &mut self,
        container: Container,
        expect: Expect,
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        budget.enter()?;
        self.levels.push(Level {
            container,
            path_len: self.path.len(),
        });
        self.expect = expect;
        Ok(())
    }

    fn close(&mut self, budget: &mut Budget) {
        self.levels.pop();
        budget.leave();
        self.value_ended();
    }

    /// Removes the key of the value from the path.
    fn value_ended(&mut self) {
        let len = self.levels.last().map_or(self.root_len, |l| l.path_len);
        self.path.truncate(len);
        self.expect = Expect::Next;
    }

    fn text<'a>(
        &mut self,
        is_key: bool,
        escape: Escape,
        data: &'a [u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Step<'a> {
        let (escape, rest) = match escape {
            Escape::Outside { high } => {
                let mut end = split_at_byte(data, is_special);
                if let Some((plain, ..b' ', _)) = end {
                    let at = self.offset.saturating_add(bytes(plain.len()));
                    self.control_byte.get_or_insert(at);
                    end = split_at_byte(data, |b| matches!(b, b'"' | b'\\'));
                }
                let (plain, byte, rest) = match end {
                    Some((plain, byte, rest)) => (plain, Some(byte), rest),
                    None => (data, None, &[][..]),
                };
                if byte == Some(b'"') && self.open.is_empty() && high.is_none() {
                    self.token = Token::None;
                    self.text_ended(is_key, plain, budget, sink)?;
                    return Ok(rest);
                }
                let high = if plain.is_empty() && byte != Some(b'"') {
                    high
                } else {
                    self.flush(high);
                    None
                };
                self.open.extend_from_slice(plain);
                match byte {
                    Some(b'"') => {
                        self.token = Token::None;
                        let text = mem::take(&mut self.open);
                        let result = self.text_ended(is_key, &text, budget, sink);
                        self.reuse(text);
                        result?;
                        return Ok(rest);
                    }
                    Some(_) => (Escape::Backslash { high }, rest),
                    None => (Escape::Outside { high }, rest),
                }
            }
            Escape::Backslash { high } => {
                let Some((&byte, rest)) = data.split_first() else {
                    return Ok(data);
                };
                let decoded = match byte {
                    b'u' => None,
                    b'"' | b'\\' | b'/' => Some(byte),
                    b'b' => Some(0x08),
                    b'f' => Some(0x0c),
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    _ => return Err(Stop::Malformed(data)),
                };
                let escape = if let Some(decoded) = decoded {
                    self.flush(high);
                    self.open.push(decoded);
                    Escape::Outside { high: None }
                } else {
                    Escape::Unicode {
                        high,
                        digits: 0,
                        unit: 0,
                    }
                };
                (escape, rest)
            }
            Escape::Unicode {
                high,
                mut digits,
                mut unit,
            } => {
                let mut rest = data;
                while digits < 4
                    && let Some((&byte, after)) = rest.split_first()
                {
                    let Some(digit) = char::from(byte).to_digit(16) else {
                        return Err(Stop::Malformed(rest));
                    };
                    unit = (unit << 4) | u16::try_from(digit).unwrap_or(0);
                    digits = digits.saturating_add(1);
                    rest = after;
                }
                let escape = if digits < 4 {
                    Escape::Unicode { high, digits, unit }
                } else {
                    Escape::Outside {
                        high: self.unit(high, unit),
                    }
                };
                (escape, rest)
            }
        };
        self.token = Token::Text { is_key, escape };
        Ok(rest)
    }

    /// Adds a UTF-16 unit to the string. Returns it instead if it is a high surrogate.
    fn unit(&mut self, high: Option<u16>, unit: u16) -> Option<u16> {
        let is_low = (0xdc00..=0xdfff).contains(&unit);
        if let (Some(high), true) = (high, is_low) {
            self.push_utf16(&[high, unit]);
            return None;
        }
        self.flush(high);
        if (0xd800..=0xdbff).contains(&unit) {
            return Some(unit);
        }
        self.push_utf16(&[unit]);
        None
    }

    /// Adds a high surrogate that has no partner.
    fn flush(&mut self, high: Option<u16>) {
        if let Some(high) = high {
            self.push_utf16(&[high]);
        }
    }

    fn push_utf16(&mut self, units: &[u16]) {
        for decoded in char::decode_utf16(units.iter().copied()) {
            let char = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buffer = [0; 4];
            self.open
                .extend_from_slice(char.encode_utf8(&mut buffer).as_bytes());
        }
    }

    fn text_ended(
        &mut self,
        is_key: bool,
        text: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if !is_key {
            return self.report(text, ValueKind::Text, budget, sink);
        }
        if !text.is_empty() {
            if !self.path.is_empty() {
                self.path.push(b'.');
            }
            self.path.extend_from_slice(text);
        }
        self.expect = Expect::Colon;
        Ok(())
    }

    fn number<'a>(
        &mut self,
        mut number: Number,
        data: &'a [u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Step<'a> {
        let (part, rest) = split_while(data, |byte| match number.next(byte) {
            Some(next) => {
                number = next;
                true
            }
            None => false,
        });
        if rest.is_empty() {
            self.open.extend_from_slice(part);
            self.token = Token::Number(number);
            return Ok(rest);
        }
        if !number.can_end() {
            return Err(Stop::Malformed(rest));
        }
        self.token = Token::None;
        if self.open.is_empty() {
            self.report(part, ValueKind::Number, budget, sink)?;
        } else {
            self.open.extend_from_slice(part);
            self.report_open(ValueKind::Number, budget, sink)?;
        }
        Ok(rest)
    }

    fn report_open(
        &mut self,
        kind: ValueKind,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        let value = mem::take(&mut self.open);
        let result = self.report(&value, kind, budget, sink);
        self.reuse(value);
        result
    }

    /// Keeps the memory of `buffer` for the next string or number.
    fn reuse(&mut self, mut buffer: Vec<u8>) {
        buffer.clear();
        self.open = buffer;
    }

    fn report(
        &mut self,
        value: &[u8],
        kind: ValueKind,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        budget.field()?;
        budget.output(value.len())?;
        budget.repeat(self.path.len())?;
        sink.field(&self.path, value, kind);
        self.value_ended();
        Ok(())
    }
}

impl Decoder for Json {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        let result = self.decode(data, budget, sink).and(accepted);
        self.hit = result.err();
        result
    }

    fn stopped_at(&self) -> Option<u64> {
        self.malformed
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let last = self.last(budget, sink);
        for _ in &self.levels {
            budget.leave();
        }
        if let Some(kind) = self.hit.or(last.err()) {
            return Outcome::Incomplete(kind);
        }
        let ended = self.levels.is_empty()
            && self.expect == Expect::Next
            && matches!(self.token, Token::None | Token::LineComment);
        let end = (!ended || self.offset == 1).then_some(self.offset);
        let stop = self.malformed.or(end);
        let first = [self.second_value, self.control_byte, stop];
        match first.into_iter().flatten().min() {
            Some(offset) => Outcome::Malformed { offset },
            None => Outcome::Complete,
        }
    }
}

impl Token {
    fn text(is_key: bool) -> Self {
        Self::Text {
            is_key,
            escape: Escape::Outside { high: None },
        }
    }

    fn literal(rest: &'static [u8], name: &'static [u8], kind: ValueKind) -> Self {
        Self::Literal { rest, name, kind }
    }
}

impl Number {
    /// `None` if `byte` does not belong to the number.
    fn next(self, byte: u8) -> Option<Self> {
        match (self, byte) {
            (Self::Start, b'-') => Some(Self::Minus),
            (Self::Start | Self::Minus, b'0') => Some(Self::Zero),
            (Self::Start | Self::Minus | Self::Integer, b'0'..=b'9') => Some(Self::Integer),
            (Self::Zero | Self::Integer, b'.') => Some(Self::Point),
            (Self::Point | Self::Fraction, b'0'..=b'9') => Some(Self::Fraction),
            (Self::Zero | Self::Integer | Self::Fraction, b'e' | b'E') => Some(Self::Exponent),
            (Self::Exponent, b'+' | b'-') => Some(Self::ExponentSign),
            (Self::Exponent | Self::ExponentSign | Self::ExponentDigits, b'0'..=b'9') => {
                Some(Self::ExponentDigits)
            }
            _ => None,
        }
    }

    fn can_end(self) -> bool {
        matches!(
            self,
            Self::Zero | Self::Integer | Self::Fraction | Self::ExponentDigits
        )
    }
}

/// Whether the byte ends what can be copied from a string, or is a control character. A table is
/// faster than to compare each byte three times.
fn is_special(byte: u8) -> bool {
    #[allow(clippy::indexing_slicing)] // It is filled when this is compiled.
    static TABLE: [bool; 256] = {
        let mut table = [false; 256];
        table[b'"' as usize] = true;
        table[b'\\' as usize] = true;
        let mut control = 0;
        while control < b' ' as usize {
            table[control] = true;
            control += 1;
        }
        table
    };
    TABLE.get(usize::from(byte)).is_some_and(|special| *special)
}

/// Splits before the first byte that does not belong.
fn split_while(data: &[u8], mut belongs: impl FnMut(u8) -> bool) -> (&[u8], &[u8]) {
    data.iter()
        .position(|&b| !belongs(b))
        .and_then(|at| data.split_at_checked(at))
        .unwrap_or((data, &[]))
}

/// Splits at the first byte that matches: what is before it, the byte, and what follows.
fn split_at_byte(data: &[u8], matches: impl Fn(u8) -> bool) -> Option<(&[u8], u8, &[u8])> {
    let (before, rest) = split_while(data, |b| !matches(b));
    let (&byte, rest) = rest.split_first()?;
    Some((before, byte, rest))
}

/// How many bytes are between `from` and its end part `to`.
fn distance(from: &[u8], to: &[u8]) -> u64 {
    bytes(from.len().saturating_sub(to.len()))
}
