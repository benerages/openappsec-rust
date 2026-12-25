//! Values in the format of PHP `serialize()`.

use std::mem;

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Reports the values inside arrays and objects, without recursion.
///
/// - The path of an element is its key, with `array.` or `Object.` before it for each container
///   around it except the outermost one. A value outside of a container has the name of its type.
/// - The name of a class is a path of its own with an empty value.
/// - The data of a class is decoded as serialised PHP of its own once the byte after it is known.
///   Until then a copy of it is kept.
/// - Reading goes on after a wrong count of elements and after what does not fit at the top level.
///   It ends at any other byte that does not fit.
/// - An integer, number or reference has the kind `Number` only if its text looks like a number.
///
/// After a limit was hit, `finish` still reports the beginning of the value where the input was
/// cut, as far as the budget allows. An escape that is cut in the middle is left out of it.
#[derive(Debug, Default)]
pub struct Php {
    reader: Reader,
    /// The data of the class that is open in `reader`.
    data: Vec<u8>,
    hit: Option<LimitKind>,
}

impl Php {
    pub fn new() -> Self {
        Self::default()
    }

    fn decode(
        &mut self,
        mut rest: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        // The data of a class counts as work too. So the input before its end has to be counted
        // before it, and the input after it later, however the input is cut.
        while !rest.is_empty() && self.reader.stopped.is_none() {
            let (run, after) = self.reader.split_run(rest);
            let (run, accepted) = budget.accept(run);
            if !run.is_empty() {
                match self.reader.token {
                    Token::Data { .. } => self.data.extend_from_slice(run),
                    Token::DataEnd => {
                        decode_data(&self.reader.name, &self.data, budget, sink)?;
                        self.data.clear();
                    }
                    _ => {}
                }
                self.reader.step(run, budget, sink)?;
            }
            accepted?;
            rest = after;
        }
        budget.accept(rest).1
    }
}

impl Decoder for Php {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let result = self.decode(data, budget, sink);
        self.hit = result.err();
        result
    }

    fn stopped_at(&self) -> Option<u64> {
        self.reader.stopped
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let last = self.reader.last(self.hit.is_some(), budget, sink);
        self.reader.leave(budget);
        if let Some(kind) = self.hit.or(last.err()) {
            return Outcome::Incomplete(kind);
        }
        match self.reader.malformed_at() {
            Some(offset) => Outcome::Malformed { offset },
            None => Outcome::Complete,
        }
    }
}

/// The data of a class, which is an input of its own.
struct Data<'a> {
    /// The name of the class.
    name: Vec<u8>,
    all: &'a [u8],
    rest: &'a [u8],
    reader: Reader,
    /// The data of the class that is open in `reader`, until it is decoded.
    inner: Option<&'a [u8]>,
}

impl<'a> Data<'a> {
    fn new(name: &[u8], all: &'a [u8], budget: &mut Budget) -> Result<Self, LimitKind> {
        budget.work(all.len())?;
        Ok(Self {
            name: name.to_vec(),
            all,
            rest: all,
            reader: Reader::default(),
            inner: None,
        })
    }
}

/// Decodes the data of the class `name` and of all classes in it.
fn decode_data(
    name: &[u8],
    data: &[u8],
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    let mut open = vec![Data::new(name, data, budget)?];
    let result = decode_open(&mut open, budget, sink);
    for data in &open {
        data.reader.leave(budget);
    }
    result
}

fn decode_open(
    open: &mut Vec<Data<'_>>,
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    while let Some(data) = open.last_mut() {
        if data.rest.is_empty() || data.reader.stopped.is_some() {
            data.reader.last(false, budget, sink)?;
            if data.reader.malformed_at().is_some() {
                report(&data.name, data.all, ValueKind::Text, budget, sink)?;
            }
            data.reader.leave(budget);
            open.pop();
            continue;
        }
        if matches!(data.reader.token, Token::DataEnd)
            && let Some(inner) = data.inner.take()
        {
            let inner = Data::new(&data.reader.name, inner, budget)?;
            open.push(inner);
            continue;
        }
        let (run, rest) = data.reader.split_run(data.rest);
        if matches!(data.reader.token, Token::Data { .. }) {
            data.inner = Some(run);
        }
        data.reader.step(run, budget, sink)?;
        data.rest = rest;
    }
    Ok(())
}

fn report(
    path: &[u8],
    value: &[u8],
    kind: ValueKind,
    budget: &mut Budget,
    sink: &mut dyn Sink,
) -> Result<(), LimitKind> {
    budget.field()?;
    budget.output(value.len())?;
    budget.repeat(path.len())?;
    sink.field(path, value, kind);
    Ok(())
}

/// Reads one input. The data of a class is only skipped here.
#[derive(Debug, Default)]
struct Reader {
    /// The names of the open containers except the outermost one, each with a dot.
    path: Vec<u8>,
    levels: Vec<Level>,
    /// The key that waits for its value.
    key: Option<Vec<u8>>,
    /// A container has ended at the top level.
    has_ended: bool,
    token: Token,
    /// What is known of a value that has not ended yet, decoded.
    open: Vec<u8>,
    /// The class that is being read.
    name: Vec<u8>,
    /// Number of input bytes before the ones that are read next.
    offset: u64,
    malformed: Option<u64>,
    /// Where reading stopped at a byte that does not fit.
    stopped: Option<u64>,
}

/// An open container.
#[derive(Clone, Copy, Debug)]
struct Level {
    container: Container,
    expected: i64,
    seen: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Container {
    Array,
    Object,
    Class,
}

impl Container {
    /// What it adds to the path. A class has no elements.
    fn name(self) -> &'static [u8] {
        match self {
            Self::Array => b"array.",
            Self::Object => b"Object.",
            Self::Class => b"",
        }
    }
}

/// A value that is no container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Simple {
    Null,
    Integer,
    Reference,
    Boolean,
    Text,
}

impl Simple {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Null => b"Null",
            Self::Integer => b"Integer",
            Self::Reference => b"Reference",
            Self::Boolean => b"Boolean",
            Self::Text => b"String",
        }
    }

    fn kind(self, value: &[u8]) -> ValueKind {
        let is_of_number =
            |byte: &u8| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E');
        match self {
            Self::Null => ValueKind::Null,
            Self::Boolean => ValueKind::Bool,
            Self::Integer | Self::Reference
                if !value.is_empty() && value.iter().all(is_of_number) =>
            {
                ValueKind::Number
            }
            Self::Integer | Self::Reference | Self::Text => ValueKind::Text,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Type {
    Simple(Simple),
    Container(Container),
}

impl Type {
    fn of(letter: u8) -> Option<Self> {
        Some(match letter.to_ascii_lowercase() {
            b'n' => Self::Simple(Simple::Null),
            b'i' | b'd' => Self::Simple(Simple::Integer),
            b'r' => Self::Simple(Simple::Reference),
            b'b' => Self::Simple(Simple::Boolean),
            b's' => Self::Simple(Simple::Text),
            b'a' => Self::Container(Container::Array),
            b'o' => Self::Container(Container::Object),
            b'c' => Self::Container(Container::Class),
            _ => return None,
        })
    }

    fn can_be_key(self) -> bool {
        matches!(self, Self::Simple(simple) if simple != Simple::Boolean)
    }
}

/// What a string in the input is.
#[derive(Clone, Copy, Debug)]
enum Quoted {
    Text,
    ClassName(Container),
}

/// What a length or count belongs to.
#[derive(Clone, Copy, Debug)]
enum Counted {
    String(Quoted),
    /// Elements, or the bytes of the data.
    Content(Container),
}

/// The token that is read next or has begun.
#[derive(Clone, Copy, Debug, Default)]
enum Token {
    /// A value, a key or the end of a container.
    #[default]
    Start,
    /// The colon after the letter of a type.
    Colon(Type),
    /// Everything up to the next semicolon.
    Plain(Simple),
    /// The digit of a Boolean.
    Digit,
    /// The semicolon after a value.
    Semicolon(Simple),
    Length(Counted, Length),
    /// The first quote.
    Quote(Quoted, i64),
    String {
        what: Quoted,
        len: i64,
        /// Counted so far.
        units: i64,
        escape: Escape,
    },
    /// The colon after the name of a class.
    NameEnd(Container),
    /// The brace before the content.
    Brace(Container, i64),
    /// The data of a class. `left` bytes are missing.
    Data {
        left: u64,
    },
    /// The byte after the data.
    DataEnd,
    /// No byte fits.
    Nothing,
}

/// A number that is read up to its colon.
#[derive(Clone, Copy, Debug, Default)]
struct Length {
    value: i64,
    is_negative: bool,
    part: LengthPart,
}

/// The part of a length that was read last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LengthPart {
    #[default]
    Start,
    Space,
    Sign,
    Digits,
}

impl Length {
    /// `None` if `byte` does not belong to the number.
    fn next(mut self, byte: u8) -> Option<Self> {
        use LengthPart::{Digits, Sign, Space, Start};
        self.part = match (self.part, byte) {
            (Start | Space, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') => Space,
            (Start | Space, b'+' | b'-') => {
                self.is_negative = byte == b'-';
                Sign
            }
            (_, b'0'..=b'9') => {
                let digit = i64::from(byte.saturating_sub(b'0'));
                self.value = self.value.saturating_mul(10).saturating_add(digit);
                Digits
            }
            _ => return None,
        };
        Some(self)
    }

    fn end(self) -> Option<i64> {
        match self.part {
            LengthPart::Start | LengthPart::Digits if self.is_negative => {
                Some(self.value.saturating_neg())
            }
            LengthPart::Start | LengthPart::Digits => Some(self.value),
            LengthPart::Space | LengthPart::Sign => None,
        }
    }
}

/// Where a string stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Escape {
    Outside,
    /// After a backslash.
    Backslash,
    /// After `\x`.
    X,
    /// After `\x0`.
    XZero,
}

impl Reader {
    /// Splits off what the next step reads: at least one byte, and more only of a text or of data.
    fn split_run<'a>(&self, data: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        let len = match self.token {
            Token::Plain(_) => data.iter().position(|&byte| byte == b';'),
            Token::String {
                escape: Escape::Outside,
                ..
            } => data.iter().position(|&byte| matches!(byte, b'"' | b'\\')),
            Token::Data { left } => usize::try_from(left).ok(),
            _ => Some(1),
        };
        len.and_then(|len| data.split_at_checked(len.max(1)))
            .unwrap_or((data, &[]))
    }

    /// Reads what `split_run` has split off, or the beginning of it.
    fn step(
        &mut self,
        run: &[u8],
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        let Some(&byte) = run.first() else {
            return Ok(());
        };
        // `None` if the byte does not fit.
        let next = match self.token {
            Token::Start => self.start(byte, budget, sink)?,
            Token::Colon(what) => (byte == b':').then_some(match what {
                Type::Simple(Simple::Boolean) => Token::Digit,
                Type::Simple(Simple::Text) => Token::length(Counted::String(Quoted::Text)),
                Type::Simple(simple) => Token::Plain(simple),
                Type::Container(Container::Array) => {
                    Token::length(Counted::Content(Container::Array))
                }
                Type::Container(class) => Token::length(Counted::String(Quoted::ClassName(class))),
            }),
            Token::Plain(simple) if byte != b';' => {
                self.open.extend_from_slice(run);
                Some(Token::Plain(simple))
            }
            Token::Plain(simple) | Token::Semicolon(simple) => {
                if byte == b';' {
                    self.simple_ended(simple, budget, sink)?;
                    Some(Token::Start)
                } else {
                    None
                }
            }
            Token::Digit => matches!(byte, b'0' | b'1').then(|| {
                self.open.push(byte);
                Token::Semicolon(Simple::Boolean)
            }),
            Token::Length(what, length) if byte == b':' => length.end().map(|len| match what {
                Counted::String(what) => Token::Quote(what, len),
                Counted::Content(container) => Token::Brace(container, len),
            }),
            Token::Length(what, length) => length.next(byte).map(|next| Token::Length(what, next)),
            Token::Quote(what, len) => (byte == b'"').then_some(Token::String {
                what,
                len,
                units: 0,
                escape: Escape::Outside,
            }),
            Token::String {
                what,
                len,
                units,
                escape: Escape::Outside,
            } if byte == b'"' => (units == len).then(|| match what {
                Quoted::Text => Token::Semicolon(Simple::Text),
                Quoted::ClassName(class) => {
                    self.name.clear();
                    self.name.append(&mut self.open);
                    Token::NameEnd(class)
                }
            }),
            Token::String {
                what,
                len,
                units,
                escape,
            } => {
                let (escape, count) = self.text(escape, byte, run);
                Some(Token::String {
                    what,
                    len,
                    units: units.saturating_add(count),
                    escape,
                })
            }
            Token::NameEnd(class) => {
                (byte == b':').then_some(Token::length(Counted::Content(class)))
            }
            Token::Brace(container, expected) => {
                if byte == b'{' {
                    Some(self.enter(container, expected, budget, sink)?)
                } else {
                    None
                }
            }
            Token::Data { left } => Some(match left.saturating_sub(bytes(run.len())) {
                0 => Token::DataEnd,
                left => Token::Data { left },
            }),
            Token::DataEnd => (byte == b'}').then(|| {
                self.close(budget);
                Token::Start
            }),
            Token::Nothing => None,
        };
        match next {
            Some(token) => {
                self.token = token;
                self.offset = self.offset.saturating_add(bytes(run.len()));
            }
            None => {
                self.does_not_fit();
                self.stopped = Some(self.offset);
            }
        }
        Ok(())
    }

    /// The input is malformed from the next byte on.
    fn does_not_fit(&mut self) {
        self.malformed.get_or_insert(self.offset);
    }

    /// Begins a value or a key, or ends a container.
    fn start(
        &mut self,
        byte: u8,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<Option<Token>, LimitKind> {
        let what = Type::of(byte);
        if self.key.is_some() {
            if !matches!(what, Some(Type::Simple(_))) {
                self.report_key(budget, sink)?;
            }
            match what {
                Some(Type::Container(_)) => self.count_element(),
                Some(Type::Simple(_)) => {}
                // A `}` ends the container, and its count is too small then.
                None => self.does_not_fit(),
            }
        } else if let Some(level) = self.levels.last() {
            let fits = if byte == b'}' {
                level.seen == level.expected
            } else {
                level.seen < level.expected
            };
            if !fits {
                self.does_not_fit();
            }
            if byte != b'}' && !what.is_some_and(Type::can_be_key) {
                return Ok(None);
            }
        } else if byte == b'}' || (self.has_ended && !what.is_none_or(Type::can_be_key)) {
            self.does_not_fit();
        }
        if byte == b'}' {
            self.close(budget);
            return Ok(Some(Token::Start));
        }
        Ok(what.map(|what| match what {
            Type::Simple(Simple::Null) => Token::Semicolon(Simple::Null),
            Type::Container(Container::Class) => {
                self.does_not_fit();
                Token::Colon(what)
            }
            _ => Token::Colon(what),
        }))
    }

    fn count_element(&mut self) {
        if let Some(level) = self.levels.last_mut() {
            level.seen = level.seen.saturating_add(1);
        }
    }

    /// Reports the key that waits for its value, with an empty value.
    fn report_key(&mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Result<(), LimitKind> {
        match self.key.take() {
            Some(key) => self.report_element(&key, b"", ValueKind::Text, budget, sink),
            None => Ok(()),
        }
    }

    fn report_element(
        &mut self,
        key: &[u8],
        value: &[u8],
        kind: ValueKind,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        let len = self.path.len();
        self.path.extend_from_slice(key);
        let result = report(&self.path, value, kind, budget, sink);
        self.path.truncate(len);
        result
    }

    /// A key, or a value that is reported now. Its text is in `open`.
    fn simple_ended(
        &mut self,
        simple: Simple,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        let mut value = mem::take(&mut self.open);
        let kind = simple.kind(&value);
        if let Some(key) = self.key.take() {
            self.count_element();
            self.report_element(&key, &value, kind, budget, sink)?;
        } else if self.levels.is_empty() {
            report(simple.name(), &value, kind, budget, sink)?;
        } else {
            self.key = Some(value);
            return Ok(());
        }
        // The memory is used again for the next value.
        value.clear();
        self.open = value;
        Ok(())
    }

    /// Adds bytes of a string. Returns where it stands then and how many units it has more.
    fn text(&mut self, escape: Escape, byte: u8, run: &[u8]) -> (Escape, i64) {
        let (start, count): (&[u8], _) = match (escape, byte) {
            (Escape::Outside, b'\\') => return (Escape::Backslash, 0),
            (Escape::Backslash, b'x') => return (Escape::X, 0),
            (Escape::X, b'0') => return (Escape::XZero, 0),
            (Escape::Backslash | Escape::XZero, b'0') => {
                self.open.push(b'@');
                return (Escape::Outside, 1);
            }
            (Escape::Outside, _) => (b"", i64::try_from(run.len()).unwrap_or(i64::MAX)),
            (Escape::Backslash, _) => (b"\\", 2),
            (Escape::X, _) => (b"\\x", 3),
            (Escape::XZero, _) => (b"\\x0", 4),
        };
        self.open.extend_from_slice(start);
        self.open.extend_from_slice(run);
        (Escape::Outside, count)
    }

    /// Opens a container at its brace. Returns what comes next.
    fn enter(
        &mut self,
        container: Container,
        expected: i64,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<Token, LimitKind> {
        if container != Container::Array {
            report(&self.name, b"", ValueKind::Text, budget, sink)?;
        }
        budget.enter()?;
        if !self.levels.is_empty() {
            self.path.extend_from_slice(container.name());
        }
        self.levels.push(Level {
            container,
            expected,
            seen: 0,
        });
        Ok(match (container, u64::try_from(expected)) {
            (Container::Array | Container::Object, _) => Token::Start,
            (Container::Class, Ok(0)) => Token::DataEnd,
            (Container::Class, Ok(left)) => Token::Data { left },
            (Container::Class, Err(_)) => Token::Nothing,
        })
    }

    /// Ends the innermost container, if there is one.
    fn close(&mut self, budget: &mut Budget) {
        let Some(level) = self.levels.pop() else {
            return;
        };
        budget.leave();
        if self.levels.is_empty() {
            self.has_ended = true;
        } else {
            let name = level.container.name();
            self.path
                .truncate(self.path.len().saturating_sub(name.len()));
        }
    }

    /// Reports what is known at the end of the input: a key without a value, and if a limit
    /// `is_cut` the input, the beginning of the last value.
    fn last(
        &mut self,
        is_cut: bool,
        budget: &mut Budget,
        sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if self.stopped.is_some() {
            return Ok(());
        }
        match self.token {
            Token::Start => self.report_key(budget, sink),
            Token::Plain(simple) | Token::Semicolon(simple)
                if is_cut && (self.key.is_some() || self.levels.is_empty()) =>
            {
                self.simple_ended(simple, budget, sink)
            }
            Token::String {
                what: Quoted::Text, ..
            } if is_cut && (self.key.is_some() || self.levels.is_empty()) => {
                self.simple_ended(Simple::Text, budget, sink)
            }
            _ => Ok(()),
        }
    }

    /// Closes the levels in the budget that are still open.
    fn leave(&self, budget: &mut Budget) {
        for _ in &self.levels {
            budget.leave();
        }
    }

    /// Where the input is malformed, if it ends here.
    fn malformed_at(&self) -> Option<u64> {
        let has_ended = self.levels.is_empty() && matches!(self.token, Token::Start);
        self.malformed
            .or_else(|| (!has_ended).then_some(self.offset))
    }
}

impl Token {
    fn length(what: Counted) -> Self {
        Self::Length(what, Length::default())
    }
}
