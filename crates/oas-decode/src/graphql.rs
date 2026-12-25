//! GraphQL documents.

use std::ops::Range;
use std::{iter, mem};

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Reports names and values. The path of a value is the last name before it. A name without a
/// value is reported with an empty one.
///
/// - Numbers, `true`, `false`, `null` and enums are reported as they are written, strings decoded.
/// - A document with a syntax error has no field. So the fields are kept, within the budget, and
///   `finish` reports them.
/// - Definitions of types are no part of the grammar.
///
/// After a limit was hit, `finish` reports the fields up to there, also the beginning of a string
/// that was cut. Of a block string this is only the part that does not depend on what follows: the
/// indentation is known at its end. If the document is malformed before the limit, there is no
/// field, and the outcome names the limit.
#[derive(Debug, Default)]
pub struct GraphQl {
    levels: Vec<Level>,
    expect: Expect,
    token: Token,
    /// The text of the token that has not ended yet. Strings are already decoded, but a block
    /// string still has its indentation.
    open: Vec<u8>,
    /// Where this token begins.
    token_start: u64,
    /// Number of input bytes before the ones that are decoded next.
    offset: u64,
    kept: Kept,
    /// Where decoding stopped at a byte that does not fit.
    malformed: Option<u64>,
    hit: Option<LimitKind>,
}

/// An open bracket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Selections,
    Variables,
    TypeList,
    Arguments(Owner),
    List,
    Object,
}

/// What has the directives. It says what may follow them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// Selections can follow.
    Field,
    /// Nothing more belongs to it.
    Spread,
    /// Selections must follow: an operation, a fragment or an inline fragment.
    Body,
}

/// What may come next. If something optional is missing, the token belongs to what follows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Expect {
    #[default]
    FirstDefinition,
    /// Another definition or the end.
    Definition,
    OperationName,
    Variables,
    FirstVariable,
    Variable,
    VariableColon,
    Type,
    /// `!` or what follows a type.
    Bang,
    TypeEnd,
    FragmentName,
    FragmentOn,
    TypeCondition,
    Directive(Owner),
    DirectiveName(Owner),
    DirectiveArguments(Owner),
    FirstSelection,
    Selection,
    /// The colon after an alias.
    AliasColon,
    FieldName,
    /// What follows `...`.
    Spread,
    FirstArgument,
    Argument,
    /// The colon before a value.
    Colon,
    Value,
    /// A value or the end of the list.
    Item,
    /// A key or the end of the object.
    Key,
}

/// A whole token for the parser. Its text is given apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Whole {
    Punctuation(u8),
    Dots,
    Name,
    Variable,
    Number,
    Text,
}

/// The token that has begun but not ended.
#[derive(Clone, Copy, Debug, Default)]
enum Token {
    #[default]
    None,
    Comment,
    /// So many bytes of the byte order mark.
    Mark(u8),
    /// So many dots.
    Dots(u8),
    Name,
    /// The text is without the `$`.
    Variable,
    Number(Number),
    /// One or two quotes, which begin a string or a block string.
    Quotes(u8),
    Text {
        /// A high surrogate that waits for its partner.
        high: Option<u16>,
        escape: Escape,
    },
    /// A backslash and quotes at the end are not in the text yet.
    Block {
        backslash: bool,
        quotes: u8,
    },
}

#[derive(Clone, Copy, Debug)]
enum Escape {
    Outside,
    Backslash,
    /// After `\u` and `digits` hexadecimal digits.
    Unicode {
        digits: u8,
        unit: u16,
    },
}

/// The part of a number that was read last.
#[derive(Clone, Copy, Debug)]
enum Number {
    Minus,
    Zero,
    Integer,
    Point,
    Fraction,
    /// After `e`. Without digits it begins a name.
    Exponent,
    ExponentSign,
    ExponentDigits,
}

enum Stop {
    Limit(LimitKind),
    /// The offset of the first byte that does not fit.
    Malformed(u64),
}

impl From<LimitKind> for Stop {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

/// The input that is left after a step.
type Step<'a> = Result<&'a [u8], Stop>;

impl GraphQl {
    pub fn new() -> Self {
        Self::default()
    }

    fn decode(&mut self, data: &[u8], budget: &mut Budget) -> Result<(), LimitKind> {
        if self.malformed.is_some() {
            return Ok(());
        }
        let mut rest = data;
        while !rest.is_empty() {
            match self.step(rest, budget) {
                Ok(left) => {
                    self.offset = self.offset_of(rest, left);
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

    /// The offset of `rest`, the end part of `data`, which is what comes next in the input.
    fn offset_of(&self, data: &[u8], rest: &[u8]) -> u64 {
        let before = bytes(data.len().saturating_sub(rest.len()));
        self.offset.saturating_add(before)
    }

    /// Decodes one token or a part of it. Each step takes at least one byte or ends a token.
    fn step<'a>(&mut self, data: &'a [u8], budget: &mut Budget) -> Step<'a> {
        let Some((&byte, after)) = data.split_first() else {
            return Ok(data);
        };
        match self.token {
            Token::None => return self.start(byte, after, budget),
            Token::Comment => {
                let (_, rest) = split_while(data, |b| !matches!(b, b'\n' | b'\r' | 0));
                if !rest.is_empty() {
                    self.token = Token::None;
                }
                return Ok(rest);
            }
            Token::Mark(count) => {
                self.token = match (count, byte) {
                    (1, 0xbb) => Token::Mark(2),
                    (2, 0xbf) => Token::None,
                    _ => return Err(Stop::Malformed(self.offset)),
                };
            }
            Token::Dots(count) => match (count, byte) {
                (1, b'.') => self.token = Token::Dots(2),
                (2, b'.') => {
                    self.token = Token::None;
                    self.parse(Whole::Dots, b"", budget)?;
                }
                _ => return Err(Stop::Malformed(self.offset)),
            },
            Token::Name | Token::Variable => {
                let (part, rest) = split_while(data, is_name_byte);
                self.open.extend_from_slice(part);
                if !rest.is_empty() {
                    self.end_token(budget)?;
                }
                return Ok(rest);
            }
            Token::Number(number) => {
                let Some(next) = number.next(byte) else {
                    self.end_token(budget)?;
                    return Ok(data);
                };
                self.open.push(byte);
                self.token = Token::Number(next);
            }
            Token::Quotes(count) => match (count, byte) {
                (1, b'"') => self.token = Token::Quotes(2),
                (1, _) => {
                    self.token = Token::Text {
                        high: None,
                        escape: Escape::Outside,
                    };
                    return Ok(data);
                }
                (_, b'"') => {
                    self.token = Token::Block {
                        backslash: false,
                        quotes: 0,
                    };
                }
                _ => {
                    self.end_token(budget)?;
                    return Ok(data);
                }
            },
            Token::Text { high, escape } => return self.text(high, escape, data, budget),
            Token::Block { backslash, quotes } => {
                return self.block(backslash, quotes, data, budget);
            }
        }
        Ok(after)
    }

    /// Begins the token whose first byte is `byte`, or skips the byte if it is ignored.
    fn start<'a>(&mut self, byte: u8, after: &'a [u8], budget: &mut Budget) -> Step<'a> {
        self.token_start = self.offset;
        self.token = match byte {
            b' ' | b'\t' | b',' | b'\r' | b'\n' => return Ok(after),
            b'#' => Token::Comment,
            0xef => Token::Mark(1),
            b'.' => Token::Dots(1),
            b'$' => Token::Variable,
            b'"' => Token::Quotes(1),
            b'!' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|' | b'}' => {
                self.parse(Whole::Punctuation(byte), b"", budget)?;
                return Ok(after);
            }
            b'-' | b'0'..=b'9' => {
                self.open.push(byte);
                Token::Number(match byte {
                    b'-' => Number::Minus,
                    b'0' => Number::Zero,
                    _ => Number::Integer,
                })
            }
            _ if is_name_byte(byte) => {
                self.open.push(byte);
                Token::Name
            }
            _ => return Err(Stop::Malformed(self.offset)),
        };
        Ok(after)
    }

    /// Ends the token before the next byte, which does not belong to it.
    fn end_token(&mut self, budget: &mut Budget) -> Result<(), Stop> {
        let whole = match self.token {
            Token::None | Token::Comment => return Ok(()),
            Token::Name => Whole::Name,
            Token::Variable if !self.open.is_empty() => Whole::Variable,
            Token::Number(Number::Exponent) => {
                let letter = self.open.pop();
                self.parse_open(Whole::Number, budget)?;
                self.open.extend(letter);
                self.token_start = self.offset.saturating_sub(1);
                // The name can go on, so it has not ended yet.
                self.token = Token::Name;
                return Ok(());
            }
            Token::Number(number) if number.can_end() => Whole::Number,
            Token::Quotes(2) => Whole::Text,
            _ => return Err(Stop::Malformed(self.offset)),
        };
        self.token = Token::None;
        self.parse_open(whole, budget)
    }

    /// Gives a token with the open text to the parser.
    fn parse_open(&mut self, whole: Whole, budget: &mut Budget) -> Result<(), Stop> {
        let mut text = mem::take(&mut self.open);
        let result = self.parse(whole, &text, budget);
        // Keeps the memory for the next token.
        text.clear();
        self.open = text;
        result
    }

    /// `data` is not empty.
    fn text<'a>(
        &mut self,
        mut high: Option<u16>,
        escape: Escape,
        data: &'a [u8],
        budget: &mut Budget,
    ) -> Step<'a> {
        let Some((&byte, after)) = data.split_first() else {
            return Ok(data);
        };
        let (escape, rest) = match escape {
            Escape::Outside => {
                let (plain, rest) = split_while(data, |b| !matches!(b, ..b' ' | b'"' | b'\\'));
                if !plain.is_empty() {
                    self.flush(high.take());
                    self.open.extend_from_slice(plain);
                }
                match rest.split_first() {
                    None => (Escape::Outside, rest),
                    Some((b'\\', rest)) => (Escape::Backslash, rest),
                    Some((b'"', rest)) => {
                        self.flush(high);
                        self.token = Token::None;
                        self.parse_open(Whole::Text, budget)?;
                        return Ok(rest);
                    }
                    Some(_) => return Err(Stop::Malformed(self.offset_of(data, rest))),
                }
            }
            Escape::Backslash => {
                let decoded = match byte {
                    b'u' => None,
                    b'"' | b'\\' | b'/' => Some(byte),
                    b'b' => Some(0x08),
                    b'f' => Some(0x0c),
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    _ => return Err(Stop::Malformed(self.offset)),
                };
                let escape = if let Some(decoded) = decoded {
                    self.flush(high.take());
                    self.open.push(decoded);
                    Escape::Outside
                } else {
                    Escape::Unicode { digits: 0, unit: 0 }
                };
                (escape, after)
            }
            Escape::Unicode { digits, unit } => {
                let digit = char::from(byte).to_digit(16);
                let Some(digit) = digit.and_then(|digit| u16::try_from(digit).ok()) else {
                    return Err(Stop::Malformed(self.offset));
                };
                let unit = (unit << 4) | digit;
                let escape = if digits < 3 {
                    Escape::Unicode {
                        digits: digits.saturating_add(1),
                        unit,
                    }
                } else {
                    high = self.unit(high, unit);
                    Escape::Outside
                };
                (escape, after)
            }
        };
        self.token = Token::Text { high, escape };
        Ok(rest)
    }

    /// Adds a UTF-16 unit to the string. Returns it instead if it is a high surrogate.
    fn unit(&mut self, high: Option<u16>, unit: u16) -> Option<u16> {
        if let (Some(high), 0xdc00..=0xdfff) = (high, unit) {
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

    /// `data` is not empty.
    fn block<'a>(
        &mut self,
        backslash: bool,
        quotes: u8,
        data: &'a [u8],
        budget: &mut Budget,
    ) -> Step<'a> {
        let Some((&byte, after)) = data.split_first() else {
            return Ok(data);
        };
        let (backslash, quotes, rest) = match (byte, backslash, quotes) {
            (b'"', false, 2..) => {
                self.token = Token::None;
                self.open = without_indentation(&self.open, false);
                self.parse_open(Whole::Text, budget)?;
                return Ok(after);
            }
            (b'"', true, 2..) => {
                self.open.extend_from_slice(b"\"\"\"");
                (false, 0, after)
            }
            (b'"', ..) => (backslash, quotes.saturating_add(1), after),
            _ => {
                // The backslash and the quotes before this byte are only text.
                if backslash {
                    self.open.push(b'\\');
                }
                self.open.extend(iter::repeat_n(b'"', quotes.into()));
                if byte == b'\\' {
                    (true, 0, after)
                } else {
                    let (plain, rest) = split_while(data, is_plain_in_block);
                    if plain.is_empty() {
                        return Err(Stop::Malformed(self.offset));
                    }
                    self.open.extend_from_slice(plain);
                    (false, 0, rest)
                }
            }
        };
        self.token = Token::Block { backslash, quotes };
        Ok(rest)
    }

    /// Takes the next token of the document.
    fn parse(&mut self, whole: Whole, text: &[u8], budget: &mut Budget) -> Result<(), Stop> {
        use Whole::{Dots, Name, Number, Punctuation, Text, Variable};
        // Without `continue` this is one round. A round with it goes from something optional that
        // is missing to what follows it, and there are only a few of them in a row.
        loop {
            self.expect = match (self.expect, whole) {
                (Expect::FirstDefinition | Expect::Definition, Punctuation(b'{')) => {
                    self.enter(Level::Selections, budget)?
                }
                (Expect::FirstDefinition | Expect::Definition, Name) => match text {
                    b"query" | b"mutation" | b"subscription" => Expect::OperationName,
                    b"fragment" => Expect::FragmentName,
                    _ => return Err(self.does_not_fit()),
                },
                (Expect::OperationName, Name) => self.name(text, Expect::Variables, budget)?,
                (Expect::OperationName, _) => {
                    self.expect = Expect::Variables;
                    continue;
                }

                (Expect::Variables, Punctuation(b'(')) => self.enter(Level::Variables, budget)?,
                (Expect::Variables, _) => {
                    self.expect = Expect::Directive(Owner::Body);
                    continue;
                }
                (Expect::FirstVariable | Expect::Variable, Variable) => {
                    self.name(text, Expect::VariableColon, budget)?
                }
                (Expect::Variable, Punctuation(b')')) => {
                    self.leave(budget);
                    Expect::Directive(Owner::Body)
                }
                (Expect::VariableColon, Punctuation(b':')) => Expect::Type,
                (Expect::Type, Name) => self.name(text, Expect::Bang, budget)?,
                (Expect::Type, Punctuation(b'[')) => self.enter(Level::TypeList, budget)?,
                (Expect::Bang, Punctuation(b'!')) => Expect::TypeEnd,
                (Expect::Bang, _) => {
                    self.expect = Expect::TypeEnd;
                    continue;
                }
                (Expect::TypeEnd, _) if self.levels.last() == Some(&Level::TypeList) => {
                    if whole != Punctuation(b']') {
                        return Err(self.does_not_fit());
                    }
                    self.leave(budget);
                    Expect::Bang
                }
                (Expect::TypeEnd, Punctuation(b'=')) => Expect::Value,
                (Expect::TypeEnd, _) => {
                    self.expect = Expect::Variable;
                    continue;
                }

                (Expect::FragmentName, Name) if text != b"on" => {
                    self.name(text, Expect::FragmentOn, budget)?
                }
                (Expect::FragmentOn, Name) if text == b"on" => Expect::TypeCondition,
                (Expect::TypeCondition, Name) => {
                    self.name(text, Expect::Directive(Owner::Body), budget)?
                }

                (Expect::Directive(owner), Punctuation(b'@')) => Expect::DirectiveName(owner),
                (Expect::Directive(Owner::Field | Owner::Body), Punctuation(b'{')) => {
                    self.enter(Level::Selections, budget)?
                }
                (Expect::Directive(Owner::Field | Owner::Spread), _) => {
                    self.expect = Expect::Selection;
                    continue;
                }
                (Expect::DirectiveName(owner), Name) => {
                    self.name(text, Expect::DirectiveArguments(owner), budget)?
                }
                (Expect::DirectiveArguments(owner), Punctuation(b'(')) => {
                    self.enter(Level::Arguments(owner), budget)?
                }
                (Expect::DirectiveArguments(owner), _) => {
                    self.expect = Expect::Directive(owner);
                    continue;
                }

                (Expect::FirstSelection | Expect::Selection, Name) => {
                    self.name(text, Expect::AliasColon, budget)?
                }
                (Expect::FirstSelection | Expect::Selection, Dots) => Expect::Spread,
                (Expect::Selection, Punctuation(b'}')) => {
                    self.leave(budget);
                    if self.levels.is_empty() {
                        Expect::Definition
                    } else {
                        Expect::Selection
                    }
                }
                (Expect::AliasColon, Punctuation(b':')) => Expect::FieldName,
                // The arguments of a field are followed by the same as those of its directives.
                (Expect::AliasColon, _) => {
                    self.expect = Expect::DirectiveArguments(Owner::Field);
                    continue;
                }
                (Expect::FieldName, Name) => {
                    self.name(text, Expect::DirectiveArguments(Owner::Field), budget)?
                }
                (Expect::Spread, Name) if text == b"on" => Expect::TypeCondition,
                (Expect::Spread, Name) => {
                    self.name(text, Expect::Directive(Owner::Spread), budget)?
                }
                (Expect::Spread, _) => {
                    self.expect = Expect::Directive(Owner::Body);
                    continue;
                }

                (Expect::FirstArgument | Expect::Argument | Expect::Key, Name) => {
                    self.name(text, Expect::Colon, budget)?
                }
                (Expect::Argument, Punctuation(b')')) => match self.leave(budget) {
                    Some(Level::Arguments(owner)) => Expect::Directive(owner),
                    _ => return Err(self.does_not_fit()),
                },
                (Expect::Colon, Punctuation(b':')) => Expect::Value,
                (Expect::Item, Punctuation(b']')) | (Expect::Key, Punctuation(b'}')) => {
                    self.leave(budget);
                    self.after_value()
                }
                (Expect::Value | Expect::Item, _) => match whole {
                    Punctuation(b'[') => self.enter(Level::List, budget)?,
                    Punctuation(b'{') => self.enter(Level::Object, budget)?,
                    // A default value has no variables.
                    Variable if self.levels.first() != Some(&Level::Variables) => {
                        self.name(text, self.after_value(), budget)?
                    }
                    Number | Text | Name => {
                        let kind = match (whole, text) {
                            (Number, _) => ValueKind::Number,
                            (Name, b"true" | b"false") => ValueKind::Bool,
                            (Name, b"null") => ValueKind::Null,
                            _ => ValueKind::Text,
                        };
                        self.kept.value(text, kind, budget)?;
                        self.after_value()
                    }
                    _ => return Err(self.does_not_fit()),
                },
                _ => return Err(self.does_not_fit()),
            };
            return Ok(());
        }
    }

    fn does_not_fit(&self) -> Stop {
        Stop::Malformed(self.token_start)
    }

    fn name(
        &mut self,
        name: &[u8],
        next: Expect,
        budget: &mut Budget,
    ) -> Result<Expect, LimitKind> {
        self.kept.name(name, budget)?;
        Ok(next)
    }

    /// Opens a level and says what comes first in it.
    fn enter(&mut self, level: Level, budget: &mut Budget) -> Result<Expect, LimitKind> {
        budget.enter()?;
        self.levels.push(level);
        Ok(match level {
            Level::Selections => Expect::FirstSelection,
            Level::Variables => Expect::FirstVariable,
            Level::TypeList => Expect::Type,
            Level::Arguments(_) => Expect::FirstArgument,
            Level::List => Expect::Item,
            Level::Object => Expect::Key,
        })
    }

    fn leave(&mut self, budget: &mut Budget) -> Option<Level> {
        let level = self.levels.pop()?;
        budget.leave();
        Some(level)
    }

    /// What comes after a value on the current level.
    fn after_value(&self) -> Expect {
        match self.levels.last() {
            Some(Level::List) => Expect::Item,
            Some(Level::Object) => Expect::Key,
            Some(Level::Variables) => Expect::Variable,
            _ => Expect::Argument,
        }
    }

    /// Ends the last token and says whether the document can end here.
    fn end(&mut self, budget: &mut Budget) -> Result<(), Stop> {
        // An exponent without digits is two tokens.
        for _ in 0..2 {
            self.end_token(budget)?;
        }
        if self.expect == Expect::Definition {
            Ok(())
        } else {
            Err(Stop::Malformed(self.offset))
        }
    }

    /// Adds the beginning of a string that a limit cut.
    fn add_cut_text(&mut self, budget: &mut Budget) -> Result<(), LimitKind> {
        if !matches!(self.expect, Expect::Value | Expect::Item) {
            return Ok(());
        }
        let text = match self.token {
            Token::Text { .. } => mem::take(&mut self.open),
            Token::Block { .. } => without_indentation(&self.open, true),
            _ => return Ok(()),
        };
        self.kept.value(&text, ValueKind::Text, budget)
    }
}

impl Decoder for GraphQl {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        let result = self.decode(data, budget).and(accepted);
        self.hit = result.err();
        result
    }

    fn stopped_at(&self) -> Option<u64> {
        self.malformed
    }

    fn finish(mut self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        if self.malformed.is_none() {
            let end = match self.hit {
                None => self.end(budget),
                Some(_) => self.add_cut_text(budget).map_err(Stop::Limit),
            };
            match end {
                Ok(()) => {}
                Err(Stop::Limit(kind)) => self.hit = self.hit.or(Some(kind)),
                Err(Stop::Malformed(offset)) => self.malformed = Some(offset),
            }
        }
        while self.leave(budget).is_some() {}
        if self.malformed.is_none() {
            let last = self.kept.end_name(budget);
            self.hit = self.hit.or(last.err());
            self.kept.report(sink);
        }
        match (self.hit, self.malformed) {
            (Some(kind), _) => Outcome::Incomplete(kind),
            (None, Some(offset)) => Outcome::Malformed { offset },
            (None, None) => Outcome::Complete,
        }
    }
}

/// The fields up to now. They are counted when they are added.
#[derive(Debug, Default)]
struct Kept {
    /// Names and values. A name with several values is here once.
    bytes: Vec<u8>,
    fields: Vec<Field>,
    /// The last name.
    name: Range<usize>,
    /// It has no value yet.
    is_open: bool,
}

#[derive(Debug)]
struct Field {
    name: Range<usize>,
    value: Range<usize>,
    kind: ValueKind,
}

impl Kept {
    fn name(&mut self, name: &[u8], budget: &mut Budget) -> Result<(), LimitKind> {
        self.end_name(budget)?;
        self.name = self.add(name);
        self.is_open = true;
        Ok(())
    }

    /// Adds the last name with an empty value if it has none.
    fn end_name(&mut self, budget: &mut Budget) -> Result<(), LimitKind> {
        if self.is_open {
            self.value(b"", ValueKind::Text, budget)?;
        }
        Ok(())
    }

    fn value(
        &mut self,
        value: &[u8],
        kind: ValueKind,
        budget: &mut Budget,
    ) -> Result<(), LimitKind> {
        budget.field()?;
        budget.output(value.len())?;
        budget.repeat(self.name.len())?;
        let value = self.add(value);
        self.fields.push(Field {
            name: self.name.clone(),
            value,
            kind,
        });
        self.is_open = false;
        Ok(())
    }

    fn add(&mut self, text: &[u8]) -> Range<usize> {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(text);
        start..self.bytes.len()
    }

    fn report(&self, sink: &mut dyn Sink) {
        let text = |range: &Range<usize>| self.bytes.get(range.clone()).unwrap_or_default();
        for field in &self.fields {
            sink.field(text(&field.name), text(&field.value), field.kind);
        }
    }
}

impl Number {
    /// `None` if `byte` does not belong to the number.
    fn next(self, byte: u8) -> Option<Self> {
        match (self, byte) {
            (Self::Minus, b'0') => Some(Self::Zero),
            (Self::Minus | Self::Integer, b'0'..=b'9') => Some(Self::Integer),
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

/// A byte of a name after its first one.
fn is_name_byte(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

fn is_plain_in_block(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r') || !matches!(byte, ..b' ' | b'"' | b'\\')
}

/// Splits before the first byte that does not belong.
fn split_while(data: &[u8], belongs: impl Fn(u8) -> bool) -> (&[u8], &[u8]) {
    data.iter()
        .position(|&byte| !belongs(byte))
        .and_then(|at| data.split_at_checked(at))
        .unwrap_or((data, &[]))
}

/// The text of a block string without the common indentation and the blank lines around it.
///
/// If the end `is_cut`, a line that follows can have less indentation. Then only the first line is
/// sure, which keeps its own, unless there is none to remove.
fn without_indentation(text: &[u8], is_cut: bool) -> Vec<u8> {
    let indentation = lines(text)
        .skip(1)
        .filter_map(|line| line.iter().position(|&byte| !is_blank(byte)))
        .min()
        .unwrap_or(0);
    let count = if is_cut && indentation > 0 {
        1
    } else {
        usize::MAX
    };
    let mut out = Vec::with_capacity(text.len());
    // The end of the last line that is not blank.
    let mut end = 0;
    for (at, line) in lines(text).take(count).enumerate() {
        let is_blank = line.iter().all(|&byte| is_blank(byte));
        if end == 0 && is_blank {
            continue;
        }
        if end > 0 {
            out.push(b'\n');
        }
        let removed = if at == 0 { 0 } else { indentation };
        out.extend_from_slice(line.get(removed..).unwrap_or_default());
        if !is_blank {
            end = out.len();
        }
    }
    out.truncate(end);
    out
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// The lines between LF, CR and CR LF. A line break at the very end begins no further line.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = text;
    iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, after) = split_while(rest, |byte| !matches!(byte, b'\n' | b'\r'));
        rest = match after {
            [b'\r', b'\n', after @ ..] | [_, after @ ..] => after,
            [] => after,
        };
        Some(line)
    })
}
