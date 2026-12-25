//! HTML fragments.

use std::collections::HashSet;
use std::mem;

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Reports the text of elements and the values of attributes. The rules and tables are in
/// `docs/behaviour/html.md`.
///
/// - Every path is `html`. A start tag reports its attributes, an element reports its own text when
///   it is closed.
/// - The whole input is collected and decoded by `finish`. No tree is built: only the open elements
///   are kept, and their text up to now.
/// - An error never stops the decoder. The input then counts as malformed from the first one on.
///
/// If a limit cut the input, the part before it is decoded. The last field is then the beginning of
/// the attribute value or of the text where the input was cut. The texts of the elements around it
/// are left out, since other fields can come before them. A reference, tag or character that is cut
/// is left out too.
/// If a limit is hit while decoding, nothing is reported after it.
#[derive(Debug, Default)]
pub struct Html {
    input: Vec<u8>,
    hit: Option<LimitKind>,
}

/// Input up to this length gives no field.
const SHORT_INPUT: usize = 4;

const PATH: &[u8] = b"html";

impl Html {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Decoder for Html {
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
        self.input.extend_from_slice(data);
        self.hit = accepted.err();
        accepted
    }

    /// It reads on after every error, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let mut page = Page {
            input: &self.input,
            at: 0,
            is_cut: self.hit.is_some(),
            open: Vec::new(),
            loose: Vec::new(),
            had_tag: false,
            malformed: None,
            budget,
            sink,
        };
        let result = if self.input.len() > SHORT_INPUT {
            page.decode()
        } else {
            Ok(())
        };
        page.leave_all();
        match (self.hit.or(result.err()), page.malformed) {
            (Some(kind), _) => Outcome::Incomplete(kind),
            (None, Some(at)) => Outcome::Malformed { offset: bytes(at) },
            (None, None) => Outcome::Complete,
        }
    }
}

/// An open element.
struct Element<'a> {
    name: Name<'a>,
    rank: u8,
    text: Vec<u8>,
    has_children: bool,
}

/// The name of an element or attribute. It has no case.
#[derive(Clone, Copy)]
enum Name<'a> {
    /// An element that a table here has, in lower case.
    Known(&'static str),
    Other(&'a [u8]),
}

impl<'a> Name<'a> {
    fn new(name: &'a [u8]) -> Self {
        ELEMENTS
            .iter()
            .chain(&OLD_ELEMENTS)
            .find(|known| known.as_bytes().eq_ignore_ascii_case(name))
            .map_or(Self::Other(name), |known| Self::Known(known))
    }

    fn is(self, other: Name<'_>) -> bool {
        match (self, other) {
            (Self::Known(a), Name::Known(b)) => a == b,
            (Self::Other(a), Name::Other(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    /// The name if a table has it, else an empty one, which no table has.
    fn known(self) -> &'static str {
        match self {
            Self::Known(name) => name,
            Self::Other(_) => "",
        }
    }
}

/// How a tag or a value ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// As it should.
    Closed,
    /// The tag ended with `/>`.
    Empty,
    /// At a NUL.
    Nul,
    /// At the end of the input.
    Input,
}

/// The input and what is known of it up to `at`.
struct Page<'a, 'b> {
    input: &'a [u8],
    at: usize,
    /// A limit cut the input.
    is_cut: bool,
    open: Vec<Element<'a>>,
    /// Text outside of all elements.
    loose: Vec<u8>,
    had_tag: bool,
    /// The first error.
    malformed: Option<usize>,
    budget: &'b mut Budget,
    sink: &'b mut dyn Sink,
}

impl<'a> Page<'a, '_> {
    fn rest(&self) -> &'a [u8] {
        self.input.get(self.at..).unwrap_or_default()
    }

    fn skip(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.input.len());
    }

    /// Takes the bytes up to the first one that does not belong.
    fn take_while(&mut self, belongs: impl Fn(u8) -> bool) -> &'a [u8] {
        let (part, _) = split_while(self.rest(), belongs);
        self.skip(part.len());
        part
    }

    /// Takes everything up to and with `end`. It is an error if there is no `end`.
    fn skip_past(&mut self, end: &[u8]) {
        match find(self.rest(), end) {
            Some(before) => self.skip(before.saturating_add(end.len())),
            None => {
                self.at = self.input.len();
                self.error(self.at);
            }
        }
    }

    fn error(&mut self, at: usize) {
        self.malformed = Some(self.malformed.map_or(at, |first| first.min(at)));
    }

    fn decode(&mut self) -> Result<(), LimitKind> {
        if self.is_cut {
            self.input = without_cut_character(self.input);
        }
        while !self.rest().is_empty() {
            let end = self.step()?;
            if self.is_cut && end == End::Input {
                // The input was cut in a tag. What it would have been is not known.
                return Ok(());
            }
        }
        if self.is_cut
            && let Some(innermost) = self.open.pop()
        {
            self.budget.leave();
            return self.report_element(&innermost);
        }
        while !self.open.is_empty() {
            self.close()?;
        }
        if self.loose.is_empty() {
            return Ok(());
        }
        let text = mem::take(&mut self.loose);
        self.report(&text)
    }

    /// Reads a tag, a piece of text or something that is not reported. Takes at least one byte.
    fn step(&mut self) -> Result<End, LimitKind> {
        let at = self.at;
        if let Some(Name::Known(name @ ("script" | "style"))) = self.open.last().map(|e| e.name) {
            return self.raw_text(name);
        }
        match self.rest() {
            [b'<', b'/', ..] => return self.end_tag(),
            [b'<', b'!', rest @ ..] => {
                let end = if rest.starts_with(b"--") {
                    self.skip(4);
                    &b"-->"[..]
                } else {
                    let is_doctype = rest
                        .get(..7)
                        .is_some_and(|word| word.eq_ignore_ascii_case(b"doctype"));
                    if !is_doctype {
                        self.error(at);
                    }
                    b">"
                };
                self.skip_past(end);
            }
            [b'<', b'?', ..] => self.skip_past(b">"),
            [b'<', next, ..] if next.is_ascii_alphabetic() => return self.start_tag(),
            // The beginning of a tag, or text. What it would have been is not known.
            [b'<'] if self.is_cut => self.skip(1),
            [b'<', ..] => {
                self.error(at);
                self.skip(1);
                if at > 0 {
                    self.text(b"<")?;
                }
            }
            [b'&', ..] => {
                if let Some(reference) = self.reference() {
                    self.text(reference.text(&mut [0; 4]))?;
                }
            }
            _ => {
                let piece = self.take_while(|byte| !matches!(byte, b'<' | b'&'));
                self.characters(at, piece)?;
            }
        }
        Ok(End::Closed)
    }

    /// The content of `script` and `style`, up to an end tag that begins with the same name.
    fn raw_text(&mut self, name: &str) -> Result<End, LimitKind> {
        let at = self.at;
        let rest = self.rest();
        let mut len = 0_usize;
        while let Some(before) = find(rest.get(len..).unwrap_or_default(), b"</") {
            len = len.saturating_add(before);
            let after = rest.get(len.saturating_add(2)..).unwrap_or_default();
            let is_end = after
                .get(..name.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(name.as_bytes()));
            if is_end {
                if len == 0 {
                    return self.end_tag();
                }
                self.skip(len);
                self.characters(at, rest.get(..len).unwrap_or_default())?;
                return Ok(End::Closed);
            }
            let can_be_end = name
                .get(..after.len())
                .is_some_and(|start| start.as_bytes().eq_ignore_ascii_case(after));
            if self.is_cut && can_be_end {
                self.at = self.input.len();
                self.characters(at, rest.get(..len).unwrap_or_default())?;
                return Ok(End::Closed);
            }
            if after.first().is_some_and(u8::is_ascii_alphabetic) {
                self.error(at.saturating_add(len));
            }
            len = len.saturating_add(2);
        }
        self.at = self.input.len();
        let text = rest.strip_suffix(b"<").filter(|_| self.is_cut);
        self.characters(at, text.unwrap_or(rest))?;
        Ok(End::Closed)
    }

    /// Adds a piece of text that begins at `at`.
    fn characters(&mut self, at: usize, piece: &[u8]) -> Result<(), LimitKind> {
        if let Err(error) = str::from_utf8(piece) {
            self.error(at.saturating_add(error.valid_up_to()));
        }
        let Some(control) = piece.iter().position(is_control) else {
            return self.text(piece);
        };
        self.error(at.saturating_add(control));
        let kept = piece.iter().filter(|byte| **byte == 0 || !is_control(byte));
        let kept: Vec<_> = kept.map(|&b| if b == 0 { b' ' } else { b }).collect();
        self.text(&kept)
    }

    /// Adds a decoded piece to the text of the innermost element.
    fn text(&mut self, piece: &[u8]) -> Result<(), LimitKind> {
        let piece = trim(piece);
        if piece.is_empty() {
            return Ok(());
        }
        if self.open.is_empty() && !self.had_tag {
            self.enter(Name::Known("p"))?;
        }
        let text = match self.open.last_mut() {
            Some(element) => &mut element.text,
            None => &mut self.loose,
        };
        text.extend_from_slice(piece);
        Ok(())
    }

    /// Takes the reference that begins here. There is none if a limit cut it.
    fn reference(&mut self) -> Option<Reference<'a>> {
        let rest = self.rest();
        let (reference, len) = Reference::read(rest);
        let (taken, after) = rest.split_at_checked(len).unwrap_or((rest, &[]));
        let is_open = after.is_empty() && !taken.ends_with(b";");
        // Without a digit, the `x` does not belong to the reference.
        if self.is_cut && (is_open || matches!(rest, b"&#x" | b"&#X")) {
            self.at = self.input.len();
            return None;
        }
        if reference.is_error {
            self.error(self.at);
        }
        self.skip(len);
        Some(reference)
    }

    fn enter(&mut self, name: Name<'a>) -> Result<(), LimitKind> {
        self.budget.enter()?;
        if let Some(parent) = self.open.last_mut() {
            parent.has_children = true;
        }
        self.open.push(Element {
            name,
            rank: rank(name.known()),
            text: Vec::new(),
            has_children: false,
        });
        Ok(())
    }

    /// Closes the innermost element.
    fn close(&mut self) -> Result<(), LimitKind> {
        let Some(element) = self.open.pop() else {
            return Ok(());
        };
        self.budget.leave();
        self.report_element(&element)
    }

    fn leave_all(&mut self) {
        while self.open.pop().is_some() {
            self.budget.leave();
        }
    }

    fn report_element(&mut self, element: &Element<'_>) -> Result<(), LimitKind> {
        if element.has_children && element.text.is_empty() {
            return Ok(());
        }
        self.report(&element.text)
    }

    fn report(&mut self, value: &[u8]) -> Result<(), LimitKind> {
        self.budget.field()?;
        self.budget.output(value.len())?;
        self.budget.repeat(PATH.len())?;
        self.sink.field(PATH, value, ValueKind::Text);
        Ok(())
    }

    fn name(&mut self) -> &'a [u8] {
        if self.rest().first().copied().is_some_and(is_name_start) {
            self.take_while(is_name_byte)
        } else {
            &[]
        }
    }

    fn start_tag(&mut self) -> Result<End, LimitKind> {
        let at = self.at;
        self.skip(1);
        let name = Name::new(self.name());
        if self.is_cut && self.rest().is_empty() {
            return Ok(End::Input);
        }
        if !ELEMENTS.contains(&name.known()) {
            self.error(at);
        }
        while let Some(innermost) = self.open.last()
            && is_closed_by(innermost.name.known(), name.known())
        {
            self.close()?;
        }
        self.had_tag = true;
        let is_repeated = matches!(name.known(), "html" | "body")
            && self.open.iter().any(|element| element.name.is(name));
        if is_repeated {
            self.error(at);
        }
        let end = self.attributes(!is_repeated)?;
        if is_repeated || (self.is_cut && end == End::Input) {
            return Ok(end);
        }
        self.enter(name)?;
        if end != End::Closed || EMPTY.contains(&name.known()) {
            self.close()?;
        }
        Ok(end)
    }

    /// Reads the attributes and the end of a start tag.
    fn attributes(&mut self, reports: bool) -> Result<End, LimitKind> {
        let mut names = HashSet::new();
        loop {
            self.take_while(is_blank);
            let at = self.at;
            match self.rest() {
                [] => {
                    self.error(at);
                    return Ok(End::Input);
                }
                [0, ..] => {
                    self.error(at);
                    return Ok(End::Nul);
                }
                [b'>', ..] => {
                    self.skip(1);
                    return Ok(End::Closed);
                }
                [b'/', b'>', ..] => {
                    self.skip(2);
                    return Ok(End::Empty);
                }
                _ => {}
            }
            let name = self.name();
            if name.is_empty() {
                self.error(at);
                self.skip_to_attribute();
                continue;
            }
            self.take_while(is_blank);
            let mut value = Vec::new();
            let mut end = End::Closed;
            if self.rest().starts_with(b"=") {
                self.skip(1);
                self.take_while(is_blank);
                end = self.value(&mut value);
            } else if self.is_cut && self.rest().is_empty() {
                // The name can go on.
                return Ok(End::Input);
            }
            if !names.insert(name.to_ascii_lowercase()) {
                self.error(at);
            } else if reports {
                self.report(&value)?;
            }
            if end != End::Closed {
                return Ok(end);
            }
        }
    }

    /// Skips bytes that begin no attribute.
    fn skip_to_attribute(&mut self) {
        while let [byte, after @ ..] = self.rest() {
            let is_empty_end = *byte == b'/' && after.starts_with(b">");
            if is_blank(*byte) || matches!(byte, 0 | b'>') || is_empty_end {
                return;
            }
            self.skip(1);
        }
    }

    /// Decodes the value of an attribute.
    fn value(&mut self, value: &mut Vec<u8>) -> End {
        let quote = match self.rest() {
            [quote @ (b'"' | b'\''), ..] => {
                self.skip(1);
                Some(*quote)
            }
            _ => None,
        };
        let is_end = |byte: u8| match quote {
            Some(quote) => byte == quote,
            None => is_blank(byte) || byte == b'>',
        };
        loop {
            let at = self.at;
            let part = self.take_while(|byte| !is_end(byte) && !matches!(byte, 0 | b'&'));
            self.push_part(at, part, value);
            match self.rest() {
                [b'&', ..] => {
                    if let Some(reference) = self.reference() {
                        value.extend_from_slice(reference.text(&mut [0; 4]));
                    }
                }
                [] => {
                    self.error(self.at);
                    return End::Input;
                }
                [0, ..] => {
                    self.error(self.at);
                    return End::Nul;
                }
                _ => {
                    if quote.is_some() {
                        self.skip(1);
                    }
                    return End::Closed;
                }
            }
        }
    }

    /// Adds a part of an attribute value. Bytes that are not valid in UTF-8 become the character
    /// with their number.
    fn push_part(&mut self, at: usize, part: &[u8], value: &mut Vec<u8>) {
        let mut at = at;
        for chunk in part.utf8_chunks() {
            value.extend_from_slice(chunk.valid().as_bytes());
            at = at.saturating_add(chunk.valid().len());
            if !chunk.invalid().is_empty() {
                self.error(at);
            }
            for &byte in chunk.invalid() {
                value.extend_from_slice(char::from(byte).encode_utf8(&mut [0; 4]).as_bytes());
            }
            at = at.saturating_add(chunk.invalid().len());
        }
    }

    fn end_tag(&mut self) -> Result<End, LimitKind> {
        let at = self.at;
        self.skip(2);
        let name = self.name();
        if name.is_empty() {
            self.error(at);
            return Ok(End::Closed);
        }
        self.had_tag = true;
        self.take_while(is_blank);
        let mut end = End::Closed;
        if !self.rest().starts_with(b">") {
            self.error(self.at);
            self.take_while(|byte| !matches!(byte, 0 | b'>'));
        }
        match self.rest() {
            [] => end = End::Input,
            [b'>', ..] => self.skip(1),
            _ => end = End::Nul,
        }
        if self.is_cut && end == End::Input {
            return Ok(end);
        }
        self.close_named(at, Name::new(name))?;
        Ok(end)
    }

    /// Closes the innermost element with this name and all elements in it.
    fn close_named(&mut self, at: usize, name: Name<'a>) -> Result<(), LimitKind> {
        let rank = rank(name.known());
        let mut inner = 0_usize;
        for element in self.open.iter().rev() {
            if element.name.is(name) {
                while inner > 0 {
                    if self
                        .open
                        .last()
                        .is_some_and(|e| NEEDS_END.contains(&e.name.known()))
                    {
                        self.error(at);
                    }
                    self.close()?;
                    inner = inner.saturating_sub(1);
                }
                return self.close();
            }
            if element.rank > rank {
                self.error(at);
                // Whether an element with this name is open only matters for `p`.
                let is_open = self.open.iter().any(|element| element.name.is(name));
                return self.not_open(name, is_open);
            }
            inner = inner.saturating_add(1);
        }
        self.error(at);
        self.not_open(name, false)
    }

    /// An end tag that closes nothing. `</p>` stands for an empty element then.
    fn not_open(&mut self, name: Name<'_>, is_open: bool) -> Result<(), LimitKind> {
        if name.known() == "p" && !is_open {
            self.report(b"")
        } else {
            Ok(())
        }
    }
}

/// What a reference stands for.
struct Reference<'a> {
    decoded: Decoded<'a>,
    is_error: bool,
}

enum Decoded<'a> {
    Char(char),
    /// It stays as it is, or is left out.
    Text(&'a [u8]),
}

impl<'a> Reference<'a> {
    /// Reads the reference at the start of `data`, which begins with `&`. Returns also its length.
    fn read(data: &'a [u8]) -> (Self, usize) {
        let (start, digits, radix) = match data {
            [b'&', b'#', b'x' | b'X', digits @ ..] => (3_usize, digits, 16),
            [b'&', b'#', digits @ ..] => (2, digits, 10),
            _ => return Self::named(data),
        };
        let (digits, after) = split_while(digits, |byte| char::from(byte).is_digit(radix));
        if digits.is_empty() {
            return Self::unchanged(data, 2, true);
        }
        let number = digits.iter().fold(0_u32, |number, &digit| {
            let digit = char::from(digit).to_digit(radix).unwrap_or(0);
            number.saturating_mul(radix).saturating_add(digit)
        });
        let char = char::from_u32(number).filter(|char| is_character(*char));
        let is_ended = after.starts_with(b";");
        let reference = Self {
            decoded: char.map_or(Decoded::Text(&[]), Decoded::Char),
            is_error: char.is_none() || !is_ended,
        };
        let len = start.saturating_add(digits.len());
        (reference, len.saturating_add(usize::from(is_ended)))
    }

    fn named(data: &'a [u8]) -> (Self, usize) {
        let len = reference_name(data.get(1..).unwrap_or_default());
        if len == 0 {
            return Self::unchanged(data, 1, true);
        }
        let len = len.saturating_add(1);
        let (name, after) = data.split_at_checked(len).unwrap_or((data, &[]));
        let name = name.get(1..).unwrap_or_default();
        let is_ended = after.starts_with(b";");
        let known = ENTITIES.binary_search_by(|(known, _)| known.as_bytes().cmp(name));
        match known.ok().and_then(|at| ENTITIES.get(at)) {
            Some((_, char)) if is_ended => {
                let reference = Self {
                    decoded: Decoded::Char(*char),
                    is_error: false,
                };
                (reference, len.saturating_add(1))
            }
            _ => Self::unchanged(data, len, !is_ended || str::from_utf8(name).is_err()),
        }
    }

    fn unchanged(data: &'a [u8], len: usize, is_error: bool) -> (Self, usize) {
        let decoded = Decoded::Text(data.get(..len).unwrap_or(data));
        (Self { decoded, is_error }, len)
    }

    fn text<'b>(&'b self, buffer: &'b mut [u8; 4]) -> &'b [u8] {
        match self.decoded {
            Decoded::Char(char) => char.encode_utf8(buffer).as_bytes(),
            Decoded::Text(text) => text,
        }
    }
}

/// The length of the name of a reference at the start of `data`. It is like the name of an
/// attribute, but can also have letters above 0x7F. A byte that is not valid in UTF-8 counts as the
/// character with its number.
fn reference_name(data: &[u8]) -> usize {
    let mut len = 0_usize;
    loop {
        let rest = data.get(len..).unwrap_or_default();
        let is_start = len == 0;
        let count = match rest.first() {
            Some(&byte) if byte.is_ascii() => {
                usize::from(is_name_start(byte) || (!is_start && is_name_byte(byte)))
            }
            Some(&byte) => {
                let (char, count) = first_char(rest).unwrap_or((char::from(byte), 1));
                let belongs = char.is_alphabetic() || (!is_start && char.is_numeric());
                // The signs below this one count as no letters here.
                if char >= '\u{c0}' && belongs {
                    count
                } else {
                    0
                }
            }
            None => 0,
        };
        if count == 0 {
            return len;
        }
        len = len.saturating_add(count);
    }
}

/// The character at the start and its length, if it is valid.
fn first_char(data: &[u8]) -> Option<(char, usize)> {
    let start = data.get(..4).unwrap_or(data);
    let char = start.utf8_chunks().next()?.valid().chars().next()?;
    Some((char, char.len_utf8()))
}

/// Removes the beginning of a character at the end.
fn without_cut_character(data: &[u8]) -> &[u8] {
    // Only the last three bytes can be the beginning of one.
    let from = data.len().saturating_sub(3);
    let is_first = |byte: &u8| *byte >= 0xc0;
    let last = data.get(from..).unwrap_or_default();
    let Some(at) = last.iter().rposition(is_first) else {
        return data;
    };
    match last.get(at..).map(str::from_utf8) {
        Some(Err(error)) if error.valid_up_to() == 0 && error.error_len().is_none() => {
            data.get(..from.saturating_add(at)).unwrap_or(data)
        }
        _ => data,
    }
}

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b':')
}

fn is_name_byte(byte: u8) -> bool {
    is_name_start(byte) || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
}

/// White space in a tag.
fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Control characters that text cannot have.
fn is_control(byte: &u8) -> bool {
    *byte < b' ' && !matches!(byte, b'\t' | b'\n' | b'\r')
}

/// Whether a reference with a number can stand for this character.
fn is_character(char: char) -> bool {
    match char {
        '\t' | '\n' | '\r' => true,
        '\u{fffe}' | '\u{ffff}' => false,
        _ => char >= ' ',
    }
}

fn trim(text: &[u8]) -> &[u8] {
    let belongs = |byte: &u8| !matches!(byte, b' ' | b'\t'..=b'\r');
    let Some(start) = text.iter().position(belongs) else {
        return &[];
    };
    let end = text.iter().rposition(belongs).unwrap_or(start);
    text.get(start..=end).unwrap_or_default()
}

fn find(data: &[u8], what: &[u8]) -> Option<usize> {
    data.windows(what.len()).position(|part| part == what)
}

/// Splits before the first byte that does not belong.
fn split_while(data: &[u8], belongs: impl Fn(u8) -> bool) -> (&[u8], &[u8]) {
    data.iter()
        .position(|&byte| !belongs(byte))
        .and_then(|at| data.split_at_checked(at))
        .unwrap_or((data, &[]))
}

/// An end tag closes no element with a higher rank than its own.
fn rank(name: &str) -> u8 {
    match name {
        "div" => 150,
        "td" | "th" => 160,
        "tr" => 170,
        "thead" | "tbody" | "tfoot" => 180,
        "table" => 190,
        "head" | "body" => 200,
        "html" => 220,
        _ => 100,
    }
}

/// Whether the start tag closes the open element.
#[rustfmt::skip]
fn is_closed_by(open: &str, start: &str) -> bool {
    let starts: &[&str] = match open {
        "a" => &["a", "fieldset", "table", "td", "th"],
        "address" => &["dd", "dl", "dt", "form", "li", "ul"],
        "b" | "i" => &["center", "p", "td", "th"],
        "big" | "s" | "small" | "strike" | "tt" => &["p"],
        "caption" | "col" => &["col", "colgroup", "tbody", "tfoot", "thead", "tr"],
        "colgroup" => &["colgroup", "tbody", "tfoot", "thead", "tr"],
        "dd" => &["dt"],
        "dir" | "menu" => &["dd", "dl", "dt", "form", "ul"],
        "dl" => &["form", "li"],
        "dt" => &["dd", "dl"],
        "font" => &["center", "td", "th"],
        "form" | "hr" | "ol" => &["form"],
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => &["fieldset", "form", "li", "p", "table"],
        "head" => &[
            "a", "abbr", "acronym", "address", "b", "bdo", "big", "blockquote", "body", "br",
            "center", "cite", "code", "dd", "dfn", "dir", "div", "dl", "dt", "em", "fieldset",
            "font", "form", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "iframe",
            "img", "kbd", "li", "listing", "map", "menu", "ol", "p", "pre", "q", "s", "samp",
            "small", "span", "strike", "strong", "sub", "sup", "table", "tt", "u", "ul", "var",
            "xmp",
        ],
        "legend" => &["fieldset"],
        "li" => &["li"],
        "link" | "style" | "title" => &["body", "frameset"],
        "listing" | "pre" | "xmp" => &["dd", "dl", "dt", "fieldset", "form", "li", "table", "ul"],
        "option" => &["optgroup", "option"],
        "p" => &[
            "address", "blockquote", "body", "caption", "center", "col", "colgroup", "dd", "dir",
            "div", "dl", "dt", "fieldset", "form", "frameset", "h1", "h2", "h3", "h4", "h5", "h6",
            "head", "hr", "li", "listing", "menu", "ol", "p", "pre", "table", "tbody", "td",
            "tfoot", "th", "title", "tr", "ul", "xmp",
        ],
        "script" => &["noscript"],
        "span" => &["td", "th"],
        "tbody" | "thead" => &["tbody", "tfoot"],
        "td" | "th" => &["tbody", "td", "tfoot", "th", "tr"],
        "tfoot" => &["tbody"],
        "tr" => &["tbody", "tfoot", "tr"],
        "u" => &["p", "td", "th"],
        "ul" => &["address", "form", "menu", "pre"],
        _ => &[],
    };
    starts.contains(&start)
}

/// Elements without content.
#[rustfmt::skip]
const EMPTY: [&str; 13] = [
    "area", "base", "basefont", "br", "col", "frame", "hr", "img", "input", "isindex", "link",
    "meta", "param",
];

/// It is an error if the end tag of an element around them closes them.
const NEEDS_END: [&str; 14] = [
    "b", "big", "center", "em", "font", "i", "s", "small", "strike", "strong", "sub", "sup", "tt",
    "u",
];

/// The elements of HTML 4.
#[rustfmt::skip]
const ELEMENTS: [&str; 92] = [
    "a", "abbr", "acronym", "address", "applet", "area", "b", "base", "basefont", "bdo", "big",
    "blockquote", "body", "br", "button", "caption", "center", "cite", "code", "col", "colgroup",
    "dd", "del", "dfn", "dir", "div", "dl", "dt", "em", "embed", "fieldset", "font", "form",
    "frame", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "html", "i", "iframe",
    "img", "input", "ins", "isindex", "kbd", "label", "legend", "li", "link", "map", "menu",
    "meta", "noframes", "noscript", "object", "ol", "optgroup", "option", "p", "param", "pre", "q",
    "s", "samp", "script", "select", "small", "span", "strike", "strong", "style", "sub", "sup",
    "table", "tbody", "td", "textarea", "tfoot", "th", "thead", "title", "tr", "tt", "u", "ul",
    "var",
];

/// Elements that are not in HTML 4 but close others or are closed by them.
const OLD_ELEMENTS: [&str; 2] = ["listing", "xmp"];

/// The named references of HTML 4.01 and `apos`, sorted by name.
#[rustfmt::skip]
const ENTITIES: [(&str, char); 253] = [
    ("AElig", '\u{c6}'), ("Aacute", '\u{c1}'), ("Acirc", '\u{c2}'), ("Agrave", '\u{c0}'),
    ("Alpha", '\u{391}'), ("Aring", '\u{c5}'), ("Atilde", '\u{c3}'), ("Auml", '\u{c4}'),
    ("Beta", '\u{392}'), ("Ccedil", '\u{c7}'), ("Chi", '\u{3a7}'), ("Dagger", '\u{2021}'),
    ("Delta", '\u{394}'), ("ETH", '\u{d0}'), ("Eacute", '\u{c9}'), ("Ecirc", '\u{ca}'),
    ("Egrave", '\u{c8}'), ("Epsilon", '\u{395}'), ("Eta", '\u{397}'), ("Euml", '\u{cb}'),
    ("Gamma", '\u{393}'), ("Iacute", '\u{cd}'), ("Icirc", '\u{ce}'), ("Igrave", '\u{cc}'),
    ("Iota", '\u{399}'), ("Iuml", '\u{cf}'), ("Kappa", '\u{39a}'), ("Lambda", '\u{39b}'),
    ("Mu", '\u{39c}'), ("Ntilde", '\u{d1}'), ("Nu", '\u{39d}'), ("OElig", '\u{152}'),
    ("Oacute", '\u{d3}'), ("Ocirc", '\u{d4}'), ("Ograve", '\u{d2}'), ("Omega", '\u{3a9}'),
    ("Omicron", '\u{39f}'), ("Oslash", '\u{d8}'), ("Otilde", '\u{d5}'), ("Ouml", '\u{d6}'),
    ("Phi", '\u{3a6}'), ("Pi", '\u{3a0}'), ("Prime", '\u{2033}'), ("Psi", '\u{3a8}'),
    ("Rho", '\u{3a1}'), ("Scaron", '\u{160}'), ("Sigma", '\u{3a3}'), ("THORN", '\u{de}'),
    ("Tau", '\u{3a4}'), ("Theta", '\u{398}'), ("Uacute", '\u{da}'), ("Ucirc", '\u{db}'),
    ("Ugrave", '\u{d9}'), ("Upsilon", '\u{3a5}'), ("Uuml", '\u{dc}'), ("Xi", '\u{39e}'),
    ("Yacute", '\u{dd}'), ("Yuml", '\u{178}'), ("Zeta", '\u{396}'), ("aacute", '\u{e1}'),
    ("acirc", '\u{e2}'), ("acute", '\u{b4}'), ("aelig", '\u{e6}'), ("agrave", '\u{e0}'),
    ("alefsym", '\u{2135}'), ("alpha", '\u{3b1}'), ("amp", '\u{26}'), ("and", '\u{2227}'),
    ("ang", '\u{2220}'), ("apos", '\u{27}'), ("aring", '\u{e5}'), ("asymp", '\u{2248}'),
    ("atilde", '\u{e3}'), ("auml", '\u{e4}'), ("bdquo", '\u{201e}'), ("beta", '\u{3b2}'),
    ("brvbar", '\u{a6}'), ("bull", '\u{2022}'), ("cap", '\u{2229}'), ("ccedil", '\u{e7}'),
    ("cedil", '\u{b8}'), ("cent", '\u{a2}'), ("chi", '\u{3c7}'), ("circ", '\u{2c6}'),
    ("clubs", '\u{2663}'), ("cong", '\u{2245}'), ("copy", '\u{a9}'), ("crarr", '\u{21b5}'),
    ("cup", '\u{222a}'), ("curren", '\u{a4}'), ("dArr", '\u{21d3}'), ("dagger", '\u{2020}'),
    ("darr", '\u{2193}'), ("deg", '\u{b0}'), ("delta", '\u{3b4}'), ("diams", '\u{2666}'),
    ("divide", '\u{f7}'), ("eacute", '\u{e9}'), ("ecirc", '\u{ea}'), ("egrave", '\u{e8}'),
    ("empty", '\u{2205}'), ("emsp", '\u{2003}'), ("ensp", '\u{2002}'), ("epsilon", '\u{3b5}'),
    ("equiv", '\u{2261}'), ("eta", '\u{3b7}'), ("eth", '\u{f0}'), ("euml", '\u{eb}'),
    ("euro", '\u{20ac}'), ("exist", '\u{2203}'), ("fnof", '\u{192}'), ("forall", '\u{2200}'),
    ("frac12", '\u{bd}'), ("frac14", '\u{bc}'), ("frac34", '\u{be}'), ("frasl", '\u{2044}'),
    ("gamma", '\u{3b3}'), ("ge", '\u{2265}'), ("gt", '\u{3e}'), ("hArr", '\u{21d4}'),
    ("harr", '\u{2194}'), ("hearts", '\u{2665}'), ("hellip", '\u{2026}'), ("iacute", '\u{ed}'),
    ("icirc", '\u{ee}'), ("iexcl", '\u{a1}'), ("igrave", '\u{ec}'), ("image", '\u{2111}'),
    ("infin", '\u{221e}'), ("int", '\u{222b}'), ("iota", '\u{3b9}'), ("iquest", '\u{bf}'),
    ("isin", '\u{2208}'), ("iuml", '\u{ef}'), ("kappa", '\u{3ba}'), ("lArr", '\u{21d0}'),
    ("lambda", '\u{3bb}'), ("lang", '\u{2329}'), ("laquo", '\u{ab}'), ("larr", '\u{2190}'),
    ("lceil", '\u{2308}'), ("ldquo", '\u{201c}'), ("le", '\u{2264}'), ("lfloor", '\u{230a}'),
    ("lowast", '\u{2217}'), ("loz", '\u{25ca}'), ("lrm", '\u{200e}'), ("lsaquo", '\u{2039}'),
    ("lsquo", '\u{2018}'), ("lt", '\u{3c}'), ("macr", '\u{af}'), ("mdash", '\u{2014}'),
    ("micro", '\u{b5}'), ("middot", '\u{b7}'), ("minus", '\u{2212}'), ("mu", '\u{3bc}'),
    ("nabla", '\u{2207}'), ("nbsp", '\u{a0}'), ("ndash", '\u{2013}'), ("ne", '\u{2260}'),
    ("ni", '\u{220b}'), ("not", '\u{ac}'), ("notin", '\u{2209}'), ("nsub", '\u{2284}'),
    ("ntilde", '\u{f1}'), ("nu", '\u{3bd}'), ("oacute", '\u{f3}'), ("ocirc", '\u{f4}'),
    ("oelig", '\u{153}'), ("ograve", '\u{f2}'), ("oline", '\u{203e}'), ("omega", '\u{3c9}'),
    ("omicron", '\u{3bf}'), ("oplus", '\u{2295}'), ("or", '\u{2228}'), ("ordf", '\u{aa}'),
    ("ordm", '\u{ba}'), ("oslash", '\u{f8}'), ("otilde", '\u{f5}'), ("otimes", '\u{2297}'),
    ("ouml", '\u{f6}'), ("para", '\u{b6}'), ("part", '\u{2202}'), ("permil", '\u{2030}'),
    ("perp", '\u{22a5}'), ("phi", '\u{3c6}'), ("pi", '\u{3c0}'), ("piv", '\u{3d6}'),
    ("plusmn", '\u{b1}'), ("pound", '\u{a3}'), ("prime", '\u{2032}'), ("prod", '\u{220f}'),
    ("prop", '\u{221d}'), ("psi", '\u{3c8}'), ("quot", '\u{22}'), ("rArr", '\u{21d2}'),
    ("radic", '\u{221a}'), ("rang", '\u{232a}'), ("raquo", '\u{bb}'), ("rarr", '\u{2192}'),
    ("rceil", '\u{2309}'), ("rdquo", '\u{201d}'), ("real", '\u{211c}'), ("reg", '\u{ae}'),
    ("rfloor", '\u{230b}'), ("rho", '\u{3c1}'), ("rlm", '\u{200f}'), ("rsaquo", '\u{203a}'),
    ("rsquo", '\u{2019}'), ("sbquo", '\u{201a}'), ("scaron", '\u{161}'), ("sdot", '\u{22c5}'),
    ("sect", '\u{a7}'), ("shy", '\u{ad}'), ("sigma", '\u{3c3}'), ("sigmaf", '\u{3c2}'),
    ("sim", '\u{223c}'), ("spades", '\u{2660}'), ("sub", '\u{2282}'), ("sube", '\u{2286}'),
    ("sum", '\u{2211}'), ("sup", '\u{2283}'), ("sup1", '\u{b9}'), ("sup2", '\u{b2}'),
    ("sup3", '\u{b3}'), ("supe", '\u{2287}'), ("szlig", '\u{df}'), ("tau", '\u{3c4}'),
    ("there4", '\u{2234}'), ("theta", '\u{3b8}'), ("thetasym", '\u{3d1}'), ("thinsp", '\u{2009}'),
    ("thorn", '\u{fe}'), ("tilde", '\u{2dc}'), ("times", '\u{d7}'), ("trade", '\u{2122}'),
    ("uArr", '\u{21d1}'), ("uacute", '\u{fa}'), ("uarr", '\u{2191}'), ("ucirc", '\u{fb}'),
    ("ugrave", '\u{f9}'), ("uml", '\u{a8}'), ("upsih", '\u{3d2}'), ("upsilon", '\u{3c5}'),
    ("uuml", '\u{fc}'), ("weierp", '\u{2118}'), ("xi", '\u{3be}'), ("yacute", '\u{fd}'),
    ("yen", '\u{a5}'), ("yuml", '\u{ff}'), ("zeta", '\u{3b6}'), ("zwj", '\u{200d}'),
    ("zwnj", '\u{200c}'),
];
