//! Differences in XML.
//!
//! `find` and the side of C++ use one [`Reader`]. For `find` it follows no rule. For C++ it asks at
//! each place where C++ does something else whether the rule for it is listed, and then reads on
//! like C++. No change of the input can express this: after an error C++ goes on at another place,
//! and what it leaves out depends on the errors before. The fields and the error must then be
//! exactly those of C++.
//!
//! The forms of `xml-after-error`:
//!
//! - **A start tag without its end.** An attribute cannot be read, or something else is in the tag:
//!   `<b</a>`, `<a k=v>`, `<a k="v"l="w">`, `<a "x">`, `<a / >`, `<ab?cde>`. C++ reports the
//!   attributes before it and reads on directly after them, not after the next `>`. It takes the
//!   element for open when it reports fields, but not when it reads end tags. So the next end tag
//!   ends this element, and the one around it is closed for the reader. If no element is around it,
//!   C++ reads on as if the document had ended.
//! - **A number in an attribute value that is no character**, such as `&#0;`: C++ cannot read the
//!   attribute, and the start tag is without its end.
//! - **A CDATA section with a character or byte that is not allowed**: C++ stops.
//! - **A comment that ends with `--->`**: if it has only ASCII without a lone CR, C++ skips the
//!   first two of the hyphens, and the comment goes on.

use std::collections::{BTreeMap, BTreeSet};

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, CPP_EXTERNAL_ENTITY, Compared, Field};

const ATTRIBUTE_AMPERSAND: &str = "xml-attribute-ampersand";
const CDATA_END: &str = "xml-cdata-end";
const REFERENCE_KEPT: &str = "xml-reference-kept";
const TEXT_300: &str = "xml-text-300";
const LONG_PATH: &str = "xml-long-path";
const ENCODING: &str = "xml-encoding";
const HIDDEN_ERROR: &str = "xml-hidden-error";
const AFTER_ERROR: &str = "xml-after-error";

pub(crate) const IDS: &[&str] = &[
    ATTRIBUTE_AMPERSAND,
    CDATA_END,
    REFERENCE_KEPT,
    TEXT_300,
    LONG_PATH,
    ENCODING,
    HIDDEN_ERROR,
    AFTER_ERROR,
];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let no_rules = BTreeSet::new();
    let reader = read(input, &no_rules);
    Some(Found {
        is_complete: !reader.state.is_malformed,
        fields: reader.fields,
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let listed = IDS.iter().copied().filter(|id| allowed.contains(id));
    let mut rules: BTreeSet<_> = listed.collect();
    let is_cpp = |rules: &BTreeSet<&'static str>| {
        let reader = read(c.input, rules);
        let state = reader.state;
        let has_error = if rules.contains(HIDDEN_ERROR) {
            state.cpp_reports()
        } else {
            state.is_malformed
        };
        (reader.fields == c.cpp && has_error == c.cpp_error).then_some(reader.used)
    };
    let Some(used) = is_cpp(&rules) else {
        return BTreeSet::new();
    };
    // A rule that changes nothing in the result is not named.
    rules.retain(|id| used.contains(id) || *id == HIDDEN_ERROR);
    for id in rules.clone() {
        rules.remove(id);
        if is_cpp(&rules).is_none() {
            rules.insert(id);
        }
    }
    rules
}

/// C++ cuts text after so many bytes.
const CPP_TEXT_BYTES: usize = 300;
/// C++ notes only so many errors.
const CPP_NOTES: usize = 100;
/// From this length of a path on, C++ removes only what is after the last dot of it.
const CPP_PATH_BYTES: usize = 1024;

/// A character, or a byte that is not valid in UTF-8 with this added to it.
type Unit = u32;
const RAW: Unit = 0x11_0000;
/// Is added to the number of a surrogate.
const SURROGATE: Unit = 0x100_0000;
const REPLACEMENT: Unit = 0xfffd;

/// The last thing that the parser of C++ noted.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Last {
    #[default]
    Nothing,
    /// An unknown entity, or an instruction `xml`. C++ never reports it.
    Unknown,
    /// Something about a prefix. C++ reports it if there was an error or something unknown.
    Odd,
    Error,
}

#[derive(Clone, Copy, Default)]
struct State {
    is_malformed: bool,
    has_unknown: bool,
    has_odd: bool,
    has_script: bool,
    /// The parser of C++ noted an error, or something unknown that it counts as one.
    cpp_has_error: bool,
    last: Last,
    /// How often it noted something other than a warning. It notes nothing after `CPP_NOTES`.
    notes: usize,
}

impl State {
    fn cpp_reports(self) -> bool {
        self.has_script
            || match self.last {
                Last::Nothing | Last::Unknown => false,
                Last::Odd => self.cpp_has_error,
                Last::Error => true,
            }
    }

    fn note(&mut self, what: Last) {
        if self.notes < CPP_NOTES {
            self.last = what;
        }
        self.notes = self.notes.saturating_add(1);
    }

    fn error(&mut self) {
        self.is_malformed = true;
        self.cpp_has_error = true;
        self.note(Last::Error);
    }

    /// Something after the end of the document. C++ notes it only if it noted nothing before.
    fn error_after_end(&mut self) {
        self.is_malformed = true;
        if self.notes == 0 {
            self.error();
        }
    }

    /// An unknown entity. For C++ it is an error if the document `is_whole`, else a warning.
    fn unknown(&mut self, is_whole: bool) {
        self.is_malformed |= self.has_odd;
        self.has_unknown = true;
        if is_whole {
            self.cpp_has_error = true;
            self.note(Last::Unknown);
        } else {
            self.last = Last::Unknown;
        }
    }

    /// A prefix without a declaration, or a colon at a wrong place.
    fn odd(&mut self) {
        self.has_odd = true;
        self.odd_colon();
    }

    /// A colon in a name that is neither of an element nor of an attribute.
    fn odd_colon(&mut self) {
        self.is_malformed |= self.has_unknown;
        self.note(Last::Odd);
    }

    /// A warning of C++.
    fn unusual(&mut self) {
        self.is_malformed |= self.has_unknown;
        self.last = Last::Odd;
    }
}

#[derive(Default)]
struct Element {
    name: Vec<u8>,
    text: Vec<u8>,
    has_children: bool,
    /// The path around it.
    outer: Vec<u8>,
    prefixes: usize,
}

struct AttributeType {
    element: Vec<Unit>,
    name: Vec<Unit>,
    is_cdata: bool,
    default: Option<Vec<u8>>,
}

#[derive(Default)]
struct Reader<'a> {
    text: Vec<Unit>,
    at: usize,
    /// The rules that it follows, and those that it needed.
    rules: Option<&'a BTreeSet<&'static str>>,
    used: BTreeSet<&'static str>,
    state: State,
    fields: Vec<Field>,
    path: Vec<u8>,
    has_long_path: bool,
    /// It read a byte that is not valid in UTF-8.
    has_raw: bool,
    /// The names of the elements that an end tag can close.
    names: Vec<Vec<Unit>>,
    /// The elements that have no field yet. For C++ they can be others than in `names`.
    open: Vec<Element>,
    /// The prefixes with what they stand for, the innermost last.
    prefixes: Vec<(Vec<Unit>, Vec<u8>)>,
    /// The first declaration of each entity, `None` without a value.
    entities: BTreeMap<Vec<Unit>, Option<Vec<Unit>>>,
    /// The entities with `NDATA`. C++ knows no other ones.
    unparsed: BTreeSet<Vec<Unit>>,
    attributes: Vec<AttributeType>,
    /// The document has an external part or a parameter entity, and does not say that it stands
    /// alone. Then an unknown entity is no error in C++.
    may_have_more: bool,
    is_alone: bool,
}

/// `None` ends the reading.
type Step = Option<()>;

/// Reads the input, for C++ with the rules that are listed.
fn read<'a>(input: &[u8], rules: &'a BTreeSet<&'static str>) -> Reader<'a> {
    let mut reader = Reader {
        rules: Some(rules),
        ..Reader::default()
    };
    if input.len() > 4 && reader.input(input).is_some() {
        let ended = reader.document();
        if ended.is_none() {
            reader.state.error();
        }
    }
    reader
}

fn units(input: &[u8]) -> Vec<Unit> {
    let mut units = Vec::new();
    for chunk in input.utf8_chunks() {
        units.extend(chunk.valid().chars().map(u32::from));
        units.extend(chunk.invalid().iter().map(|b| Unit::from(*b) | RAW));
    }
    units
}

/// The bytes 0x80 to 0x9f in windows-1252, `?` for those without a character.
const WINDOWS: &str = "€?‚ƒ„…†‡ˆ‰Š‹Œ?Ž??‘’“”•–—˜™š›œ?žŸ";

impl Reader<'_> {
    /// Whether to follow a rule here. It counts as needed then.
    fn uses(&mut self, id: &'static str) -> bool {
        let is_listed = self.rules.is_some_and(|rules| rules.contains(id));
        if is_listed {
            self.used.insert(id);
        }
        is_listed
    }

    /// Decodes the input and reads the declaration at its start.
    fn input(&mut self, input: &[u8]) -> Step {
        let utf16 = match input {
            [0xff, 0xfe, rest @ ..] => Some((rest, false)),
            [0xfe, 0xff, rest @ ..] => Some((rest, true)),
            [b'<', 0, b'?', 0, ..] => Some((input, false)),
            [0, b'<', 0, b'?', ..] => Some((input, true)),
            _ => None,
        };
        if let Some((data, is_big)) = utf16 {
            let pairs = data.chunks(2).map(|pair| match pair {
                [a, b] if is_big => u16::from_be_bytes([*a, *b]),
                [a, b] => u16::from_le_bytes([*a, *b]),
                // Half a pair is as wrong as half a surrogate pair, but it adds nothing.
                _ => 0xd800,
            });
            let mut is_right = true;
            for char in char::decode_utf16(pairs) {
                is_right &= char.is_ok();
                self.text.push(char.map_or(REPLACEMENT, u32::from));
            }
            if data.len() % 2 == 1 {
                self.text.pop();
            }
            self.declaration();
            if !is_right {
                self.state.error();
            }
            return Some(());
        }
        if let Some(rest) = input.strip_prefix(b"\xef\xbb\xbf") {
            self.text = units(rest);
            self.declaration();
            return Some(());
        }
        self.text = units(input);
        let Some(name) = self.declaration() else {
            return Some(());
        };
        let name = name.to_ascii_lowercase();
        let read_before = self.text.iter().take(self.at);
        let bytes_before = raw(&read_before.copied().collect::<Vec<_>>()).len();
        match &*name {
            b"utf-8" => {}
            b"us-ascii" => {
                if !input.is_ascii() {
                    self.state.error();
                    if self.uses(ENCODING) {
                        return None;
                    }
                }
            }
            b"iso-8859-1" | b"windows-1252" => {
                let is_windows = &*name == b"windows-1252";
                let mut is_right = true;
                let to_unit = |byte: &u8| {
                    let high = byte.checked_sub(0x80).filter(|_| is_windows);
                    match high.and_then(|at| WINDOWS.chars().nth(at.into())) {
                        Some('?') => {
                            is_right = false;
                            REPLACEMENT
                        }
                        Some(char) => char.into(),
                        None => Unit::from(*byte),
                    }
                };
                self.text = input.iter().map(to_unit).collect();
                self.at = bytes_before;
                if !is_right {
                    self.state.error();
                }
            }
            _ => {
                self.state.error();
                if &*name == b"utf-16" && self.uses(ENCODING) {
                    return None;
                }
            }
        }
        Some(())
    }

    fn peek(&self, ahead: usize) -> Option<Unit> {
        self.text.get(self.at.checked_add(ahead)?).copied()
    }

    fn is_at(&self, text: &str) -> bool {
        let rest = self.text.get(self.at..).unwrap_or_default();
        rest.len() >= text.len() && text.bytes().zip(rest).all(|(a, b)| Unit::from(a) == *b)
    }

    fn skip(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.text.len());
    }

    fn take(&mut self, text: &str) -> bool {
        let is_there = self.is_at(text);
        if is_there {
            self.skip(text.len());
        }
        is_there
    }

    /// Like `take`, and an error if it is not there.
    fn wants(&mut self, text: &str) -> bool {
        let is_there = self.take(text);
        if !is_there {
            self.state.error();
        }
        is_there
    }

    fn blanks(&mut self) -> bool {
        let start = self.at;
        while self.take(" ") || self.take("\t") || self.take("\n") || self.take("\r") {}
        self.at > start
    }

    fn wants_blanks(&mut self) {
        if !self.blanks() {
            self.state.error();
        }
    }

    /// Takes the next unit. What is not allowed is an error.
    fn next(&mut self) -> Option<Unit> {
        let unit = self.peek(0)?;
        self.skip(1);
        if unit >= RAW {
            // C++ notes this only once.
            if !std::mem::replace(&mut self.has_raw, true) {
                self.state.error();
            }
            self.state.is_malformed = true;
        } else if !is_allowed(unit) {
            self.state.error();
        }
        Some(unit)
    }

    /// Skips a unit, but not one that is not allowed.
    fn skip_allowed(&mut self) -> Option<bool> {
        let start = self.at;
        let is_right = is_allowed(self.next()?);
        if !is_right {
            self.at = start;
        }
        Some(is_right)
    }

    fn name(&mut self) -> Option<Vec<Unit>> {
        self.peek(0).filter(|unit| starts_name(*unit))?;
        self.word()
    }

    /// Characters of names in a row.
    fn word(&mut self) -> Option<Vec<Unit>> {
        let mut name = Vec::new();
        while let Some(unit) = self.peek(0).filter(|unit| is_in_name(*unit)) {
            name.push(unit);
            self.next();
        }
        (!name.is_empty()).then_some(name)
    }

    /// A name that must be there.
    fn wants_name(&mut self) -> Option<Vec<Unit>> {
        let name = self.name();
        if name.is_none() {
            self.state.error();
        }
        name
    }

    fn quote(&mut self) -> Option<&'static str> {
        ["\"", "'"].into_iter().find(|quote| self.take(quote))
    }

    fn is_at_quote(&self) -> bool {
        self.is_at("\"") || self.is_at("'")
    }

    /// Reads the declaration and returns the encoding.
    fn declaration(&mut self) -> Option<Vec<u8>> {
        let is_there = self.is_at("<?xml") && self.peek(5).is_some_and(is_blank);
        if !is_there {
            return None;
        }
        self.skip(5);
        self.blanks();
        let (version, _) = self.declared("version");
        match version.as_deref() {
            Some(b"1.0") => {}
            Some([b'1', b'.', ..]) => self.state.unusual(),
            _ => self.state.error(),
        }
        if !self.blanks() {
            if self.take("?>") {
                return None;
            }
            self.state.error();
        }
        let (encoding, has_end) = self.declared("encoding");
        let encoding = encoding.filter(|_| has_end);
        if encoding.is_some() && !self.blanks() {
            if self.take("?>") {
                return encoding;
            }
            self.state.error();
        }
        self.blanks();
        let (alone, _) = self.declared("standalone");
        self.is_alone = alone.as_deref() == Some(b"yes");
        self.blanks();
        if !self.wants("?>") {
            self.after_bracket();
        }
        encoding
    }

    /// Reads one part of the declaration: its value, and whether it has a quote at its end.
    fn declared(&mut self, name: &str) -> (Option<Vec<u8>>, bool) {
        if !self.take(name) {
            return (None, false);
        }
        self.blanks();
        if !self.wants("=") {
            return (None, false);
        }
        self.blanks();
        let Some(quote) = self.quote() else {
            self.state.error();
            return (None, false);
        };
        let mut value = Vec::new();
        while let Some(byte) = self.peek(0).and_then(|unit| u8::try_from(unit).ok()) {
            let is_right = match (name, value.len()) {
                ("version", 0) => byte.is_ascii_digit(),
                ("version", 1) => byte == b'.',
                ("version", _) => byte.is_ascii_digit(),
                ("encoding", 0) => byte.is_ascii_alphabetic(),
                ("encoding", _) => byte.is_ascii_alphanumeric() || b"._-".contains(&byte),
                _ => {
                    value.push(byte);
                    let is_beginning = |word: &[u8]| word.starts_with(&value);
                    if is_beginning(b"yes") || is_beginning(b"no") {
                        self.skip(1);
                        continue;
                    }
                    value.pop();
                    break;
                }
            };
            if !is_right {
                break;
            }
            value.push(byte);
            self.skip(1);
        }
        if name == "standalone" && !matches!(&*value, b"yes" | b"no") {
            let count = value.len();
            self.at = self.at.saturating_sub(count);
            value.clear();
        }
        if value.is_empty() {
            self.state.error();
        }
        let has_end = self.wants(quote);
        ((!value.is_empty()).then_some(value), has_end)
    }

    fn after_bracket(&mut self) {
        while self.peek(0).is_some() && !self.is_at(">") {
            self.skip(1);
        }
        self.skip(1);
    }

    fn document(&mut self) -> Step {
        let mut has_type = false;
        loop {
            self.blanks();
            if self.is_at("<!DOCTYPE") && !has_type {
                has_type = true;
                self.document_type()?;
            } else if !self.instruction_or_comment()? {
                break;
            }
        }
        if !self.is_at("<") {
            return None;
        }
        self.start_tag()?;
        while !self.names.is_empty() {
            self.content()?;
        }
        loop {
            self.blanks();
            if self.peek(0).is_none() {
                return Some(());
            }
            if !self.instruction_or_comment()? {
                self.state.error_after_end();
                return Some(());
            }
        }
    }

    fn content(&mut self) -> Step {
        self.peek(0)?;
        if self.is_at("&") {
            let mut piece = Vec::new();
            self.reference(&mut piece, true);
            self.add_piece(&piece);
        } else if !self.is_at("<") {
            self.text();
        } else if self.take("</") {
            let name = self.name();
            if name.as_ref() != self.names.last() {
                self.state.error();
            }
            self.blanks();
            self.wants(">");
            self.names.pop();
            self.element_ends();
        } else if self.take("<![CDATA[") {
            self.cdata()?;
        } else if !self.instruction_or_comment()? {
            self.start_tag()?;
        }
        Some(())
    }

    /// Reads one of them. `Some(false)` if none is here.
    fn instruction_or_comment(&mut self) -> Option<bool> {
        if self.take("<!--") {
            let mut is_simple = true;
            loop {
                let is_ascii = |unit: Unit| unit < 0x80;
                let is_lone_cr = self.is_at("\r") && !self.is_at("\r\n");
                is_simple &= self.peek(0).is_some_and(is_ascii) && !is_lone_cr;
                if self.take("-->") {
                    return Some(true);
                }
                if self.is_at("--") {
                    self.state.error();
                    if is_simple && self.is_at("--->") && self.uses(AFTER_ERROR) {
                        self.skip(2);
                        continue;
                    }
                }
                if !self.skip_allowed()? {
                    return Some(true);
                }
            }
        }
        if !self.take("<?") {
            return Some(false);
        }
        let Some(name) = self.wants_name() else {
            return Some(true);
        };
        let name = raw(&name);
        if name.eq_ignore_ascii_case(b"xml") {
            self.state.unknown(true);
        } else if name.to_ascii_lowercase().starts_with(b"xml")
            && !matches!(&*name, b"xml-stylesheet" | b"xml-model")
        {
            // C++ notes it like the name `xml`, but not as an error.
            self.state.last = Last::Unknown;
        }
        if name.contains(&b':') {
            self.state.odd_colon();
        }
        if self.take("?>") {
            return Some(true);
        }
        self.wants_blanks();
        while !self.take("?>") {
            if !self.skip_allowed()? {
                break;
            }
        }
        Some(true)
    }

    fn cdata(&mut self) -> Step {
        let mut piece = Vec::new();
        while !self.take("]]>") {
            let unit = self.next()?;
            if (unit >= RAW || !is_allowed(unit)) && self.uses(AFTER_ERROR) {
                return None;
            }
            if is_allowed(unit) {
                piece.push(unit);
            }
        }
        self.add_piece(&piece);
        Some(())
    }

    fn text(&mut self) {
        let mut piece = Vec::new();
        let mut is_after_line_end = false;
        while let Some(unit) = self.peek(0) {
            let next = self.peek(1);
            if is_char(unit, b'<') || is_char(unit, b'&') {
                break;
            }
            let is_line_end = is_after_line_end && piece == [Unit::from(b'\n')];
            if is_char(unit, b'\r') && next == Some(b'\n'.into()) && !is_line_end {
                self.add_piece(&piece);
                piece.clear();
                self.skip(1);
                is_after_line_end = true;
                continue;
            }
            if is_char(unit, b'\r') || unit >= 0x80 {
                self.add_piece(&piece);
                return self.unbroken_text();
            }
            if !is_allowed(unit) {
                self.next();
                break;
            }
            if self.is_at("]]>") {
                self.state.error();
                if self.uses(CDATA_END) {
                    // C++ also forgets the piece before it.
                    self.skip(1);
                    return;
                }
            }
            piece.push(unit);
            self.skip(1);
        }
        self.add_piece(&piece);
    }

    /// Text from a character that is not ASCII, or from a CR, is one piece.
    fn unbroken_text(&mut self) {
        let mut piece = Vec::new();
        while self.peek(0).is_some() && !self.is_at("<") && !self.is_at("&") {
            if self.is_at("]]>") {
                self.state.error();
            }
            if self.take("\r\n") || self.take("\r") {
                piece.push(b'\n'.into());
            } else {
                match self.next() {
                    Some(unit) if is_allowed(unit) => piece.push(unit),
                    _ => break,
                }
            }
            if text_of(&piece).len() >= CPP_TEXT_BYTES && self.uses(TEXT_300) {
                self.add_piece(&piece);
                piece.clear();
            }
        }
        self.add_piece(&piece);
    }

    fn add_piece(&mut self, piece: &[Unit]) {
        let is_space = |unit: &Unit| matches!(*unit, 9..=13 | 32);
        let start = piece.iter().take_while(|unit| is_space(unit)).count();
        let piece = piece.get(start..).unwrap_or_default();
        let end = piece.iter().rev().take_while(|unit| is_space(unit)).count();
        let end = piece.len().saturating_sub(end);
        if let Some(element) = self.open.last_mut() {
            let text = text_of(piece.get(..end).unwrap_or_default());
            element.text.extend(text);
        }
    }

    /// Reads a reference and adds what it stands for. Returns `false` for a number that is no
    /// character.
    fn reference(&mut self, out: &mut Vec<Unit>, is_in_text: bool) -> bool {
        let start = self.at;
        self.skip(1);
        if self.take("#") {
            let char = self.number();
            out.extend(char);
            return char.is_some();
        }
        let Some(name) = self.wants_name() else {
            return true;
        };
        if !self.wants(";") {
            return true;
        }
        if let Some(char) = predefined(&name) {
            let is_lost = is_in_text && self.state.cpp_has_error;
            if !is_lost || !self.uses(REFERENCE_KEPT) {
                out.push(char);
            }
            return true;
        }
        let whole = self.text.get(start..self.at).unwrap_or_default().to_vec();
        let has_value = matches!(self.entities.get(&name), Some(Some(_)));
        let is_lost = self.uses(REFERENCE_KEPT);
        // C++ does not know the value of any entity.
        if is_lost || !has_value {
            let is_whole = self.unparsed.contains(&name) || self.is_alone || !self.may_have_more;
            self.state.unknown(is_whole);
        }
        if is_lost {
            return true;
        }
        if has_value {
            self.replace(name, out);
        } else {
            out.extend(whole);
        }
        true
    }

    /// Reads a number after `&#`. `None` if it is no character.
    fn number(&mut self) -> Option<Unit> {
        let radix = if self.take("x") { 16 } else { 10 };
        let mut number = None;
        while let Some(digit) = self
            .peek(0)
            .and_then(char::from_u32)
            .and_then(|char| char.to_digit(radix))
        {
            let value = Unit::saturating_mul(number.unwrap_or(0), radix);
            number = Some(value.saturating_add(digit));
            self.skip(1);
        }
        let is_whole = self.take(";");
        match number {
            Some(number @ 0xd800..=0xdfff) if is_whole => {
                self.state.error();
                Some(number | SURROGATE)
            }
            Some(number) if is_whole && number < RAW && is_allowed(number) => Some(number),
            _ => {
                self.state.error();
                None
            }
        }
    }

    /// Adds the value of an entity with the entities in it.
    fn replace(&self, name: Vec<Unit>, out: &mut Vec<Unit>) {
        let value_of = |name: &Vec<Unit>| self.entities.get(name).cloned().flatten();
        let start = value_of(&name).unwrap_or_default();
        // A reader for each value that is not finished, with the name of its entity.
        let reader = |text| Reader {
            text,
            ..Reader::default()
        };
        let mut open = vec![(name, reader(start))];
        while let Some((_, value)) = open.last_mut() {
            let Some(unit) = value.peek(0) else {
                open.pop();
                continue;
            };
            let at = value.at;
            value.skip(1);
            if !is_char(unit, b'&') {
                out.push(unit);
                continue;
            }
            if value.take("#") {
                match value.number() {
                    Some(char) if char < RAW => out.push(char),
                    _ => {
                        out.push(unit);
                        value.at = at;
                        value.skip(1);
                    }
                }
                continue;
            }
            let name = value.name().filter(|_| value.take(";"));
            let Some(name) = name else {
                out.push(unit);
                value.at = at;
                value.skip(1);
                continue;
            };
            let whole = value.text.get(at..value.at).unwrap_or_default().to_vec();
            let is_open = open.iter().any(|(open, _)| *open == name);
            if let Some(char) = predefined(&name) {
                out.push(char);
            } else if let Some(inner) = value_of(&name).filter(|_| !is_open) {
                open.push((name, reader(inner)));
            } else {
                out.extend(whole);
            }
        }
    }

    /// Reads a value in quotes. `None` if it cannot be read.
    fn value(&mut self) -> Option<Vec<u8>> {
        let quote = self.quote()?;
        let mut value = Vec::new();
        while !self.take(quote) {
            if self.is_at("&") {
                let mut char = Vec::new();
                if !self.reference(&mut char, false) && self.uses(AFTER_ERROR) {
                    return None;
                }
                if char == [Unit::from(b'&')] && self.uses(ATTRIBUTE_AMPERSAND) {
                    char = "&#38;".bytes().map(Unit::from).collect();
                }
                value.extend(char);
            } else if self.take("\r\n") || self.take("\r") || self.take("\n") || self.take("\t") {
                value.push(b' '.into());
            } else {
                if self.is_at("<") {
                    self.state.error();
                }
                let unit = self.next()?;
                value.push(if unit < 0x20 { REPLACEMENT } else { unit });
            }
        }
        Some(text_of(&value))
    }

    fn start_tag(&mut self) -> Step {
        self.skip(1);
        let name = self.name()?;
        let (prefix, local) = split(&name);
        if raw(&local).eq_ignore_ascii_case(b"script") {
            self.state.is_malformed = true;
            self.state.has_script = true;
        }
        if let Some(parent) = self.open.last_mut() {
            parent.has_children = true;
        }
        let outer = self.path.clone();
        self.add_to_path(&raw(&local));
        self.open.push(Element {
            name: raw(&local),
            outer,
            prefixes: self.prefixes.len(),
            ..Element::default()
        });

        let mut attributes = Vec::new();
        self.blanks();
        let has_end = loop {
            if self.is_at(">") || self.is_at("/>") {
                break true;
            }
            let Some(attribute) = self.name() else {
                break false;
            };
            self.blanks();
            let mut has_value = false;
            if self.take("=") {
                self.blanks();
                if let Some(value) = self.value() {
                    has_value = true;
                    attributes.push((attribute, value));
                }
            }
            if !has_value {
                self.state.error();
            }
            let is_apart = self.blanks();
            if !is_apart && !self.is_at(">") && !self.is_at("/>") {
                break false;
            }
        };
        self.report_attributes(&name, prefix.as_ref(), attributes);
        if self.take("/>") {
            self.element_ends();
        } else if has_end {
            self.skip(1);
            self.names.push(name);
        } else {
            self.state.error();
            if !self.uses(AFTER_ERROR) {
                self.after_bracket();
                self.names.push(name);
            }
        }
        Some(())
    }

    fn report_attributes(
        &mut self,
        element: &[Unit],
        element_prefix: Option<&Vec<Unit>>,
        given: Vec<(Vec<Unit>, Vec<u8>)>,
    ) {
        let types: Vec<_> = self
            .attributes
            .iter()
            .filter(|attribute| attribute.element == element)
            .collect();
        let mut all = Vec::new();
        let mut names = BTreeSet::new();
        let mut is_twice = false;
        for (name, mut value) in given {
            if types
                .iter()
                .any(|known| known.name == name && !known.is_cdata)
            {
                value = words(&value);
            }
            is_twice |= !names.insert(name.clone());
            all.push((name, value));
        }
        for known in types {
            if let Some(value) = &known.default
                && !names.contains(&known.name)
            {
                all.push((known.name.clone(), value.clone()));
            }
        }
        for (name, value) in &all {
            self.declare_prefix(name, value);
        }
        let mut spaces = BTreeSet::new();
        for (name, value) in all {
            let (prefix, local) = split(&name);
            if raw(&name) == b"xmlns" || prefix.as_deref().map(raw).as_deref() == Some(b"xmlns") {
                continue;
            }
            self.check_prefix(prefix.as_ref(), &name);
            if let Some(space) = prefix.as_ref().and_then(|prefix| self.space(prefix)) {
                is_twice |= !spaces.insert((space, local.clone())) && names.contains(&name);
            }
            if raw(&name) == b"xml:space" && !matches!(&*value, b"default" | b"preserve") {
                self.state.unusual();
            }
            let outer = self.path.clone();
            self.add_to_path(&raw(&local));
            self.fields.push((self.path.clone(), value));
            self.shorten_path(outer);
        }
        if is_twice {
            self.state.error();
        }
        self.check_prefix(element_prefix, element);
    }

    /// What a prefix stands for.
    fn space(&self, prefix: &[Unit]) -> Option<Vec<u8>> {
        let mut known = self.prefixes.iter().rev();
        let (_, space) = known.find(|(known, _)| known == prefix)?;
        Some(space.clone())
    }

    fn check_prefix(&mut self, prefix: Option<&Vec<Unit>>, name: &[Unit]) {
        let is_right = match prefix {
            Some(prefix) => raw(prefix) == b"xml" || self.space(prefix).is_some(),
            None => !raw(name).contains(&b':'),
        };
        if !is_right {
            self.state.odd();
        }
    }

    fn declare_prefix(&mut self, name: &[Unit], value: &[u8]) {
        let (prefix, local) = split(name);
        let prefix = match prefix.as_deref().map(raw).as_deref() {
            Some(b"xmlns") => Some(raw(&local)),
            None if raw(name) == b"xmlns" => None,
            _ => return,
        };
        if value.is_empty() {
            if prefix.is_some() {
                self.state.odd();
            }
            return;
        }
        let is_xml = value == b"http://www.w3.org/XML/1998/namespace";
        let is_xmlns = value == b"http://www.w3.org/2000/xmlns/";
        match prefix.as_deref() {
            Some(b"xml") if is_xml => return,
            Some(b"xml" | b"xmlns") => self.state.error(),
            _ if is_xml || is_xmlns => self.state.error(),
            _ => self.check_uri(value),
        }
        if prefix.is_some() {
            self.prefixes.push((local, value.to_vec()));
        }
    }

    /// An invalid URI is an error, one without a scheme only unusual.
    fn check_uri(&mut self, uri: &[u8]) {
        let is_known =
            |byte: &u8| byte.is_ascii_alphanumeric() || b"%-._~:/?#[]@!$&'()*+,;=".contains(byte);
        let has_escapes = uri.split(|byte| *byte == b'%').skip(1).all(
            |after| matches!(after, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()),
        );
        let hashes = uri.iter().filter(|byte| **byte == b'#').count();
        let end = uri.iter().position(|byte| b":/?#".contains(byte));
        let (start, rest) = uri
            .split_at_checked(end.unwrap_or(uri.len()))
            .unwrap_or_default();
        let is_scheme = start.first().is_some_and(u8::is_ascii_alphabetic)
            && start
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte));
        let has_colon = rest.starts_with(b":");
        if !uri.iter().all(is_known) || !has_escapes || hashes > 1 || (has_colon && !is_scheme) {
            self.state.error();
        } else if !has_colon {
            self.state.unusual();
        }
    }

    fn add_to_path(&mut self, name: &[u8]) {
        if !self.path.is_empty() {
            self.path.push(b'.');
        }
        self.path.extend_from_slice(name);
        self.has_long_path |= self.path.len() >= CPP_PATH_BYTES;
    }

    /// Goes back to the path `outer`.
    fn shorten_path(&mut self, outer: Vec<u8>) {
        if self.has_long_path {
            let dot = self.path.iter().rposition(|byte| *byte == b'.');
            let kept = self.path.get(..dot.unwrap_or(0)).unwrap_or_default();
            if kept != outer && self.uses(LONG_PATH) {
                self.path.truncate(dot.unwrap_or(0));
                return;
            }
        }
        self.path = outer;
    }

    /// The innermost element that has no field yet ends.
    fn element_ends(&mut self) {
        let Some(element) = self.open.pop() else {
            return;
        };
        self.prefixes.truncate(element.prefixes);
        if !element.text.is_empty() || !element.has_children {
            self.fields.push((self.path.clone(), element.text));
        }
        // Once C++ has shortened a path in its own way, it goes on from there.
        let is_right = self.path.len()
            == element
                .outer
                .len()
                .saturating_add(element.name.len())
                .saturating_add(usize::from(!element.outer.is_empty()));
        if is_right {
            self.shorten_path(element.outer);
        } else {
            let dot = self.path.iter().rposition(|byte| *byte == b'.');
            self.path.truncate(dot.unwrap_or(0));
        }
    }

    fn document_type(&mut self) -> Step {
        self.skip("<!DOCTYPE".len());
        self.blanks();
        self.wants_name();
        self.blanks();
        self.may_have_more = self.external_id(false).is_some();
        self.blanks();
        if !self.is_at("[") {
            if !self.wants(">") {
                self.skip(1);
            } else if self.is_at("[") {
                // C++ reads on without an error.
                self.state.is_malformed = true;
            } else {
                return Some(());
            }
        }
        if self.take("[") {
            self.blanks();
            while !self.take("]") {
                if !self.markup_declaration()? {
                    // It ends here, and the next character is left out.
                    self.state.error();
                    self.take("<!");
                    self.skip(1);
                    return Some(());
                }
                self.blanks();
            }
            self.blanks();
            self.wants(">");
        }
        Some(())
    }

    /// `Some(false)` if none is here.
    fn markup_declaration(&mut self) -> Option<bool> {
        if self.take("%") {
            if self.wants_name().is_some() && self.wants(";") {
                self.may_have_more = true;
                self.state.last = Last::Unknown;
            }
        } else if self.take("<!ENTITY") {
            self.entity()?;
        } else if self.take("<!ATTLIST") {
            self.attribute_list();
        } else if self.take("<!ELEMENT") {
            if !self.blanks() {
                self.state.error();
            } else if self.wants_name().is_some() {
                self.wants_blanks();
                if self.is_at("(") {
                    if self.content_model().is_none() {
                        self.state.error();
                    }
                } else if !self.take("EMPTY") && !self.wants("ANY") {
                    return Some(true);
                }
                self.blanks();
                self.wants(">");
            }
        } else if self.take("<!NOTATION") {
            if !self.blanks() {
                self.state.error();
            } else if let Some(name) = self.wants_name() {
                if raw(&name).contains(&b':') {
                    self.state.odd_colon();
                }
                self.wants_blanks();
                if !self.is_at("SYSTEM") && !self.is_at("PUBLIC") {
                    self.state.error();
                }
                self.external_id(true);
                self.blanks();
                self.wants(">");
            }
        } else {
            return self.instruction_or_comment();
        }
        Some(true)
    }

    /// The system id, if there is at least its start.
    fn external_id(&mut self, is_notation: bool) -> Option<Vec<Unit>> {
        if self.take("PUBLIC") {
            self.wants_blanks();
            let (_, is_whole) = self.literal(true);
            if !is_notation {
                self.wants_blanks();
            } else if is_whole {
                self.blanks();
                if !self.is_at_quote() {
                    return None;
                }
            }
        } else if self.take("SYSTEM") {
            self.wants_blanks();
        } else {
            return None;
        }
        self.literal(false).0
    }

    /// Text in quotes, and whether it has its end.
    fn literal(&mut self, is_public: bool) -> (Option<Vec<Unit>>, bool) {
        let Some(quote) = self.quote() else {
            self.state.error();
            return (None, false);
        };
        let mut text = Vec::new();
        while !self.take(quote) {
            let belongs = |unit: Unit| {
                let byte = u8::try_from(unit).unwrap_or(0);
                if is_public {
                    byte.is_ascii_alphanumeric() || b" \r\n-'()+,./:=?;!*#@$_%".contains(&byte)
                } else {
                    is_allowed(unit)
                }
            };
            if !self.peek(0).is_some_and(belongs) {
                self.state.error();
                return (Some(text), false);
            }
            text.extend(self.next());
        }
        (Some(text), true)
    }

    fn entity(&mut self) -> Step {
        self.wants_blanks();
        let is_parameter = self.take("%");
        if is_parameter {
            self.wants_blanks();
        }
        let Some(name) = self.wants_name() else {
            return Some(());
        };
        if raw(&name).contains(&b':') {
            self.state.odd_colon();
        }
        self.wants_blanks();
        let mut value = None;
        if self.is_at_quote() {
            value = self.entity_value();
        } else {
            let id = self.external_id(false);
            if id.as_ref().is_none_or(|id| id.contains(&b'#'.into())) {
                self.state.error();
            }
            let mut has_event = id.is_some();
            if !is_parameter && !self.is_at(">") {
                self.wants_blanks();
                if self.take("NDATA") {
                    has_event = false;
                    self.unparsed.insert(name.clone());
                    self.wants_blanks();
                    self.wants_name();
                }
            }
            if has_event {
                let event = (Vec::new(), CPP_EXTERNAL_ENTITY.to_vec());
                self.fields.push(event);
            }
        }
        if !is_parameter {
            self.entities.entry(name).or_insert(value);
        }
        self.blanks();
        self.take(">").then_some(())
    }

    fn entity_value(&mut self) -> Option<Vec<Unit>> {
        let quote = self.quote()?;
        let mut value = Vec::new();
        while !self.take(quote) {
            let start = self.at;
            if self.take("&#") {
                value.extend(self.number());
            } else if self.take("&") {
                if self.wants_name().is_some() && self.wants(";") {
                    value.extend(self.text.get(start..self.at).unwrap_or_default());
                }
            } else if self.take("%") {
                value.push(b'%'.into());
                let after = self.at;
                if self.wants_name().is_some() && self.wants(";") {
                    self.may_have_more = true;
                    self.state.last = Last::Unknown;
                }
                self.at = after;
            } else if self.take("\r\n") || self.take("\r") {
                value.push(b'\n'.into());
            } else {
                value.extend(self.next().filter(|unit| is_allowed(*unit)));
                self.peek(0)?;
            }
        }
        Some(value)
    }

    /// `None` where it stops at something that does not fit.
    fn content_model(&mut self) -> Step {
        let mut separators = Vec::new();
        self.skip(1);
        self.blanks();
        if self.take("#PCDATA") {
            self.blanks();
            if self.take(")") {
                self.take("*");
                return Some(());
            }
            while self.take("|") {
                self.blanks();
                self.name()?;
                self.blanks();
            }
            return self.take(")*").then_some(());
        }
        separators.push("");
        while !separators.is_empty() {
            self.blanks();
            if self.take("(") {
                separators.push("");
                continue;
            }
            self.name()?;
            let _ = self.take("?") || self.take("*") || self.take("+");
            self.blanks();
            while !separators.is_empty() && self.take(")") {
                separators.pop();
                let _ = self.take("?") || self.take("*") || self.take("+");
                if !separators.is_empty() {
                    self.blanks();
                }
            }
            if let Some(separator) = separators.last_mut() {
                let next = [",", "|"].into_iter().find(|next| self.take(next));
                if separator.is_empty() {
                    *separator = next?;
                }
                if Some(*separator) != next {
                    self.at = self.at.saturating_sub(usize::from(next.is_some()));
                    return None;
                }
            }
        }
        Some(())
    }

    fn attribute_list(&mut self) {
        self.wants_blanks();
        let Some(element) = self.wants_name() else {
            return;
        };
        self.blanks();
        while !self.is_at(">") {
            let Some(name) = self.wants_name() else {
                return;
            };
            let known = if self.blanks() {
                self.attribute_type()
            } else {
                None
            };
            let Some(is_cdata) = known.filter(|_| self.blanks()) else {
                self.state.error();
                break;
            };
            let mut default = None;
            if !self.take("#REQUIRED") && !self.take("#IMPLIED") {
                if self.take("#FIXED") {
                    self.wants_blanks();
                }
                default = self.value();
                if default.is_none() {
                    self.state.error();
                }
            }
            if !self.blanks() && !self.is_at(">") {
                self.state.error();
                return;
            }
            let mut known = self.attributes.iter();
            if !known.any(|known| known.element == element && known.name == name) {
                self.attributes.push(AttributeType {
                    element: element.clone(),
                    name,
                    is_cdata,
                    default: default.map(|value| if is_cdata { value } else { words(&value) }),
                });
            }
        }
        self.take(">");
    }

    fn attribute_type(&mut self) -> Option<bool> {
        if self.take("CDATA") {
            return Some(true);
        }
        let names = [
            "IDREFS", "IDREF", "ID", "ENTITY", "ENTITIES", "NMTOKENS", "NMTOKEN",
        ];
        if names.iter().any(|name| self.take(name)) {
            return Some(false);
        }
        let is_notation = self.take("NOTATION");
        if is_notation {
            self.wants_blanks();
        }
        if !self.take("(") {
            return None;
        }
        loop {
            self.blanks();
            let _ = if is_notation {
                self.name()
            } else {
                self.word()
            }?;
            self.blanks();
            if !self.take("|") {
                return self.take(")").then_some(false);
            }
        }
    }
}

/// The text in UTF-8, with U+FFFD for each byte that is not valid.
fn text_of(units: &[Unit]) -> Vec<u8> {
    let mut out = Vec::new();
    for &unit in units {
        if unit >= SURROGATE {
            out.extend(raw(&[unit]));
        } else {
            let char = char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend(char.to_string().bytes());
        }
    }
    out
}

/// The text with all bytes as they were.
fn raw(units: &[Unit]) -> Vec<u8> {
    let mut out = Vec::new();
    for &unit in units {
        match char::from_u32(unit) {
            Some(char) => out.extend(char.to_string().bytes()),
            None if unit < SURROGATE => out.extend(u8::try_from(unit & 0xff)),
            // The three bytes that UTF-8 would have for it: ED, A0 to BF, 80 to BF.
            None => {
                let middle = unit.checked_shr(6).unwrap_or(0) & 0x3f;
                let bytes = [0xed, 0x80 | middle, 0x80 | (unit & 0x3f)];
                out.extend(bytes.into_iter().filter_map(|byte| u8::try_from(byte).ok()));
            }
        }
    }
    out
}

/// Joins the words with one space each.
fn words(value: &[u8]) -> Vec<u8> {
    let words = value.split(|byte| *byte == b' ');
    let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
    words.join(&b' ')
}

/// Splits a name at its colon, if it has one between two names.
fn split(name: &[Unit]) -> (Option<Vec<Unit>>, Vec<Unit>) {
    let parts: Vec<_> = name.split(|unit| is_char(*unit, b':')).collect();
    match *parts {
        [prefix, local]
            if !prefix.is_empty() && local.first().is_some_and(|unit| starts_name(*unit)) =>
        {
            (Some(prefix.to_vec()), local.to_vec())
        }
        _ => (None, name.to_vec()),
    }
}

fn predefined(name: &[Unit]) -> Option<Unit> {
    let names: [(&[u8], u8); 5] = [
        (b"lt", b'<'),
        (b"gt", b'>'),
        (b"amp", b'&'),
        (b"quot", b'"'),
        (b"apos", b'\''),
    ];
    let name = raw(name);
    let known = names.into_iter().find(|(known, _)| *known == name)?;
    Some(known.1.into())
}

fn is_char(unit: Unit, byte: u8) -> bool {
    unit == Unit::from(byte)
}

fn is_blank(unit: Unit) -> bool {
    matches!(unit, 9 | 10 | 13 | 32)
}

/// Whether XML allows the character. A byte that is not valid counts as U+FFFD.
fn is_allowed(unit: Unit) -> bool {
    is_blank(unit) || (unit >= 0x20 && !matches!(unit, 0xfffe | 0xffff))
}

fn starts_name(unit: Unit) -> bool {
    let is_letter = u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_alphabetic());
    is_letter
        || is_char(unit, b':')
        || is_char(unit, b'_')
        || matches!(unit,
            0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x2ff | 0x370..=0x37d | 0x37f..=0x1fff
            | 0x200c..=0x200d | 0x2070..=0x218f | 0x2c00..=0x2fef | 0x3001..=0xd7ff
            | 0xf900..=0xfdcf | 0xfdf0..=0xfffd | 0x10000..=0xeffff | RAW..)
}

fn is_in_name(unit: Unit) -> bool {
    starts_name(unit)
        || matches!(unit, 0x30..=0x39 | 0x2d | 0x2e | 0xb7 | 0x300..=0x36f | 0x203f..=0x2040)
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Parser, decode};

    fn is_same(input: &[u8]) {
        let args = Args::default();
        let found = find(&args, input).unwrap();
        let decoded = decode(Parser::Xml, &args, &[input]);
        let is_complete = decoded.outcome == Outcome::Complete;
        let input = input.escape_ascii();
        assert_eq!(found.fields, decoded.fields, "{input}");
        assert_eq!(found.is_complete, is_complete, "{input}");
    }

    /// Checks every row of three pieces after each start.
    fn are_same(starts: &[&[u8]], pieces: &[&[u8]], end: &[u8]) {
        for start in starts {
            for first in pieces {
                for second in pieces {
                    for third in pieces {
                        is_same(&[*start, first, second, third, end].concat());
                    }
                }
            }
        }
    }

    #[test]
    fn the_decoder_finds_the_same_in_elements() {
        let pieces: &[&[u8]] = &[
            b"<a>",
            b"</a>",
            b"<n:b k='1'",
            b" n:k=\"&amp;",
            b" xmlns:n='u:'",
            b"/>",
            b">",
            b"\"",
            b"<",
            b"&",
            b"&foo;",
            b"&#60;",
            b"&#xD800;",
            b"x",
            b" ",
            b"\r\n",
            b"\r",
            b"]]>",
            b"<![CDATA[",
            b"<!--",
            b"-->",
            b"-",
            b"<?xml",
            b"<?p:q ",
            b"?>",
            b"\xc3\xa4",
            b"\xe4",
            b"\x01",
            b"=",
            b"<script",
        ];
        are_same(&[b"", b"<a>x", b"<a>&foo;<b>", b"<a k"], pieces, b"</a>");
    }

    #[test]
    fn the_decoder_finds_the_same_after_declarations() {
        let pieces: &[&[u8]] = &[
            b"<!ENTITY ",
            b"<!ENTITY % ",
            b"e ",
            b"e",
            b"'v&e;&f;'",
            b"\"&#38;lt;%x;\"",
            b"SYSTEM ",
            b"PUBLIC ",
            b"'u'",
            b" NDATA n",
            b"<!ATTLIST ",
            b"a k ",
            b"CDATA ",
            b"NMTOKENS ",
            b"(x|y) ",
            b"#FIXED ",
            b"#IMPLIED",
            b"' 1  2 '",
            b"<!ELEMENT ",
            b"<!ELEMENT",
            b"EMPTY",
            b"(#PCDATA|b)*",
            b"(b?,(c|d)+)",
            b"<!NOTATION ",
            b"%x;",
            b">",
            b"]",
            b"\x01",
            b" ",
        ];
        let end = b">]><a k=' 3  4 '>&e;<a/></a>";
        let starts: &[&[u8]] = &[
            b"<!DOCTYPE a [",
            b"<!DOCTYPE a [<!ENTITY e 'w'>",
            b"<!DOCTYPE a [<!ATTLIST a k ",
            b"<!DOCTYPE a ",
        ];
        are_same(starts, pieces, end);
    }

    #[test]
    fn the_decoder_finds_the_same_after_an_xml_declaration() {
        let pieces: &[&[u8]] = &[
            b" version='1.0'",
            b" version='1.1'",
            b" version='2'",
            b" encoding='utf-8'",
            b" encoding='ISO-8859-1'",
            b" encoding='windows-1252'",
            b" encoding='us-ascii'",
            b" encoding='x'",
            b" standalone='yes'",
            b" standalone='n",
            b"?>",
            b">",
            b"'",
            b" ",
            b"\xe4",
        ];
        are_same(
            &[b"<?xml", b"\xef\xbb\xbf<?xml"],
            pieces,
            b"?><a>\xe4\x80\x81</a>",
        );
        for unit in [u16::to_le_bytes, u16::to_be_bytes] {
            let text = "<?xml version='1.0' encoding='utf-16'?><a>\u{e4}\u{1f600}\u{1}</b>";
            let data: Vec<u8> = text.encode_utf16().flat_map(unit).collect();
            is_same(&data);
            is_same(data.get(1..).unwrap());
            is_same(data.strip_suffix(&[0]).unwrap_or(&data));
        }
    }

    #[test]
    fn a_rule_that_is_not_listed_explains_nothing() {
        let input = b"<a>]]>&foo;</a>";
        let args = Args::default();
        let all = [CDATA_END, HIDDEN_ERROR, REFERENCE_KEPT];
        let explained = |ids: &[&'static str], cpp_error| {
            let ids = ids.iter().map(|id| (*id, Consent::NotNeeded));
            let compared = Compared {
                parser: Parser::Xml,
                input,
                chunks: &[input.to_vec()],
                args: &args,
                cpp: &[(b"a".to_vec(), b"]>".to_vec())],
                cpp_error,
                ours: &decode(Parser::Xml, &args, &[input]),
            };
            explain(&compared, &Allowed(ids.collect()))
        };
        assert_eq!(explained(&all, false), BTreeSet::from(all));
        assert_eq!(explained(IDS, false), BTreeSet::from(all));
        assert_eq!(explained(IDS, true), BTreeSet::new());
        for id in all {
            let others: Vec<_> = all.into_iter().filter(|other| *other != id).collect();
            assert_eq!(explained(&others, false), BTreeSet::new(), "{id}");
        }
    }
}
