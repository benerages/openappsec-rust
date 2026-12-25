//! XML.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use crate::limits::bytes;
use crate::{Budget, Decoder, LimitKind, Outcome, Sink, ValueKind};

/// Reports text and attributes. The path holds the names of the elements around them.
///
/// - The input is collected and decoded at the end. Input of 4 bytes or less has no field.
/// - Each attribute is a field, and each element with its text at its end. An element that has
///   others in it but no text is no field. Prefixes are not part of a path.
/// - Text is trimmed piece by piece, see `docs/behaviour/xml.md`.
/// - An entity that the document declares is replaced by its value, without recursion. Nothing
///   is loaded: an entity with a system id is an event for the sink.
/// - After an error, reading goes on where this is possible. The input is then malformed.
///
/// If a limit cuts the input off, the part before it is decoded. The outcome names the limit, also
/// if the input is malformed.
#[derive(Debug, Default)]
pub struct Xml {
    data: Vec<u8>,
    hit: Option<LimitKind>,
}

impl Xml {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Decoder for Xml {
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
        self.data.extend_from_slice(data);
        self.hit = accepted.err();
        accepted
    }

    /// Decoding does not start before `finish`.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let decoded = if self.data.len() <= SHORT {
            Ok(None)
        } else {
            decode(&self.data, budget, sink)
        };
        match (self.hit, decoded) {
            (Some(kind), _) | (None, Err(kind)) => Outcome::Incomplete(kind),
            (None, Ok(Some(offset))) => Outcome::Malformed { offset },
            (None, Ok(None)) => Outcome::Complete,
        }
    }
}

/// Input up to this length is not decoded.
const SHORT: usize = 4;

/// Work for one step that repeats for a few bytes of the input, on top of its bytes. This keeps
/// the count near the time that a step takes.
const STEP_WORK: usize = 32;

/// Decodes the whole input and returns the offset of the first error.
fn decode(data: &[u8], budget: &mut Budget, sink: &mut dyn Sink) -> Result<Option<u64>, LimitKind> {
    let mut encoding = Encoding::of(data);
    let start = data.get(encoding.mark_len()..).unwrap_or_default();
    let (mut text, mut errors) = encoding.convert(start);
    let mut reader = Reader::new(&text, 0);
    let declared = reader.declaration();
    let mut at = reader.offset();
    errors.merge(reader.errors);
    // Where the first bytes say the encoding, the declaration changes nothing.
    if let (Encoding::Utf8, Some(name)) = (encoding, declared) {
        if let Some(declared) = Encoding::declared(name) {
            encoding = declared;
            at = encoding.convert(start.get(..at).unwrap_or(start)).0.len();
            let (converted, found) = encoding.convert(start);
            text = converted;
            errors.merge(found);
        } else {
            errors.add(at);
        }
    }
    let mut reader = Reader::new(&text, at);
    reader.errors = errors;
    let mut run = Run {
        reader,
        path: Vec::new(),
        levels: Vec::new(),
        spaces: HashMap::new(),
        uris: HashMap::new(),
        document_type: DocumentType::default(),
        budget,
        sink,
    };
    let result = run.document();
    for _ in &run.levels {
        run.budget.leave();
    }
    match (result, run.reader.errors.first) {
        (Err(Stop::Limit(kind)), _) => Err(kind),
        (_, first) => Ok(first.map(|at| encoding.source_len(text.get(..at).unwrap_or(&text)))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Utf8,
    /// UTF-8 with a byte order mark. No declaration changes it.
    MarkedUtf8,
    /// UTF-8, where a byte from 0x80 on is an error.
    Ascii,
    Latin1,
    Windows1252,
    Utf16 {
        is_big: bool,
        is_marked: bool,
    },
}

impl Encoding {
    /// What the first bytes say.
    fn of(data: &[u8]) -> Self {
        let utf16 = |is_big, is_marked| Self::Utf16 { is_big, is_marked };
        match data {
            [0xef, 0xbb, 0xbf, ..] => Self::MarkedUtf8,
            [0xff, 0xfe, ..] => utf16(false, true),
            [0xfe, 0xff, ..] => utf16(true, true),
            [b'<', 0, b'?', 0, ..] => utf16(false, false),
            [0, b'<', 0, b'?', ..] => utf16(true, false),
            _ => Self::Utf8,
        }
    }

    /// The encoding of this name, for text with single bytes.
    fn declared(name: &[u8]) -> Option<Self> {
        [
            ("utf-8", Self::Utf8),
            ("us-ascii", Self::Ascii),
            ("iso-8859-1", Self::Latin1),
            ("windows-1252", Self::Windows1252),
        ]
        .into_iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known.as_bytes()))
        .map(|(_, encoding)| encoding)
    }

    fn mark_len(self) -> usize {
        match self {
            Self::MarkedUtf8 => 3,
            Self::Utf16 {
                is_marked: true, ..
            } => 2,
            _ => 0,
        }
    }

    /// The text in UTF-8. Bytes that are not valid in UTF-8 stay, they are found when they are
    /// read.
    fn convert(self, data: &[u8]) -> (Cow<'_, [u8]>, Errors) {
        let mut errors = Errors::default();
        let mut out = Vec::new();
        let mut add = |out: &mut Vec<u8>, char: Option<char>| {
            if char.is_none() {
                errors.add(out.len());
            }
            push_char(out, char.unwrap_or(char::REPLACEMENT_CHARACTER));
        };
        match self {
            Self::Utf8 | Self::MarkedUtf8 => return (Cow::Borrowed(data), errors),
            Self::Ascii => {
                errors.first = data.iter().position(|byte| !byte.is_ascii());
                return (Cow::Borrowed(data), errors);
            }
            Self::Latin1 => {
                for &byte in data {
                    add(&mut out, Some(char::from(byte)));
                }
            }
            Self::Windows1252 => {
                for &byte in data {
                    let high = usize::from(byte).checked_sub(0x80);
                    let char = match high.and_then(|at| WINDOWS_1252.get(at)) {
                        Some('\0') => None,
                        Some(&char) => Some(char),
                        None => Some(char::from(byte)),
                    };
                    add(&mut out, char);
                }
            }
            Self::Utf16 { is_big, .. } => {
                let (pairs, half) = data.as_chunks::<2>();
                let read = if is_big {
                    u16::from_be_bytes
                } else {
                    u16::from_le_bytes
                };
                for char in char::decode_utf16(pairs.iter().map(|pair| read(*pair))) {
                    add(&mut out, char.ok());
                }
                if !half.is_empty() {
                    errors.add(out.len());
                }
            }
        }
        (Cow::Owned(out), errors)
    }

    /// How many bytes of the input the converted text `before` was, with the byte order mark.
    fn source_len(self, before: &[u8]) -> u64 {
        // Every byte but these begins a character.
        let chars = || before.iter().filter(|byte| !matches!(byte, 0x80..=0xbf));
        let len = match self {
            Self::Utf8 | Self::MarkedUtf8 | Self::Ascii => before.len(),
            Self::Latin1 | Self::Windows1252 => chars().count(),
            Self::Utf16 { .. } => {
                let pairs = chars().filter(|byte| **byte >= 0xf0).count();
                chars().count().saturating_add(pairs).saturating_mul(2)
            }
        };
        bytes(len.saturating_add(self.mark_len()))
    }
}

/// The characters 0x80 to 0x9f. NUL stands for a byte without one.
const WINDOWS_1252: [char; 32] = [
    '\u{20ac}', '\0', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\0', '\u{17d}', '\0', '\0',
    '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{2dc}',
    '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\0', '\u{17e}', '\u{178}',
];

/// Keeps the first error and what is an error only together with something else.
#[derive(Clone, Copy, Debug, Default)]
struct Errors {
    /// Offset in the converted text.
    first: Option<usize>,
    /// There was a reference to an entity that is not declared, or a processing instruction `xml`.
    has_unknown: bool,
    /// There was a prefix without a declaration, or a name with a colon at a wrong place.
    has_odd_name: bool,
}

impl Errors {
    fn add(&mut self, at: usize) {
        self.first = Some(self.first.map_or(at, |first| first.min(at)));
    }

    fn merge(&mut self, other: Self) {
        if let Some(at) = other.first {
            self.add(at);
        }
        self.has_unknown |= other.has_unknown;
        self.has_odd_name |= other.has_odd_name;
    }

    fn unknown(&mut self, at: usize) {
        self.has_unknown = true;
        if self.has_odd_name {
            self.add(at);
        }
    }

    fn odd_name(&mut self, at: usize) {
        self.has_odd_name = true;
        self.unusual(at);
    }

    /// Something that counts only after an unknown entity.
    fn unusual(&mut self, at: usize) {
        if self.has_unknown {
            self.add(at);
        }
    }
}

enum Stop {
    Limit(LimitKind),
    /// Nothing can be read any more. The error is noted.
    End,
}

impl From<LimitKind> for Stop {
    fn from(kind: LimitKind) -> Self {
        Self::Limit(kind)
    }
}

/// A character as it is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Char {
    Valid(char),
    /// A character that XML does not allow.
    Control(char),
    /// A byte that is not valid in UTF-8.
    Invalid,
}

/// A reference after its `&`.
enum Reference<'t> {
    Char(char),
    /// Three bytes that are no character.
    Surrogate([u8; 3]),
    /// The name, and the whole reference.
    Entity(&'t [u8], &'t [u8]),
    /// It is not complete, or its number is no character.
    None,
}

/// Reads tokens.
#[derive(Clone, Copy, Debug)]
struct Reader<'t> {
    len: usize,
    rest: &'t [u8],
    errors: Errors,
}

impl<'t> Reader<'t> {
    fn new(text: &'t [u8], at: usize) -> Self {
        Self {
            len: text.len(),
            rest: text.get(at..).unwrap_or_default(),
            errors: Errors::default(),
        }
    }

    fn offset(&self) -> usize {
        self.len.saturating_sub(self.rest.len())
    }

    fn error(&mut self) {
        self.errors.add(self.offset());
    }

    /// Notes an error after which nothing can be read.
    fn end<T>(&mut self) -> Result<T, Stop> {
        self.error();
        Err(Stop::End)
    }

    fn at(&self, start: &[u8]) -> bool {
        self.rest.starts_with(start)
    }

    fn skip(&mut self, count: usize) {
        self.rest = self.rest.get(count..).unwrap_or_default();
    }

    fn take(&mut self, start: &[u8]) -> bool {
        let rest = self.rest.strip_prefix(start);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    /// Whether there was one at least.
    fn blanks(&mut self) -> bool {
        let count = self.rest.iter().take_while(|byte| is_blank(**byte)).count();
        self.skip(count);
        count > 0
    }

    /// Without a blank this is an error, but reading goes on.
    fn needs_blanks(&mut self) {
        if !self.blanks() {
            self.error();
        }
    }

    fn quote(&mut self) -> Option<u8> {
        let quote = *self.rest.first()?;
        matches!(quote, b'"' | b'\'').then(|| {
            self.skip(1);
            quote
        })
    }

    /// Reads one character and notes an error if it is not valid.
    fn char(&mut self) -> Option<Char> {
        let (char, len) = next_char(self.rest)?;
        if !matches!(char, Char::Valid(_)) {
            self.error();
        }
        self.skip(len);
        Some(char)
    }

    /// Reads a name with all its colons. Its bytes stay as they are.
    fn name(&mut self) -> Option<&'t [u8]> {
        self.word(is_name_start)
    }

    /// Reads characters of names. `is_start` says which may be the first one.
    fn word(&mut self, is_start: fn(char) -> bool) -> Option<&'t [u8]> {
        let start = self.rest;
        let mut is_first = true;
        while let Some((char, len)) = next_char(self.rest) {
            let belongs = match char {
                Char::Valid(char) if is_first => is_start(char),
                Char::Valid(char) => is_name_char(char),
                Char::Control(_) => false,
                Char::Invalid => true,
            };
            if !belongs {
                break;
            }
            if char == Char::Invalid {
                self.error();
            }
            is_first = false;
            self.skip(len);
        }
        let len = start.len().saturating_sub(self.rest.len());
        start.get(..len).filter(|name| !name.is_empty())
    }

    /// Reads a reference. After one that is not complete, what belonged to it is skipped.
    fn reference(&mut self) -> Reference<'t> {
        let start = self.rest;
        self.skip(1);
        if self.take(b"#") {
            return self.char_reference();
        }
        let Some(name) = self.name() else {
            self.error();
            return Reference::None;
        };
        if !self.take(b";") {
            self.error();
            return Reference::None;
        }
        let len = start.len().saturating_sub(self.rest.len());
        Reference::Entity(name, start.get(..len).unwrap_or_default())
    }

    fn char_reference(&mut self) -> Reference<'t> {
        let at = self.offset();
        let radix = if self.take(b"x") { 16 } else { 10 };
        let mut number = None;
        while let Some(&byte) = self.rest.first()
            && let Some(digit) = char::from(byte).to_digit(radix)
        {
            let value = number.unwrap_or(0_u32);
            number = Some(value.saturating_mul(radix).saturating_add(digit));
            self.skip(1);
        }
        let number = number.filter(|_| self.at(b";"));
        self.take(b";");
        match number.map(|number| (number, char::from_u32(number))) {
            Some((_, Some(char))) if is_allowed(char) => return Reference::Char(char),
            Some((number @ 0xd800..=0xdfff, _)) => {
                self.errors.add(at);
                return Reference::Surrogate(surrogate(number));
            }
            _ => self.errors.add(at),
        }
        Reference::None
    }

    /// Skips a character. `false` for one that XML does not allow, which stays.
    fn skip_allowed(&mut self) -> Result<bool, Stop> {
        match next_char(self.rest) {
            Some((Char::Control(_), _)) => {
                self.error();
                Ok(false)
            }
            Some(_) => {
                self.char();
                Ok(true)
            }
            None => self.end(),
        }
    }

    /// Reads a comment after its `<!--`. A control character ends it.
    fn comment(&mut self) -> Result<(), Stop> {
        loop {
            if self.at(b"--") {
                if self.take(b"-->") {
                    return Ok(());
                }
                self.error();
            }
            if !self.skip_allowed()? {
                return Ok(());
            }
        }
    }

    /// Reads a processing instruction after its `<?`. A control character ends it.
    fn instruction(&mut self) -> Result<(), Stop> {
        let at = self.offset();
        let Some(name) = self.name() else {
            self.error();
            return Ok(());
        };
        if name.eq_ignore_ascii_case(b"xml") {
            self.errors.unknown(at);
        } else if name.contains(&b':') {
            self.errors.unusual(at);
        }
        if self.take(b"?>") {
            return Ok(());
        }
        self.needs_blanks();
        loop {
            if self.take(b"?>") {
                return Ok(());
            }
            if !self.skip_allowed()? {
                return Ok(());
            }
        }
    }

    /// Reads the declaration at the start, if there is one, and returns the encoding in it.
    fn declaration(&mut self) -> Option<&'t [u8]> {
        if !matches!(self.rest, [b'<', b'?', b'x', b'm', b'l', next, ..] if is_blank(*next)) {
            return None;
        }
        self.skip(5);
        self.blanks();
        let version = self.pseudo_attribute(b"version", version_len);
        match version {
            Some(b"1.0") => {}
            Some(version) if version.starts_with(b"1.") => {}
            _ => self.error(),
        }
        if !self.blanks() {
            if self.take(b"?>") {
                return None;
            }
            self.error();
        }
        let encoding = self.pseudo_attribute(b"encoding", encoding_len);
        if encoding.is_some() && !self.blanks() {
            if self.take(b"?>") {
                return encoding;
            }
            self.error();
        }
        self.blanks();
        self.pseudo_attribute(b"standalone", |text| match text {
            [b'y', b'e', b's', ..] => 3,
            [b'n', b'o', ..] => 2,
            _ => 0,
        });
        self.blanks();
        if !self.take(b"?>") {
            self.error();
            self.after_bracket();
        }
        encoding
    }

    /// Reads `name="value"`. Notes an error if there is `name` without a value and its quotes.
    fn pseudo_attribute(&mut self, name: &[u8], len: fn(&[u8]) -> usize) -> Option<&'t [u8]> {
        if !self.take(name) {
            return None;
        }
        self.blanks();
        if !self.take(b"=") {
            self.error();
            return None;
        }
        self.blanks();
        let Some(quote) = self.quote() else {
            self.error();
            return None;
        };
        let value = self.rest.get(..len(self.rest)).unwrap_or_default();
        self.skip(value.len());
        if value.is_empty() {
            self.error();
        }
        if !self.take(&[quote]) {
            self.error();
            // C++ keeps a version without its quote, but no encoding.
            return (name == b"version" && !value.is_empty()).then_some(value);
        }
        (!value.is_empty()).then_some(value)
    }

    /// Skips everything up to the next `>` and the `>` itself.
    fn after_bracket(&mut self) {
        let before = self.rest.iter().take_while(|byte| **byte != b'>').count();
        self.skip(before.saturating_add(1));
    }

    /// Reads text in quotes. A character that does not belong ends it, and is an error.
    fn literal(&mut self, belongs: fn(Char) -> bool) -> (&'t [u8], bool) {
        let Some(quote) = self.quote() else {
            self.error();
            return (&[], false);
        };
        let start = self.rest;
        while !self.at(&[quote]) {
            let Some((char, len)) = next_char(self.rest).filter(|(char, _)| belongs(*char)) else {
                break;
            };
            if char == Char::Invalid {
                self.error();
            }
            self.skip(len);
        }
        let len = start.len().saturating_sub(self.rest.len());
        let is_whole = self.take(&[quote]);
        if !is_whole {
            self.error();
        }
        (start.get(..len).unwrap_or_default(), is_whole)
    }

    /// Reads `SYSTEM` or `PUBLIC` with what follows and returns the system id, also if its end is
    /// missing. A notation needs none after `PUBLIC`.
    fn external_id(&mut self, is_notation: bool) -> Option<&'t [u8]> {
        if self.take(b"PUBLIC") {
            self.needs_blanks();
            let (_, is_whole) = self.literal(is_public_id);
            if !is_notation {
                self.needs_blanks();
            } else if is_whole {
                self.blanks();
                if !self.at_quote() {
                    return None;
                }
            }
        } else if self.take(b"SYSTEM") {
            self.needs_blanks();
        } else {
            return None;
        }
        let has_start = self.at_quote();
        let (id, _) = self.literal(|char| !matches!(char, Char::Control(_)));
        has_start.then_some(id)
    }

    fn at_quote(&self) -> bool {
        matches!(self.rest, [b'"' | b'\'', ..])
    }

    /// Reads what an element may contain. `false` if nothing is there that says it.
    fn content_model(&mut self) -> bool {
        if !self.take(b"(") {
            let is_word = self.take(b"EMPTY") || self.take(b"ANY");
            if !is_word {
                self.error();
            }
            return is_word;
        }
        self.blanks();
        if self.take(b"#PCDATA") {
            self.mixed_content();
        } else {
            self.children();
        }
        true
    }

    /// Reads `(#PCDATA|a|b)*` after its first word.
    fn mixed_content(&mut self) {
        self.blanks();
        if self.take(b")") {
            self.take(b"*");
            return;
        }
        while self.take(b"|") {
            self.blanks();
            if self.name().is_none() {
                self.error();
                return;
            }
            self.blanks();
        }
        if !self.take(b")*") {
            self.error();
        }
    }

    /// Reads `(a?,(b|c)+)*` after its first bracket.
    fn children(&mut self) {
        // The separator in each open bracket, once it is known.
        let mut open = vec![None];
        while !open.is_empty() {
            self.blanks();
            if self.take(b"(") {
                open.push(None);
                continue;
            }
            if self.name().is_none() {
                self.error();
                return;
            }
            self.occurrence();
            loop {
                self.blanks();
                if self.take(b")") {
                    self.occurrence();
                    open.pop();
                    if open.is_empty() {
                        break;
                    }
                    continue;
                }
                let next = self.rest.first().copied();
                let is_right = matches!(next, Some(b',' | b'|'))
                    && open
                        .last_mut()
                        .is_some_and(|sep| *sep.get_or_insert(next) == next);
                if !is_right {
                    self.error();
                    return;
                }
                self.skip(1);
                break;
            }
        }
    }

    fn occurrence(&mut self) {
        if matches!(self.rest, [b'?' | b'*' | b'+', ..]) {
            self.skip(1);
        }
    }

    /// Reads the type of an attribute. `None` if there is none, else whether it is `CDATA`.
    fn attribute_type(&mut self) -> Option<bool> {
        if self.take(b"CDATA") {
            return Some(true);
        }
        // A name comes after the longer ones that begin with it.
        let names: [&[u8]; 7] = [
            b"IDREFS",
            b"IDREF",
            b"ID",
            b"ENTITY",
            b"ENTITIES",
            b"NMTOKENS",
            b"NMTOKEN",
        ];
        if names.iter().any(|name| self.take(name)) {
            return Some(false);
        }
        let is_notation = self.take(b"NOTATION");
        if is_notation {
            self.needs_blanks();
        }
        if !self.take(b"(") {
            return None;
        }
        loop {
            self.blanks();
            if is_notation {
                self.name()?;
            } else {
                self.word(is_name_char)?;
            }
            self.blanks();
            if !self.take(b"|") {
                break;
            }
        }
        self.take(b")").then_some(false)
    }
}

/// An element that is open.
struct Level<'t> {
    /// Its name with the prefix.
    name: &'t [u8],
    /// Length of the path of the element around it.
    path_len: usize,
    text: Vec<u8>,
    has_children: bool,
    /// The prefixes that it declares.
    prefixes: Vec<&'t [u8]>,
}

struct Attribute<'t> {
    /// Offset of its name.
    at: usize,
    /// Its name with the prefix.
    name: &'t [u8],
    value: Vec<u8>,
}

struct Entity {
    /// `None` if it has a system id, or no value that can be read.
    value: Option<Vec<u8>>,
    /// It is being replaced by its value.
    is_open: bool,
}

/// What the `DOCTYPE` says. The first declaration of a name counts.
#[derive(Default)]
struct DocumentType<'t> {
    /// The places of the entities in `values`.
    entities: HashMap<&'t [u8], usize>,
    values: Vec<Entity>,
    /// By the name of the element.
    elements: HashMap<&'t [u8], ElementType<'t>>,
}

#[derive(Default)]
struct ElementType<'t> {
    /// The declared attributes, `true` for `CDATA`.
    attributes: HashMap<&'t [u8], bool>,
    /// The ones that have a default value, in their order.
    defaults: Vec<(&'t [u8], Vec<u8>)>,
}

impl<'t> DocumentType<'t> {
    fn declare_entity(&mut self, name: &'t [u8], value: Option<Vec<u8>>) {
        let at = self.values.len();
        if *self.entities.entry(name).or_insert(at) == at {
            self.values.push(Entity {
                value,
                is_open: false,
            });
        }
    }

    /// The place of an entity that has a value.
    fn entity(&self, name: &[u8]) -> Option<usize> {
        let at = *self.entities.get(name)?;
        self.values.get(at)?.value.as_ref()?;
        Some(at)
    }
}

/// How a start tag ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TagEnd {
    Open,
    Empty,
}

struct Run<'t, 'a> {
    reader: Reader<'t>,
    path: Vec<u8>,
    levels: Vec<Level<'t>>,
    /// What each prefix stands for, as the number of its URI. The innermost declaration is last.
    spaces: HashMap<&'t [u8], Vec<usize>>,
    /// The URIs with their numbers.
    uris: HashMap<Vec<u8>, usize>,
    document_type: DocumentType<'t>,
    budget: &'a mut Budget,
    sink: &'a mut dyn Sink,
}

impl<'t> Run<'t, '_> {
    fn document(&mut self) -> Result<(), Stop> {
        let mut may_have_type = true;
        loop {
            self.reader.blanks();
            if self.reader.take(b"<?") {
                self.reader.instruction()?;
            } else if self.reader.take(b"<!--") {
                self.reader.comment()?;
            } else if may_have_type && self.reader.take(b"<!DOCTYPE") {
                may_have_type = false;
                self.document_type()?;
            } else if self.reader.at(b"<") {
                break;
            } else {
                return self.reader.end();
            }
        }
        self.start_tag()?;
        while !self.levels.is_empty() {
            self.content()?;
        }
        loop {
            self.reader.blanks();
            if self.reader.rest.is_empty() {
                return Ok(());
            }
            if self.reader.take(b"<?") {
                self.reader.instruction()?;
            } else if self.reader.take(b"<!--") {
                self.reader.comment()?;
            } else {
                return self.reader.end();
            }
        }
    }

    /// Reads what comes next in an element.
    fn content(&mut self) -> Result<(), Stop> {
        let reader = &mut self.reader;
        match reader.rest {
            [] => reader.end(),
            [b'<', b'/', ..] => self.end_tag(),
            [b'<', b'?', ..] => {
                reader.skip(2);
                reader.instruction()
            }
            [b'<', b'!', ..] => {
                if reader.take(b"<!--") {
                    reader.comment()
                } else if reader.take(b"<![CDATA[") {
                    self.cdata()
                } else {
                    reader.end()
                }
            }
            [b'<', ..] => self.start_tag(),
            [b'&', ..] => {
                let mut piece = Vec::new();
                self.reference(&mut piece)?;
                self.add_text(&piece);
                Ok(())
            }
            _ => self.text(),
        }
    }

    fn start_tag(&mut self) -> Result<(), Stop> {
        let at = self.reader.offset();
        self.reader.skip(1);
        let Some(name) = self.reader.name() else {
            return self.reader.end();
        };
        self.budget.enter()?;
        if let Some(parent) = self.levels.last_mut() {
            parent.has_children = true;
        }
        let path_len = self.path.len();
        self.levels.push(Level {
            name,
            path_len,
            text: Vec::new(),
            has_children: false,
            prefixes: Vec::new(),
        });
        let (prefix, local) = split_name(name);
        if local.eq_ignore_ascii_case(b"script") {
            self.reader.errors.add(at);
        }
        if path_len > 0 {
            self.path.push(b'.');
        }
        self.path.extend_from_slice(local);

        let (mut attributes, end) = self.attributes()?;
        if let Some(types) = self.document_type.elements.get(name) {
            for Attribute { name, value, .. } in &mut attributes {
                if types.attributes.get(name) == Some(&false) {
                    *value = without_extra_spaces(value);
                }
            }
        }
        self.declare_prefixes(name, &attributes)?;
        self.report_attributes(name, &attributes)?;
        self.check_prefix(prefix, name, at);
        match end {
            Some(TagEnd::Open) => {}
            Some(TagEnd::Empty) => self.close()?,
            None => {
                self.reader.error();
                self.reader.after_bracket();
            }
        }
        Ok(())
    }

    /// Reads the attributes of a start tag and its end. If one of them cannot be read, there is no
    /// end, and only the ones before it are returned.
    fn attributes(&mut self) -> Result<(Vec<Attribute<'t>>, Option<TagEnd>), LimitKind> {
        let mut attributes = Vec::new();
        self.reader.blanks();
        loop {
            if self.reader.take(b">") {
                return Ok((attributes, Some(TagEnd::Open)));
            }
            if self.reader.take(b"/>") {
                return Ok((attributes, Some(TagEnd::Empty)));
            }
            let at = self.reader.offset();
            let Some(name) = self.reader.name() else {
                return Ok((attributes, None));
            };
            self.reader.blanks();
            let mut value = None;
            if self.reader.take(b"=") {
                self.reader.blanks();
                value = self.value()?;
            }
            if let Some(value) = value {
                attributes.push(Attribute { at, name, value });
                if self.reader.blanks() {
                    continue;
                }
            } else {
                self.reader.error();
            }
            if !self.reader.at(b">") && !self.reader.at(b"/>") {
                return Ok((attributes, None));
            }
        }
    }

    /// Reads a value in quotes. `None` if a quote is missing.
    fn value(&mut self) -> Result<Option<Vec<u8>>, LimitKind> {
        let Some(quote) = self.reader.quote() else {
            return Ok(None);
        };
        let mut value = Vec::new();
        loop {
            let plain = |byte: &u8| {
                (b' '..0x80).contains(byte) && *byte != quote && !matches!(byte, b'<' | b'&')
            };
            let count = self
                .reader
                .rest
                .iter()
                .take_while(|byte| plain(byte))
                .count();
            let start = value.len();
            value.extend(self.reader.rest.iter().take(count));
            self.reader.skip(count);
            match self.reader.rest {
                [] => return Ok(None),
                [b'&', ..] => {
                    self.budget.output(count)?;
                    self.reference(&mut value)?;
                    continue;
                }
                [b'<', ..] => {
                    self.reader.error();
                    self.reader.skip(1);
                    value.push(b'<');
                }
                [b'\r', b'\n', ..] => {
                    self.reader.skip(2);
                    value.push(b' ');
                }
                [b'\t' | b'\n' | b'\r', ..] => {
                    self.reader.skip(1);
                    value.push(b' ');
                }
                [byte, ..] if *byte == quote => {
                    self.reader.skip(1);
                    self.budget.output(count)?;
                    return Ok(Some(value));
                }
                _ => match self.reader.char() {
                    Some(Char::Valid(char) | Char::Control(char @ '\u{fffe}'..)) => {
                        push_char(&mut value, char);
                    }
                    _ => push_char(&mut value, char::REPLACEMENT_CHARACTER),
                },
            }
            self.budget.output(value.len().saturating_sub(start))?;
        }
    }

    /// Notes the prefixes that a start tag declares.
    fn declare_prefixes(
        &mut self,
        element: &[u8],
        attributes: &[Attribute<'t>],
    ) -> Result<(), LimitKind> {
        let given = attributes
            .iter()
            .map(|attribute| (attribute.at, attribute.name, &attribute.value, 0));
        let at = self.reader.offset();
        let types = self.document_type.elements.get(element);
        let defaults = types.into_iter().flat_map(|types| &types.defaults);
        // They are looked at again for each element, here and in `report_attributes`.
        let defaults = defaults.map(|(name, value)| {
            let bytes = name.len().saturating_add(value.len());
            let work = bytes.saturating_add(STEP_WORK).saturating_mul(2);
            (at, *name, value, work)
        });
        for (at, name, value, work) in given.chain(defaults) {
            if work > 0 {
                self.budget.work(work)?;
            }
            let prefix = match split_name(name) {
                (None, b"xmlns") => None,
                (Some(b"xmlns"), prefix) => Some(prefix),
                _ => continue,
            };
            if value.is_empty() {
                if prefix.is_some() {
                    self.reader.errors.odd_name(at);
                }
                continue;
            }
            let is_reserved = matches!(prefix, Some(b"xmlns" | b"xml")) || value == XMLNS_NAME;
            if value == XML_NAME && prefix == Some(b"xml") {
                continue;
            }
            match Uri::of(value) {
                Uri::Absolute if !is_reserved && value != XML_NAME => {}
                Uri::Relative if !is_reserved => self.reader.errors.unusual(at),
                _ => self.reader.errors.add(at),
            }
            if let Some(prefix) = prefix {
                let next = self.uris.len();
                let uri = match self.uris.get(value) {
                    Some(uri) => *uri,
                    None => *self.uris.entry(value.clone()).or_insert(next),
                };
                self.spaces.entry(prefix).or_default().push(uri);
                if let Some(level) = self.levels.last_mut() {
                    level.prefixes.push(prefix);
                }
            }
        }
        Ok(())
    }

    /// Notes a prefix that is not declared, and a name with a colon at a wrong place.
    fn check_prefix(&mut self, prefix: Option<&[u8]>, name: &[u8], at: usize) {
        let is_right = match prefix {
            Some(b"xml") => true,
            Some(prefix) => self.spaces.contains_key(prefix),
            None => !name.contains(&b':'),
        };
        if !is_right {
            self.reader.errors.odd_name(at);
        }
    }

    fn report_attributes(
        &mut self,
        element: &[u8],
        attributes: &[Attribute<'t>],
    ) -> Result<(), LimitKind> {
        let types = self.document_type.elements.get(element);
        let has_defaults = types.is_some_and(|types| !types.defaults.is_empty());
        let mut names = HashSet::new();
        let mut expanded = HashSet::new();
        for attribute in attributes {
            let &Attribute { at, name, .. } = attribute;
            let (prefix, local) = split_name(name);
            // One attribute alone is never there twice.
            if attributes.len() > 1 || has_defaults {
                let mut is_new = names.insert(name);
                if let Some(uri) = prefix.and_then(|prefix| self.spaces.get(prefix)?.last()) {
                    is_new &= expanded.insert((*uri, local));
                }
                if !is_new {
                    self.reader.errors.add(at);
                }
            }
            if !is_attribute(name) {
                continue;
            }
            self.check_prefix(prefix, name, at);
            if name == b"xml:space" && !matches!(&*attribute.value, b"default" | b"preserve") {
                self.reader.errors.unusual(at);
            }
            self.report_attribute(local, &attribute.value)?;
        }
        if !has_defaults {
            return Ok(());
        }
        // They are put back below. Reporting changes nothing in them.
        let Some(types) = self.document_type.elements.get_mut(element) else {
            return Ok(());
        };
        let defaults = std::mem::take(&mut types.defaults);
        let result = defaults
            .iter()
            .filter(|(name, _)| is_attribute(name) && !names.contains(name))
            .try_for_each(|(name, value)| {
                let (prefix, local) = split_name(name);
                self.check_prefix(prefix, name, self.reader.offset());
                self.budget.output(value.len())?;
                self.report_attribute(local, value)
            });
        if let Some(types) = self.document_type.elements.get_mut(element) {
            types.defaults = defaults;
        }
        result
    }

    fn report_attribute(&mut self, name: &[u8], value: &[u8]) -> Result<(), LimitKind> {
        let len = self.path.len();
        self.path.push(b'.');
        self.path.extend_from_slice(name);
        let result = self.report(value);
        self.path.truncate(len);
        result
    }

    /// Reports a field. Its value was counted as output when it was collected.
    fn report(&mut self, value: &[u8]) -> Result<(), LimitKind> {
        self.budget.field()?;
        self.budget.repeat(self.path.len())?;
        self.sink.field(&self.path, value, ValueKind::Text);
        Ok(())
    }

    fn end_tag(&mut self) -> Result<(), Stop> {
        self.reader.skip(2);
        let at = self.reader.offset();
        let name = self.reader.name();
        if name != self.levels.last().map(|level| level.name) {
            self.reader.errors.add(at);
        }
        self.reader.blanks();
        if !self.reader.take(b">") {
            self.reader.error();
        }
        self.close()?;
        Ok(())
    }

    /// Closes the innermost element and reports its text.
    fn close(&mut self) -> Result<(), LimitKind> {
        let Some(level) = self.levels.pop() else {
            return Ok(());
        };
        self.budget.leave();
        for prefix in level.prefixes {
            if let Some(names) = self.spaces.get_mut(prefix) {
                names.pop();
                if names.is_empty() {
                    self.spaces.remove(prefix);
                }
            }
        }
        if !level.has_children || !level.text.is_empty() {
            self.report(&level.text)?;
        }
        self.path.truncate(level.path_len);
        Ok(())
    }

    /// Adds a piece to the text of the innermost element. It was counted as output before.
    fn add_text(&mut self, piece: &[u8]) {
        if let Some(level) = self.levels.last_mut() {
            level.text.extend_from_slice(trim(piece));
        }
    }

    /// Reads text up to the next `<` or `&`, or up to a control character.
    fn text(&mut self) -> Result<(), Stop> {
        let mut follows_line_end = false;
        loop {
            let start = self.reader.rest;
            let count = start.iter().take_while(|byte| is_plain(**byte)).count();
            let piece = start.get(..count).unwrap_or_default();
            // After CR LF, a CR directly after it begins text without pieces, with the LF in it.
            let is_line_end = follows_line_end && piece == b"\n";
            for (at, _) in piece
                .windows(3)
                .enumerate()
                .filter(|(_, part)| part == b"]]>")
            {
                let at = self.reader.offset().saturating_add(at);
                self.reader.errors.add(at);
            }
            self.budget.output(count)?;
            self.add_text(piece);
            self.reader.skip(count);
            match self.reader.rest {
                [b'\r', b'\n', ..] if !is_line_end => {
                    self.reader.skip(1);
                    follows_line_end = true;
                }
                [b'\r' | 0x80.., ..] => return self.unbroken_text(),
                [] | [b'<' | b'&', ..] => return Ok(()),
                _ => {
                    self.reader.char();
                    return Ok(());
                }
            }
        }
    }

    /// Reads text that is one piece, whatever line ends it has.
    fn unbroken_text(&mut self) -> Result<(), Stop> {
        let mut piece = Vec::new();
        while !matches!(self.reader.rest, [] | [b'<' | b'&', ..]) {
            if self.reader.at(b"]]>") {
                self.reader.error();
            }
            match self.reader.char() {
                Some(Char::Valid('\r')) => {
                    self.reader.take(b"\n");
                    piece.push(b'\n');
                }
                Some(Char::Valid(char)) => push_char(&mut piece, char),
                Some(Char::Invalid) => push_char(&mut piece, char::REPLACEMENT_CHARACTER),
                Some(Char::Control(_)) | None => break,
            }
        }
        self.budget.output(piece.len())?;
        self.add_text(&piece);
        Ok(())
    }

    /// Reads a CDATA section after its start.
    fn cdata(&mut self) -> Result<(), Stop> {
        let mut piece = Vec::new();
        while !self.reader.take(b"]]>") {
            match self.reader.char() {
                Some(Char::Valid(char)) => push_char(&mut piece, char),
                Some(Char::Invalid) => push_char(&mut piece, char::REPLACEMENT_CHARACTER),
                Some(Char::Control(_)) => {}
                None => return self.reader.end(),
            }
        }
        self.budget.output(piece.len())?;
        self.add_text(&piece);
        Ok(())
    }

    /// Reads a reference and adds what it stands for.
    fn reference(&mut self, out: &mut Vec<u8>) -> Result<(), LimitKind> {
        let at = self.reader.offset();
        let start = out.len();
        match self.reader.reference() {
            Reference::Char(char) => push_char(out, char),
            Reference::Surrogate(bytes) => out.extend(bytes),
            Reference::Entity(name, whole) => {
                if let Some(char) = predefined(name) {
                    push_char(out, char);
                } else if let Some(entity) = self.document_type.entity(name) {
                    return self.replace(entity, out);
                } else {
                    self.reader.errors.unknown(at);
                    push_valid(out, whole);
                }
            }
            Reference::None => {}
        }
        self.budget.output(out.len().saturating_sub(start))
    }

    /// Adds the value of an entity, with the entities in it. What is no reference stays as it is,
    /// also a reference to an entity inside its own value.
    fn replace(&mut self, entity: usize, out: &mut Vec<u8>) -> Result<(), LimitKind> {
        // The entities inside each other, and how much of their values was read.
        let mut open = vec![(entity, 0_usize)];
        while let Some((entity, at)) = open.last_mut() {
            let types = &mut self.document_type;
            if let Some(entity) = types.values.get_mut(*entity) {
                entity.is_open = true;
            }
            let value = types
                .values
                .get(*entity)
                .and_then(|entity| entity.value.as_ref());
            let rest = value.and_then(|value| value.get(*at..)).unwrap_or_default();
            if rest.is_empty() {
                if let Some(entity) = types.values.get_mut(*entity) {
                    entity.is_open = false;
                }
                open.pop();
                continue;
            }
            let start = out.len();
            let mut count = rest.iter().take_while(|byte| **byte != b'&').count();
            let mut work = count;
            let mut inner = None;
            if count > 0 {
                out.extend(rest.iter().take(count));
            } else {
                let mut reader = Reader::new(rest, 0);
                let reference = reader.reference();
                count = reader.offset();
                // A name is read character by character and then looked up.
                work = count.saturating_mul(4).saturating_add(STEP_WORK);
                match reference {
                    Reference::Char(char) => push_char(out, char),
                    Reference::Entity(name, whole) => {
                        if let Some(char) = predefined(name) {
                            push_char(out, char);
                        } else {
                            inner = types.entity(name).filter(|at| {
                                types.values.get(*at).is_some_and(|entity| !entity.is_open)
                            });
                            if inner.is_none() {
                                out.extend_from_slice(whole);
                            }
                        }
                    }
                    Reference::Surrogate(_) | Reference::None => {
                        count = 1;
                        out.push(b'&');
                    }
                }
            }
            *at = at.saturating_add(count);
            self.budget.work(work)?;
            self.budget.output(out.len().saturating_sub(start))?;
            open.extend(inner.map(|entity| (entity, 0)));
        }
        Ok(())
    }

    /// Reads a `DOCTYPE` after its name.
    fn document_type(&mut self) -> Result<(), Stop> {
        self.reader.blanks();
        if self.reader.name().is_none() {
            self.reader.error();
        }
        self.reader.blanks();
        self.reader.external_id(false);
        self.reader.blanks();
        if !self.reader.at(b"[") {
            let has_end = self.reader.take(b">");
            if has_end && !self.reader.at(b"[") {
                return Ok(());
            }
            // The declarations can still come after one wrong character.
            self.reader.error();
            if !has_end {
                self.reader.char();
            }
        }
        if self.reader.take(b"[") && self.declarations()? {
            self.reader.blanks();
            if !self.reader.take(b">") {
                self.reader.error();
            }
        }
        Ok(())
    }

    /// Reads up to the `]`. Returns `false` if something else ends the declarations. Reading then
    /// goes on after its first character, so that an element there is found.
    fn declarations(&mut self) -> Result<bool, Stop> {
        loop {
            let reader = &mut self.reader;
            reader.blanks();
            if reader.take(b"]") {
                return Ok(true);
            }
            if reader.take(b"<?") {
                reader.instruction()?;
            } else if reader.take(b"<!--") {
                reader.comment()?;
            } else if reader.take(b"%") {
                if reader.name().is_none() || !reader.take(b";") {
                    reader.error();
                }
            } else if reader.take(b"<!ENTITY") {
                self.entity_declaration()?;
            } else if reader.take(b"<!ATTLIST") {
                self.attribute_declaration()?;
            } else if reader.take(b"<!ELEMENT") {
                if reader.blanks() && reader.name().is_some() {
                    reader.needs_blanks();
                    if reader.content_model() {
                        self.end_declaration();
                    }
                } else {
                    reader.error();
                }
            } else if reader.take(b"<!NOTATION") {
                let has_blanks = reader.blanks();
                let at = reader.offset();
                if has_blanks && let Some(name) = reader.name() {
                    if name.contains(&b':') {
                        reader.errors.unusual(at);
                    }
                    reader.needs_blanks();
                    if !reader.at(b"SYSTEM") && !reader.at(b"PUBLIC") {
                        reader.error();
                    }
                    reader.external_id(true);
                    self.end_declaration();
                } else {
                    reader.error();
                }
            } else {
                reader.error();
                reader.take(b"<!");
                reader.char();
                return Ok(false);
            }
        }
    }

    fn end_declaration(&mut self) {
        self.reader.blanks();
        if !self.reader.take(b">") {
            self.reader.error();
        }
    }

    fn entity_declaration(&mut self) -> Result<(), Stop> {
        let reader = &mut self.reader;
        reader.needs_blanks();
        let is_parameter = reader.take(b"%");
        if is_parameter {
            reader.needs_blanks();
        }
        let at = reader.offset();
        let Some(name) = reader.name() else {
            reader.error();
            return Ok(());
        };
        if name.contains(&b':') {
            reader.errors.unusual(at);
        }
        reader.needs_blanks();
        let mut value = None;
        if reader.at_quote() {
            value = self.entity_value();
        } else {
            let id = reader.external_id(false);
            if id.is_none_or(|id| id.contains(&b'#')) {
                reader.error();
            }
            let mut is_loaded = id.is_some();
            if !is_parameter && !reader.at(b">") {
                reader.needs_blanks();
                if reader.take(b"NDATA") {
                    is_loaded = false;
                    reader.needs_blanks();
                    if reader.name().is_none() {
                        reader.error();
                    }
                }
            }
            if is_loaded {
                self.sink.external_entity(b"");
            }
        }
        if !is_parameter {
            self.document_type.declare_entity(name, value);
        }
        self.reader.blanks();
        if !self.reader.take(b">") {
            return self.reader.end();
        }
        Ok(())
    }

    /// Reads the value of an entity. Numbers of characters are replaced, other references stay.
    fn entity_value(&mut self) -> Option<Vec<u8>> {
        let reader = &mut self.reader;
        let quote = reader.quote()?;
        let mut value = Vec::new();
        loop {
            match reader.rest {
                [] => return None,
                [byte, ..] if *byte == quote => {
                    reader.skip(1);
                    return Some(value);
                }
                [b'&', ..] => match reader.reference() {
                    Reference::Char(char) => push_char(&mut value, char),
                    Reference::Surrogate(bytes) => value.extend(bytes),
                    Reference::Entity(_, whole) => push_valid(&mut value, whole),
                    Reference::None => {}
                },
                [b'%', ..] => {
                    value.push(b'%');
                    reader.skip(1);
                    // The text stays. It is only checked here.
                    let mut ahead = *reader;
                    if ahead.name().is_none() || !ahead.take(b";") {
                        reader.error();
                    }
                }
                _ => match reader.char() {
                    Some(Char::Valid('\r')) => {
                        reader.take(b"\n");
                        value.push(b'\n');
                    }
                    Some(Char::Valid(char)) => push_char(&mut value, char),
                    Some(Char::Invalid) => push_char(&mut value, char::REPLACEMENT_CHARACTER),
                    Some(Char::Control(_)) | None => {}
                },
            }
        }
    }

    fn attribute_declaration(&mut self) -> Result<(), Stop> {
        self.reader.needs_blanks();
        let Some(element) = self.reader.name() else {
            self.reader.error();
            return Ok(());
        };
        // Taken out of the map, so that the name is not looked up again for each attribute.
        let mut types = self.document_type.elements.remove(element);
        let result = self.declared_attributes(types.get_or_insert_default());
        self.document_type
            .elements
            .extend(types.map(|types| (element, types)));
        Ok(result?)
    }

    /// Reads the attributes of an `ATTLIST` and its end.
    fn declared_attributes(&mut self, types: &mut ElementType<'t>) -> Result<(), LimitKind> {
        self.reader.blanks();
        while !self.reader.at(b">") {
            let Some(name) = self.reader.name() else {
                self.reader.error();
                return Ok(());
            };
            let has_blanks = self.reader.blanks();
            let is_cdata = has_blanks
                .then(|| self.reader.attribute_type())
                .flatten()
                .filter(|_| self.reader.blanks());
            let Some(is_cdata) = is_cdata else {
                self.reader.error();
                break;
            };
            let mut value = None;
            if !self.reader.take(b"#REQUIRED") && !self.reader.take(b"#IMPLIED") {
                if self.reader.take(b"#FIXED") {
                    self.reader.needs_blanks();
                }
                value = self.value()?;
                if value.is_none() {
                    self.reader.error();
                }
            }
            if !self.reader.blanks() && !self.reader.at(b">") {
                self.reader.error();
                return Ok(());
            }
            if let Entry::Vacant(entry) = types.attributes.entry(name) {
                entry.insert(is_cdata);
                types.defaults.extend(value.map(|value| {
                    let value = if is_cdata {
                        value
                    } else {
                        without_extra_spaces(&value)
                    };
                    (name, value)
                }));
            }
        }
        self.reader.take(b">");
        Ok(())
    }
}

const XML_NAME: &[u8] = b"http://www.w3.org/XML/1998/namespace";
const XMLNS_NAME: &[u8] = b"http://www.w3.org/2000/xmlns/";

/// What a prefix is declared as.
enum Uri {
    Absolute,
    /// It has no scheme.
    Relative,
    Invalid,
}

impl Uri {
    fn of(text: &[u8]) -> Self {
        let mut rest = text;
        while let [byte, after @ ..] = rest {
            rest = match rest {
                [b'%', high, low, after @ ..]
                    if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
                {
                    after
                }
                _ if byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(byte) => {
                    after
                }
                _ => return Self::Invalid,
            };
        }
        let mut parts = text.splitn(2, |byte| b":/?#".contains(byte));
        let start = parts.next().unwrap_or_default();
        let is_scheme = start.first().is_some_and(u8::is_ascii_alphabetic)
            && start
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte));
        match text.get(start.len()) {
            _ if text.iter().filter(|byte| **byte == b'#').count() > 1 => Self::Invalid,
            Some(b':') if is_scheme => Self::Absolute,
            Some(b':') => Self::Invalid,
            _ => Self::Relative,
        }
    }
}

/// Splits a name at its only colon. A name with several, or with one at its start or end, stays as
/// it is.
fn split_name(name: &[u8]) -> (Option<&[u8]>, &[u8]) {
    let mut parts = name.split(|byte| *byte == b':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(prefix), Some(local), None) if !prefix.is_empty() => match next_char(local) {
            Some((Char::Valid(first), _)) if !is_name_start(first) => (None, name),
            Some(_) => (Some(prefix), local),
            None => (None, name),
        },
        _ => (None, name),
    }
}

/// `false` for the declaration of a prefix.
fn is_attribute(name: &[u8]) -> bool {
    name != b"xmlns" && split_name(name).0 != Some(b"xmlns")
}

fn predefined(name: &[u8]) -> Option<char> {
    Some(match name {
        b"lt" => '<',
        b"gt" => '>',
        b"amp" => '&',
        b"quot" => '"',
        b"apos" => '\'',
        _ => return None,
    })
}

/// Reads the character at the start and its length.
fn next_char(data: &[u8]) -> Option<(Char, usize)> {
    let first = *data.first()?;
    let len = match first {
        ..0x80 => 1,
        0xc0..0xe0 => 2,
        0xe0..0xf0 => 3,
        _ => 4,
    };
    let text = data.get(..len).and_then(|text| str::from_utf8(text).ok());
    Some(match text.and_then(|text| text.chars().next()) {
        Some(char) if is_allowed(char) => (Char::Valid(char), len),
        Some(char) => (Char::Control(char), len),
        None => (Char::Invalid, 1),
    })
}

fn is_allowed(char: char) -> bool {
    !matches!(char, '\0'..'\t' | '\u{b}' | '\u{c}' | '\u{e}'..' ' | '\u{fffe}' | '\u{ffff}')
}

fn is_name_start(char: char) -> bool {
    matches!(
        char,
        ':' | '_' | 'A'..='Z' | 'a'..='z' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}'
            | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
            | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}'
            | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}'
            | '\u{10000}'..='\u{effff}'
    )
}

fn is_name_char(char: char) -> bool {
    is_name_start(char)
        || matches!(
            char,
            '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}'
        )
}

fn is_public_id(char: Char) -> bool {
    let Char::Valid(char) = char else {
        return false;
    };
    char.is_ascii_alphanumeric() || " \r\n-'()+,./:=?;!*#@$_%".contains(char)
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether a byte of text needs no further look.
fn is_plain(byte: u8) -> bool {
    matches!(byte, b' '..0x80 | b'\t' | b'\n') && !matches!(byte, b'<' | b'&')
}

fn trim(mut text: &[u8]) -> &[u8] {
    let is_space = |byte: &u8| matches!(byte, b' ' | b'\t'..=b'\r');
    while let [first, rest @ ..] = text
        && is_space(first)
    {
        text = rest;
    }
    while let [rest @ .., last] = text
        && is_space(last)
    {
        text = rest;
    }
    text
}

/// Removes spaces at both ends and makes one of several.
fn without_extra_spaces(value: &[u8]) -> Vec<u8> {
    let words = value.split(|byte| *byte == b' ');
    let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
    words.join(&b' ')
}

/// The version number at the start, such as `1.0`.
fn version_len(text: &[u8]) -> usize {
    match text {
        [b'0'..=b'9', b'.', rest @ ..] => {
            let digits = rest.iter().take_while(|byte| byte.is_ascii_digit());
            digits.count().saturating_add(2)
        }
        [b'0'..=b'9', ..] => 1,
        _ => 0,
    }
}

/// The name of an encoding at the start.
fn encoding_len(text: &[u8]) -> usize {
    if !text.first().is_some_and(u8::is_ascii_alphabetic) {
        return 0;
    }
    let belongs = |byte: &&u8| byte.is_ascii_alphanumeric() || b"._-".contains(byte);
    text.iter().take_while(belongs).count()
}

fn push_char(out: &mut Vec<u8>, char: char) {
    out.extend_from_slice(char.encode_utf8(&mut [0; 4]).as_bytes());
}

/// Adds text with U+FFFD for each byte that is not valid in UTF-8.
fn push_valid(out: &mut Vec<u8>, mut text: &[u8]) {
    while let Some((char, len)) = next_char(text) {
        push_char(
            out,
            match char {
                Char::Valid(char) | Char::Control(char) => char,
                Char::Invalid => char::REPLACEMENT_CHARACTER,
            },
        );
        text = text.get(len..).unwrap_or_default();
    }
}

/// The three bytes that UTF-8 would have for a surrogate.
fn surrogate(number: u32) -> [u8; 3] {
    let six_bits = |shift: u32| {
        let bits = number.checked_shr(shift).unwrap_or(0) & 0x3f;
        u8::try_from(bits).unwrap_or(0) | 0x80
    };
    [0xed, six_bits(6), six_bits(0)]
}
