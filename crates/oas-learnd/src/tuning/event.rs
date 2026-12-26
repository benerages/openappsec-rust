//! Reads events and makes a row of each.
//!
//! An agent sends one event, or a package `{"logs":[event, ...]}`. [`rows`] reads it with a small
//! JSON reader of its own, because the rules for bytes that are no text, for names, for whole numbers
//! and for fields that occur twice are those of the service in Go. The fields come from `fields.tsv`
//! and the columns from `columns.tsv`; both become tables that are made once.
//!
//! The reader goes over the bytes once and does not call itself. What the fields of an event hold is
//! kept in one slot for each field with a column. A slot is only emptied if something was put into it,
//! so the work grows with the length of the body, whatever the body repeats.
//!
//! Nothing is given out before the whole body was read. The types with content have no `Debug`.

use std::sync::OnceLock;

/// The largest number of arrays and objects that are open at the same time.
const OPEN: usize = 10_000;

/// Longer than each known name. A name that does not fit is unknown.
const NAME_BYTES: usize = 64;

/// The value of a column. The kind is the one of the field it comes from, not of the column.
#[derive(Clone, PartialEq)]
pub enum Value {
    Null,
    Text(String),
    Number(i64),
    List(Vec<String>),
}

/// What is stored for one event.
#[derive(Clone, PartialEq)]
pub struct Row {
    /// One for each of [`columns`].
    pub values: Vec<Value>,
    /// `eventTime` of `log`, which chooses the partition. It is `None` if there is no `log`. The column
    /// `eventTime` can also come from `agentLog`.
    pub partition_time: Option<String>,
}

/// The form of a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// An event.
    One,
    /// `{"logs":[event, ...]}`
    Many,
}

/// Exactly the limit is still allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventLimits {
    /// Events in one body.
    pub logs: u32,
    /// One text of a known field after decoding, in bytes of UTF-8.
    pub text_bytes: u32,
    /// Texts in one list of a known field.
    pub elements: u32,
}

impl EventLimits {
    pub const DEFAULT: Self = Self {
        logs: 1000,
        text_bytes: 1 << 20,
        elements: 10_000,
    };
}

/// Why there are no rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    /// No JSON, a field of another kind, or an event without a log. The answer is 400.
    Wrong,
    /// More than [`EventLimits`] allow. The answer is 413.
    Limit,
}

/// The type of a column in the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnType {
    Text,
    Int,
    Timestamp,
    TextArray,
}

/// The kind of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    Number,
    /// A list of texts.
    List,
    Object,
    /// Every JSON value.
    Any,
}

/// What has to be done with a value before it is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conversion {
    None,
    /// A list for a column of the type `TEXT[]`.
    Array,
    /// A list as a text such as `{"a","b"}`.
    ArrayLiteral,
    NumberToText,
    TextToNumber,
}

/// A line of `columns.tsv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: &'static str,
    pub column_type: ColumnType,
    /// The kind of the field that fills it, or `None` if it is always `NULL`.
    pub kind: Option<Kind>,
    pub conversion: Conversion,
}

/// The columns of the table in their order.
pub fn columns() -> &'static [Column] {
    &tables().columns
}

/// Reads a body and makes a row of each event.
pub fn rows(body: &[u8], form: Form, limits: &EventLimits) -> Result<Vec<Row>, EventError> {
    let tables = tables();
    let mut reader = Reader {
        bytes: body,
        at: 0,
        open: 0,
        objects: Vec::new(),
        limits: *limits,
        tables,
    };
    let mut events = Events::default();
    if reader.token() != Some(b'{') {
        return Err(EventError::Wrong);
    }
    match form {
        Form::One => reader.event(events.place(0))?,
        Form::Many => reader.object(Place::Package, |reader, _| reader.logs(&mut events))?,
    }
    if reader.token().is_some() {
        return Err(EventError::Wrong);
    }
    let count = match form {
        Form::One => 1,
        Form::Many => events.count,
    };
    events.list.truncate(count);
    let complete = |event: &Event| event.log.there || event.agent_log.there;
    if events.list.is_empty() || !events.list.iter().all(complete) {
        return Err(EventError::Wrong);
    }
    let rows = events.list.into_iter().map(|event| event.row(tables));
    Ok(rows.collect())
}

/// If two names are the same, without upper and lower case. `known` has ASCII letters only.
pub(super) fn same_name(name: &str, known: &str) -> bool {
    let mut folded = Name::EMPTY;
    folded.push(name);
    folded
        .get()
        .is_some_and(|name| name.eq_ignore_ascii_case(known.as_bytes()))
}

// ---- the tables

/// An object with known fields.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Package,
    Event,
    Log,
    Source,
    Data,
}

/// What a known field is for.
#[derive(Clone, Copy)]
enum Field {
    Logs,
    Log,
    AgentLog,
    Source,
    Data,
    /// `id` of the event.
    Id,
    /// Any other field.
    Value {
        kind: Kind,
        /// Where it is kept, if it has a column.
        slot: Option<usize>,
        /// If `null` keeps the value of an earlier field with this name.
        keeps: bool,
    },
}

struct Tables {
    columns: Vec<Column>,
    /// Sorted by place and name, with names in lower case.
    fields: Vec<(Place, Vec<u8>, Field)>,
    /// For each column the slots that fill it, in their order.
    slots: Vec<Vec<usize>>,
    /// The number of slots of a log.
    slot_count: usize,
    /// The slot of `eventTime` in the log.
    time: Option<usize>,
    /// The slots of `assetId`.
    assets: Vec<usize>,
    /// The column `id`.
    id: Option<usize>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| Tables::new(include_str!("columns.tsv"), include_str!("fields.tsv")))
}

fn kind(text: &str) -> Option<Kind> {
    Some(match text {
        "text" => Kind::Text,
        "number" => Kind::Number,
        "list" => Kind::List,
        "object" => Kind::Object,
        "any" => Kind::Any,
        _ => return None,
    })
}

fn column(line: &'static str) -> Option<Column> {
    let mut cells = line.split('\t');
    Some(Column {
        name: cells.next()?,
        column_type: match cells.next()? {
            "TEXT" => ColumnType::Text,
            "INT" => ColumnType::Int,
            "TIMESTAMP" => ColumnType::Timestamp,
            "TEXT[]" => ColumnType::TextArray,
            _ => return None,
        },
        kind: kind(cells.next()?),
        conversion: match cells.next()? {
            "none" => Conversion::None,
            "array" => Conversion::Array,
            "array-literal" => Conversion::ArrayLiteral,
            "number-to-text" => Conversion::NumberToText,
            "text-to-number" => Conversion::TextToNumber,
            _ => return None,
        },
    })
}

impl Tables {
    /// A line that cannot be read is left out. The tests count the lines.
    fn new(columns: &'static str, fields: &'static str) -> Self {
        let columns: Vec<_> = columns.lines().skip(1).filter_map(column).collect();
        let mut tables = Self {
            slots: vec![Vec::new(); columns.len()],
            time: None,
            assets: Vec::new(),
            id: columns.iter().position(|column| column.name == "id"),
            columns,
            fields: vec![(Place::Package, b"logs".to_vec(), Field::Logs)],
            slot_count: 0,
        };
        let mut lines: Vec<_> = fields
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut cells = line.split('\t');
                let place = match cells.next()? {
                    "." => Place::Event,
                    "log" => Place::Log,
                    "log.eventSource" => Place::Source,
                    "log.eventData" => Place::Data,
                    _ => return None,
                };
                Some((place, cells.next()?, kind(cells.next()?)?, cells.next()?))
            })
            .collect();
        // The first place with a value fills a column, so the slots get this order.
        lines.sort_by_key(|(place, ..)| *place);
        for (place, name, kind, column) in lines {
            let field = match (place, name) {
                (Place::Event, "log") => Field::Log,
                (Place::Event, "agentLog") => Field::AgentLog,
                (Place::Event, "id") => Field::Id,
                (Place::Log, "eventSource") => Field::Source,
                (Place::Log, "eventData") => Field::Data,
                _ => Field::Value {
                    kind,
                    slot: tables.slot(place, name, column),
                    keeps: kind == Kind::Text || name == "id",
                },
            };
            let name = name.to_ascii_lowercase().into_bytes();
            tables.fields.push((place, name, field));
        }
        tables.fields.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        tables
    }

    /// A new slot for a field with a column.
    fn slot(&mut self, place: Place, name: &str, column: &str) -> Option<usize> {
        let column = self.columns.iter().position(|c| c.name == column)?;
        let slot = self.slot_count;
        self.slot_count = slot.saturating_add(1);
        self.slots.get_mut(column)?.push(slot);
        if (place, name) == (Place::Log, "eventTime") {
            self.time = Some(slot);
        }
        if name == "assetId" {
            self.assets.push(slot);
        }
        Some(slot)
    }

    fn field(&self, place: Place, name: &Name) -> Option<Field> {
        let name = name.get()?;
        let found = self
            .fields
            .binary_search_by(|(p, n, _)| (*p, n.as_slice()).cmp(&(place, name)));
        self.fields.get(found.ok()?).map(|(.., field)| *field)
    }
}

/// The name of a field in lower case, as far as it can be a known one.
struct Name {
    bytes: [u8; NAME_BYTES],
    /// `None` if it is no known name.
    length: Option<usize>,
}

impl Name {
    const EMPTY: Self = Self {
        bytes: [0; NAME_BYTES],
        length: Some(0),
    };

    fn push(&mut self, text: &str) {
        for character in text.chars() {
            let folded = match character {
                '\u{17f}' => b's',
                '\u{212a}' => b'k',
                _ => match u8::try_from(character) {
                    Ok(byte) if byte.is_ascii() => byte.to_ascii_lowercase(),
                    _ => return self.length = None,
                },
            };
            let Some(length) = self.length else { return };
            let Some(place) = self.bytes.get_mut(length) else {
                return self.length = None;
            };
            *place = folded;
            self.length = Some(length.saturating_add(1));
        }
    }

    fn get(&self) -> Option<&[u8]> {
        self.bytes.get(..self.length?)
    }
}

// ---- what was read

/// The value of a field.
#[derive(Clone, Default)]
enum Slot {
    #[default]
    Empty,
    Text(String),
    Number(i64),
    List(Box<Places>),
}

impl Slot {
    /// The text in it. Another value is replaced by an empty text.
    fn text(&mut self) -> Option<&mut String> {
        if !matches!(self, Self::Text(_)) {
            *self = Self::Text(String::new());
        }
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The list in it. Another value is replaced by an empty list.
    fn places(&mut self) -> Option<&mut Places> {
        if !matches!(self, Self::List(_)) {
            *self = Self::List(Box::default());
        }
        match self {
            Self::List(places) => Some(places),
            _ => None,
        }
    }
}

/// A list that can occur again: an element begins with the text that was last at its place.
#[derive(Clone, Default)]
struct Places {
    texts: Vec<String>,
    /// The length of the last list. There can be more places.
    count: usize,
}

/// `log` or `agentLog`.
#[derive(Default)]
struct Log {
    there: bool,
    /// Empty until the first value.
    slots: Vec<Slot>,
    /// The slots that are to be emptied for `null`.
    used: Vec<usize>,
}

impl Log {
    /// The place for a value. There is none for a field without a column.
    fn slot(&mut self, slot: Option<usize>, tables: &Tables) -> Option<&mut Slot> {
        let slot = slot?;
        if self.slots.is_empty() {
            self.slots.resize_with(tables.slot_count, Slot::default);
        }
        let place = self.slots.get_mut(slot)?;
        if matches!(place, Slot::Empty) {
            self.used.push(slot);
        }
        Some(place)
    }

    fn clear(&mut self) {
        self.there = false;
        for slot in self.used.drain(..) {
            if let Some(slot) = self.slots.get_mut(slot) {
                *slot = Slot::Empty;
            }
        }
    }

    /// Takes a value, if it counts as one.
    fn take(&mut self, slot: usize) -> Option<Value> {
        match std::mem::take(self.slots.get_mut(slot)?) {
            Slot::Text(text) if !text.is_empty() => Some(Value::Text(text)),
            Slot::Number(number) if number != 0 => Some(Value::Number(number)),
            Slot::List(mut places) => {
                places.texts.truncate(places.count);
                Some(Value::List(places.texts))
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct Event {
    id: i64,
    log: Log,
    agent_log: Log,
}

impl Event {
    fn clear(&mut self) {
        self.id = 0;
        self.log.clear();
        self.agent_log.clear();
    }

    fn row(mut self, tables: &Tables) -> Row {
        let partition_time = self.log.there.then(|| {
            let time = tables.time.and_then(|slot| self.log.slots.get(slot));
            match time {
                Some(Slot::Text(time)) => time.clone(),
                _ => String::new(),
            }
        });
        for slot in &tables.assets {
            if let Some(Slot::Text(asset)) = self.log.slots.get_mut(*slot)
                && asset.ends_with('/')
            {
                asset.pop();
            }
        }
        let first = |slots: &Vec<usize>| {
            let in_log = slots.iter().find_map(|slot| self.log.take(*slot));
            in_log.or_else(|| slots.iter().find_map(|slot| self.agent_log.take(*slot)))
        };
        let values = tables.slots.iter().map(first);
        let mut values: Vec<_> = values.map(|value| value.unwrap_or(Value::Null)).collect();
        if self.id != 0
            && let Some(id) = tables.id.and_then(|id| values.get_mut(id))
        {
            *id = Value::Number(self.id);
        }
        Row {
            values,
            partition_time,
        }
    }
}

/// The events of a package. As in [`Places`], an event begins with the one that was last at its place.
#[derive(Default)]
struct Events {
    list: Vec<Event>,
    /// The places that something was read into. Those after them are empty.
    known: usize,
    /// The length of the last list.
    count: usize,
}

impl Events {
    fn place(&mut self, at: usize) -> Option<&mut Event> {
        self.known = self.known.max(at.saturating_add(1));
        if self.list.len() < self.known {
            self.list.resize_with(self.known, Event::default);
        }
        self.list.get_mut(at)
    }

    fn clear(&mut self) {
        self.list.iter_mut().take(self.known).for_each(Event::clear);
        self.known = 0;
        self.count = 0;
    }
}

// ---- the reader

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// The arrays and objects that are open.
    open: usize,
    /// For [`Reader::skip`]: if what is open is an object.
    objects: Vec<bool>,
    limits: EventLimits,
    tables: &'static Tables,
}

type Done = Result<(), EventError>;

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn step(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes);
    }

    /// The next byte after white space. It stays the next one.
    fn token(&mut self) -> Option<u8> {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.step(1);
        }
        self.peek()
    }

    /// If `byte` is the next one after white space, it is read.
    fn next_is(&mut self, byte: u8) -> bool {
        let there = self.token() == Some(byte);
        if there {
            self.step(1);
        }
        there
    }

    fn expect(&mut self, byte: u8) -> Done {
        if self.next_is(byte) {
            Ok(())
        } else {
            Err(EventError::Wrong)
        }
    }

    /// Reads the byte that opens an array or object.
    fn enter(&mut self) -> Done {
        self.step(1);
        self.open = self.open.saturating_add(1);
        if self.open > OPEN {
            return Err(EventError::Wrong);
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.open = self.open.saturating_sub(1);
    }

    fn literal(&mut self, literal: &[u8]) -> Done {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        if !rest.starts_with(literal) {
            return Err(EventError::Wrong);
        }
        self.step(literal.len());
        Ok(())
    }

    fn null(&mut self) -> Result<bool, EventError> {
        if self.token() != Some(b'n') {
            return Ok(false);
        }
        self.literal(b"null")?;
        Ok(true)
    }

    /// Reads a string and gives its text in pieces.
    fn string(&mut self, mut piece: impl FnMut(&str) -> Done) -> Done {
        self.expect(b'"')?;
        loop {
            let rest = self.bytes.get(self.at..).unwrap_or_default();
            let end = rest
                .iter()
                .position(|byte| matches!(byte, b'"' | b'\\' | 0..0x20))
                .ok_or(EventError::Wrong)?;
            for chunk in rest.get(..end).unwrap_or_default().utf8_chunks() {
                if !chunk.valid().is_empty() {
                    piece(chunk.valid())?;
                }
                for _ in chunk.invalid() {
                    piece("\u{fffd}")?;
                }
            }
            self.step(end);
            let special = self.peek();
            self.step(1);
            match special {
                Some(b'"') => return Ok(()),
                Some(b'\\') => {
                    let character = self.escape()?;
                    piece(character.encode_utf8(&mut [0; 4]))?;
                }
                _ => return Err(EventError::Wrong),
            }
        }
    }

    /// Reads what follows a `\`.
    fn escape(&mut self) -> Result<char, EventError> {
        let escape = self.peek();
        self.step(1);
        Ok(match escape {
            Some(byte @ (b'"' | b'\\' | b'/')) => char::from(byte),
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let first = self.unit(self.at).ok_or(EventError::Wrong)?;
                self.step(4);
                let rest = self.bytes.get(self.at..).unwrap_or_default();
                let second = rest
                    .starts_with(b"\\u")
                    .then(|| self.unit(self.at.saturating_add(2)))
                    .flatten();
                // One unit is a character, or two are, or the first one is none.
                let one = char::decode_utf16([first]).next().and_then(Result::ok);
                let two = second.and_then(|second| {
                    let pair = char::decode_utf16([first, second]).next();
                    pair.and_then(Result::ok)
                });
                match (one, two) {
                    (Some(character), _) => character,
                    (None, Some(character)) => {
                        self.step(6);
                        character
                    }
                    (None, None) => '\u{fffd}',
                }
            }
            _ => return Err(EventError::Wrong),
        })
    }

    /// Four hexadecimal digits.
    fn unit(&self, at: usize) -> Option<u16> {
        let digits = self.bytes.get(at..at.checked_add(4)?)?;
        digits.iter().try_fold(0_u16, |unit, digit| {
            let digit = char::from(*digit).to_digit(16)?;
            Some(unit << 4 | u16::try_from(digit).ok()?)
        })
    }

    /// Reads the name of a field and the colon.
    fn name(&mut self) -> Result<Name, EventError> {
        let mut name = Name::EMPTY;
        self.string(|piece| {
            name.push(piece);
            Ok(())
        })?;
        self.expect(b':')?;
        Ok(name)
    }

    /// Reads a text of a known field. Its length counts, also if it is not kept.
    fn text(&mut self, mut keep: Option<&mut String>) -> Done {
        if let Some(text) = &mut keep {
            text.clear();
        }
        let limit = usize::try_from(self.limits.text_bytes).unwrap_or(usize::MAX);
        let mut length = 0_usize;
        self.string(|piece| {
            length = length.saturating_add(piece.len());
            if length > limit {
                return Err(EventError::Limit);
            }
            if let Some(text) = &mut keep {
                text.push_str(piece);
            }
            Ok(())
        })
    }

    fn digits(&mut self) -> Done {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.step(1);
        }
        if self.at == start {
            return Err(EventError::Wrong);
        }
        Ok(())
    }

    /// Reads a number and gives it as it is written.
    fn number(&mut self) -> Result<&str, EventError> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.step(1);
        }
        if self.peek() == Some(b'0') {
            self.step(1);
        } else {
            self.digits()?;
        }
        if self.peek() == Some(b'.') {
            self.step(1);
            self.digits()?;
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.step(1);
            if let Some(b'+' | b'-') = self.peek() {
                self.step(1);
            }
            self.digits()?;
        }
        let number = self.bytes.get(start..self.at).unwrap_or_default();
        str::from_utf8(number).map_err(|_| EventError::Wrong)
    }

    fn whole_number(&mut self) -> Result<i64, EventError> {
        self.token();
        // A fraction or an exponent is refused here too.
        self.number()?.parse().map_err(|_| EventError::Wrong)
    }

    /// Reads a list of texts.
    fn list(&mut self, places: &mut Places) -> Done {
        if self.token() != Some(b'[') {
            return Err(EventError::Wrong);
        }
        self.enter()?;
        places.count = 0;
        if self.next_is(b']') {
            places.texts.clear();
        } else {
            let limit = usize::try_from(self.limits.elements).unwrap_or(usize::MAX);
            loop {
                if places.count >= limit {
                    return Err(EventError::Limit);
                }
                if places.texts.len() <= places.count {
                    places.texts.push(String::new());
                }
                if !self.null()? {
                    self.text(places.texts.get_mut(places.count))?;
                }
                places.count = places.count.saturating_add(1);
                if !self.next_is(b',') {
                    break;
                }
            }
            self.expect(b']')?;
        }
        self.leave();
        Ok(())
    }

    /// Reads any value. With `finite`, a number has to fit into 64 bits of floating point.
    fn skip(&mut self, finite: bool) -> Done {
        self.objects.clear();
        loop {
            match self.token() {
                Some(b'{') => {
                    self.enter()?;
                    if self.next_is(b'}') {
                        self.leave();
                    } else {
                        self.name()?;
                        self.objects.push(true);
                        continue;
                    }
                }
                Some(b'[') => {
                    self.enter()?;
                    if self.next_is(b']') {
                        self.leave();
                    } else {
                        self.objects.push(false);
                        continue;
                    }
                }
                Some(b'"') => self.string(|_| Ok(()))?,
                Some(b't') => self.literal(b"true")?,
                Some(b'f') => self.literal(b"false")?,
                Some(b'n') => self.literal(b"null")?,
                _ => {
                    let number = self.number()?;
                    if finite && !number.parse::<f64>().is_ok_and(f64::is_finite) {
                        return Err(EventError::Wrong);
                    }
                }
            }
            // A value has ended, and maybe what is around it.
            loop {
                let Some(object) = self.objects.last().copied() else {
                    return Ok(());
                };
                if self.next_is(b',') {
                    if object {
                        self.name()?;
                    }
                    break;
                }
                self.expect(if object { b'}' } else { b']' })?;
                self.objects.pop();
                self.leave();
            }
        }
    }

    /// Reads an object and calls `known` for the value of each known field.
    fn object(&mut self, place: Place, mut known: impl FnMut(&mut Self, Field) -> Done) -> Done {
        if self.token() != Some(b'{') {
            return Err(EventError::Wrong);
        }
        self.enter()?;
        if !self.next_is(b'}') {
            loop {
                let name = self.name()?;
                match self.tables.field(place, &name) {
                    Some(field) => known(self, field)?,
                    None => self.skip(false)?,
                }
                if !self.next_is(b',') {
                    break;
                }
            }
            self.expect(b'}')?;
        }
        self.leave();
        Ok(())
    }

    /// Reads the value of `logs`.
    fn logs(&mut self, events: &mut Events) -> Done {
        if self.null()? {
            events.clear();
            return Ok(());
        }
        if self.token() != Some(b'[') {
            return Err(EventError::Wrong);
        }
        self.enter()?;
        if self.next_is(b']') {
            events.clear();
        } else {
            let limit = usize::try_from(self.limits.logs).unwrap_or(usize::MAX);
            events.count = 0;
            loop {
                if events.count >= limit {
                    return Err(EventError::Limit);
                }
                let event = events.place(events.count);
                if !self.null()? {
                    self.event(event)?;
                }
                events.count = events.count.saturating_add(1);
                if !self.next_is(b',') {
                    break;
                }
            }
            self.expect(b']')?;
        }
        self.leave();
        Ok(())
    }

    fn event(&mut self, event: Option<&mut Event>) -> Done {
        let event = event.ok_or(EventError::Limit)?;
        self.object(Place::Event, |reader, field| match field {
            Field::Log => reader.log(&mut event.log),
            Field::AgentLog => reader.log(&mut event.agent_log),
            Field::Id => {
                // `null` keeps an earlier number.
                if !reader.null()? {
                    event.id = reader.whole_number()?;
                }
                Ok(())
            }
            // The other fields of an event have no column.
            _ => reader.value(field, &mut Log::default()),
        })
    }

    fn log(&mut self, log: &mut Log) -> Done {
        if self.null()? {
            log.clear();
            return Ok(());
        }
        log.there = true;
        self.object(Place::Log, |reader, field| {
            let place = match field {
                Field::Source => Place::Source,
                Field::Data => Place::Data,
                _ => return reader.value(field, log),
            };
            // `null` keeps what an earlier object had.
            if reader.null()? {
                return Ok(());
            }
            reader.object(place, |reader, field| reader.value(field, log))
        })
    }

    /// Reads the value of a field that is no object.
    fn value(&mut self, field: Field, log: &mut Log) -> Done {
        let Field::Value { kind, slot, keeps } = field else {
            return Err(EventError::Wrong);
        };
        if kind == Kind::Any {
            return self.skip(true);
        }
        let null = self.null()?;
        if null && keeps {
            return Ok(());
        }
        let slot = log.slot(slot, self.tables);
        if null {
            if let Some(slot) = slot {
                *slot = Slot::Empty;
            }
            return Ok(());
        }
        match kind {
            Kind::Text => self.text(slot.and_then(Slot::text)),
            Kind::Number => {
                let number = self.whole_number()?;
                if let Some(slot) = slot {
                    *slot = Slot::Number(number);
                }
                Ok(())
            }
            Kind::List => {
                let mut other = Places::default();
                self.list(slot.and_then(Slot::places).unwrap_or(&mut other))
            }
            Kind::Object | Kind::Any => Err(EventError::Wrong),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_of_the_tables_is_read() {
        let lines = |text: &str| text.lines().skip(1).count();
        let tables = tables();
        assert_eq!(tables.columns.len(), lines(include_str!("columns.tsv")));
        let logs = 1;
        let fields = include_str!("fields.tsv");
        assert_eq!(tables.fields.len(), lines(fields).saturating_add(logs));
        assert_eq!(tables.assets.len(), 2);
        assert!(tables.time.is_some() && tables.id.is_some());
        let with_column = fields.lines().skip(1).filter(|line| !line.ends_with("\t-"));
        // `id` of the event has no slot.
        assert_eq!(with_column.skip(1).count(), tables.slot_count);
        for (column, slots) in tables.columns.iter().zip(&tables.slots) {
            assert_eq!(column.kind.is_some(), !slots.is_empty(), "{}", column.name);
        }
    }

    #[test]
    fn each_known_name_fits_and_is_there_once() {
        let fields = &tables().fields;
        assert!(fields.iter().all(|(_, name, _)| name.len() <= NAME_BYTES));
        for pair in fields.windows(2) {
            assert!((pair[0].0, &pair[0].1) < (pair[1].0, &pair[1].1));
        }
    }
}
