//! Differences in nested decoding.
//!
//! [`Walk`] takes values apart in a second way, which uses neither `Deep` nor the inspection. It
//! asks the same functions which decoder a value needs and lets that decoder read the whole value.
//! Without rules it gives the values that Rust must have.
//!
//! With rules it gives the values of C++. C++ has one list with the names of all open values, the
//! location first, and one count of the open values. Each value adds its name at the start and takes
//! the last name away at the end. In a few cases it does this once too little or too often, and then
//! all later values of the request have other names. So the list lives as long as the request.

use std::cell::RefCell;
use std::collections::BTreeSet;

use oas_decode::base64::{self, Finding};
use oas_decode::{
    BinaryText, Budget, Confluence, ContentType, Context, Decoder, Delimited, Endian, FileTail,
    Format, GraphQl, Gzip, Html, Json, LearnedTypes, LimitKind, Limits, Location, LongValues,
    Multipart, Outcome, Pairs, PartHeaders, PdfTail, Percent, Php, Place, Samples, ScreenedJson,
    SensorData, Sink, Skipped, Split, Stats, UrlEncoded, ValueKind, Xml, detect, select,
};

use crate::compare::{without_control_byte, without_open_end, without_trailing_byte};

const DEPTH_LOST: &str = "depth-lost";
pub(super) const EIGHTH_LAYER: &str = "eighth-layer";
const EMPTY_PART: &str = "empty-part";
const LONG_NAME: &str = "long-name";
pub(super) const LONG_VALUE_PARTS: &str = "long-value-parts";
const NAME_RESTORED: &str = "name-restored";
const NOSQL_PREFIX: &str = "nosql-prefix";
const VALUE_NOT_LOST: &str = "value-not-lost";

pub(crate) const IDS: &[&str] = &[
    DEPTH_LOST,
    EIGHTH_LAYER,
    EMPTY_PART,
    LONG_NAME,
    LONG_VALUE_PARTS,
    NAME_RESTORED,
    NOSQL_PREFIX,
    VALUE_NOT_LOST,
];

// Entries of decoders. Their differences show inside requests too.
const CONFLUENCE_TRAILING_BYTE: &str = "confluence-trailing-byte";
const JSON_CONTROL_BYTE: &str = "json-control-byte";
const JSON_CUT_END: &str = "json-cut-end";
const JSON_EMPTY_NAME: &str = "json-empty-name";
const PERCENT_CUT_ESCAPE: &str = "percent-cut-escape";
const PERCENT_RAW_BYTE: &str = "percent-raw-byte";
const URL_CUT_ESCAPE: &str = "url-cut-escape";
const URL_RAW_BYTE: &str = "url-raw-byte";
const UTF16_HIGH_BYTE: &str = "utf16-high-byte";
const XML_AFTER_ERROR: &str = "xml-after-error";
const XML_REFERENCE_KEPT: &str = "xml-reference-kept";

/// All ids that a request can show.
pub(super) const OF_VALUES: [&str; 19] = [
    DEPTH_LOST,
    EIGHTH_LAYER,
    EMPTY_PART,
    LONG_NAME,
    LONG_VALUE_PARTS,
    NAME_RESTORED,
    NOSQL_PREFIX,
    VALUE_NOT_LOST,
    CONFLUENCE_TRAILING_BYTE,
    JSON_CONTROL_BYTE,
    JSON_CUT_END,
    JSON_EMPTY_NAME,
    PERCENT_CUT_ESCAPE,
    PERCENT_RAW_BYTE,
    URL_CUT_ESCAPE,
    URL_RAW_BYTE,
    UTF16_HIGH_BYTE,
    XML_AFTER_ERROR,
    XML_REFERENCE_KEPT,
];

const BASE64: &[u8] = b"#base64";
/// What stands for an entity with a system id.
pub(super) const ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";
/// So many values can be inside each other. The next one is not taken apart.
const LEVELS: usize = 8;
/// The same for C++.
const CPP_LEVELS: usize = 7;
/// Rust examines a longer value in parts of this length.
pub(super) const PART_BYTES: usize = 65_536;
/// C++ examines a part as soon as it has so many bytes.
pub(super) const CPP_PART_BYTES: usize = 16_384;
/// No part of C++ is longer, unless it gets the value at once.
const CPP_BUFFER_BYTES: usize = 65_536;
/// C++ leaves out each piece of a name that would bring it to this length.
const CPP_NAME_BYTES: usize = 65_536;
/// So many bytes from escapes are one piece at most.
const CPP_ESCAPED_BYTES: usize = 16;

/// The listed differences that may be used, and which of them were.
#[derive(Debug, Default)]
pub(super) struct Rules {
    pub(super) allowed: BTreeSet<&'static str>,
    pub(super) used: RefCell<BTreeSet<&'static str>>,
}

impl Rules {
    pub(super) fn new(allowed: BTreeSet<&'static str>) -> Self {
        Self {
            allowed,
            used: RefCell::default(),
        }
    }

    /// Whether the rule applies. It counts as used then.
    pub(super) fn uses(&self, id: &'static str) -> bool {
        let is_allowed = self.allowed.contains(id);
        if is_allowed {
            self.used.borrow_mut().insert(id);
        }
        is_allowed
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Leaf,
    /// It stands for a content that is not examined.
    Content,
    /// The text of a token without a signature. It is no value and has no record.
    Token,
}

/// A value that reaches the scanner. A long one is there as a whole.
///
/// What follows after `rescan` is only right for the values of Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Found {
    /// C++ can have another text than the name of a location.
    pub(super) location: Vec<u8>,
    pub(super) name: Vec<u8>,
    pub(super) value: Vec<u8>,
    pub(super) rescan: bool,
    pub(super) kind: Kind,
    /// The name that is tested and scanned.
    pub(super) key: Vec<u8>,
    /// The number of values around it.
    pub(super) depth: usize,
    pub(super) key_depth: u16,
    pub(super) binary: bool,
    /// The separator before a piece.
    pub(super) split: Option<Split>,
    /// The format of the outermost value.
    pub(super) root: Option<Format>,
    /// It comes from a value of the eighth layer, and C++ has this value as it is.
    pub(super) eighth_layer: bool,
}

impl Found {
    pub(super) fn place(&self) -> Option<Location> {
        crate::requests::location(std::str::from_utf8(&self.location).ok()?)
    }
}

/// What is the same for all values of a request.
#[derive(Clone, Copy)]
pub(super) struct About<'a> {
    pub(super) content_type: ContentType,
    pub(super) boundary: Option<&'a [u8]>,
    pub(super) samples: &'a dyn Samples,
    pub(super) learned: &'a dyn LearnedTypes,
}

/// In which pieces C++ gets a value.
#[derive(Clone, Copy)]
enum Pieces<'a> {
    /// Nothing here tells it. Then the value must be one that needs no decoding.
    Unknown,
    /// At once, whatever its length is.
    One,
    /// They end here.
    Ends(&'a [usize]),
}

/// Whether the last of these pieces is so long that C++ examines it at once. The end of the value
/// is then an empty piece of its own.
fn has_empty_end(ends: &[usize]) -> bool {
    let (last, before) = ends.split_last().unwrap_or((&0, &[]));
    let start = before.last().copied().unwrap_or_default();
    last.saturating_sub(start) >= CPP_PART_BYTES
}

/// Cuts at the ends of the pieces.
fn cut<'a>(bytes: &'a [u8], ends: &[usize]) -> Vec<&'a [u8]> {
    let starts = [0].into_iter().chain(ends.iter().copied());
    let pieces = starts.zip(ends).map(|(start, end)| bytes.get(start..*end));
    pieces.map(Option::unwrap_or_default).collect()
}

/// A value and where it stands.
#[derive(Clone, Copy)]
pub(super) struct Value<'a> {
    location: Location,
    /// `None`: it has no name of its own, not even an empty one.
    own: Option<&'a [u8]>,
    bytes: &'a [u8],
    /// The number of values around it, plus 1.
    level: usize,
    key_depth: u16,
    in_binary: bool,
    split: Option<Split>,
    below_multipart: bool,
    pieces: Pieces<'a>,
    /// See [`has_empty_end`].
    has_empty_end: bool,
    /// The next piece, if this value is Base64 in the first piece of another one. The decoder gets
    /// it as it is.
    after: Option<&'a [u8]>,
}

impl<'a> Value<'a> {
    pub(super) fn new(location: Location, own: Option<&'a [u8]>, bytes: &'a [u8]) -> Self {
        Self {
            location,
            own,
            bytes,
            level: 1,
            key_depth: 1_u16.saturating_add(own.is_some().into()),
            in_binary: false,
            split: None,
            below_multipart: false,
            pieces: Pieces::Unknown,
            has_empty_end: false,
            after: None,
        }
    }

    pub(super) fn body(bytes: &'a [u8], ends: &'a [usize]) -> Self {
        Self {
            pieces: Pieces::Ends(ends),
            has_empty_end: has_empty_end(ends),
            ..Self::new(Location::Body, None, bytes)
        }
    }

    /// Where its pieces end, if this is known.
    fn ends(&self) -> &'a [usize] {
        match self.pieces {
            Pieces::Ends(ends) => ends,
            Pieces::Unknown | Pieces::One => &[],
        }
    }

    fn inner<'b>(&self, own: &'b [u8], bytes: &'b [u8]) -> Value<'b> {
        Value {
            location: self.location,
            own: Some(own),
            bytes,
            level: self.level.saturating_add(1),
            key_depth: self.key_depth.saturating_add(1),
            in_binary: self.in_binary,
            split: None,
            below_multipart: self.below_multipart,
            pieces: Pieces::Unknown,
            has_empty_end: false,
            after: None,
        }
    }
}

/// Takes the values of one request apart, in their order.
pub(super) struct Walk<'a> {
    about: About<'a>,
    /// `None`: the values of Rust.
    rules: Option<&'a Rules>,
    /// The location and the names of the open values.
    names: Vec<Vec<u8>>,
    /// So many values are not open any more, but C++ still counts them.
    lost: usize,
    rescan: bool,
    /// The decoder of the outermost value that is open.
    root: Option<Format>,
    found: Vec<Found>,
    /// It has met something that it cannot follow.
    gave_up: bool,
}

/// What a decoder reports.
enum Item {
    /// Name, value, and where the pieces end in which C++ gets the value. No end: it is not known.
    Field(Vec<u8>, Vec<u8>, Vec<usize>),
    Skipped(Skipped),
    Entity(Vec<u8>),
}

#[derive(Default)]
struct Items(Vec<Item>);

impl Sink for Items {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.0
            .push(Item::Field(path.to_vec(), value.to_vec(), Vec::new()));
    }

    fn skipped(&mut self, what: Skipped, _bytes: u64) {
        self.0.push(Item::Skipped(what));
    }

    fn external_entity(&mut self, path: &[u8]) {
        self.0.push(Item::Entity(path.to_vec()));
    }
}

/// How a decoder ended.
struct Decoded {
    items: Vec<Item>,
    has_error: bool,
    /// Where it stopped before the end, counted from the start of its text.
    stopped_at: Option<usize>,
}

/// Decoding a value once counts for no limit here: Rust got through all of the request.
fn budget() -> Budget {
    Budget::new(Limits {
        body_bytes: u64::MAX,
        output_bytes: u64::MAX,
        ratio: u32::MAX,
        work_bytes: u64::MAX,
        ..Limits::default()
    })
}

fn run(mut decoder: impl Decoder, text: &[u8]) -> Option<Decoded> {
    let (mut items, mut budget) = (Items::default(), budget());
    decoder.push(text, &mut budget, &mut items).ok()?;
    let stopped_at = decoder.stopped_at().and_then(|at| usize::try_from(at).ok());
    let has_error = match decoder.finish(&mut budget, &mut items) {
        Outcome::Complete => false,
        Outcome::Malformed { .. } => true,
        Outcome::Incomplete(_) => return None,
    };
    Some(Decoded {
        items: items.0,
        has_error,
        stopped_at,
    })
}

fn decode(format: Format, text: &[u8], boundary: Option<&[u8]>) -> Option<Decoded> {
    match format {
        Format::ScreenedJson => run(ScreenedJson::new(), text),
        Format::SensorData => run(SensorData::new(), text),
        Format::Json => run(Json::new(b""), text),
        Format::Html => run(Html::new(), text),
        Format::Gzip => run(Gzip::new(), text),
        Format::Php => run(Php::new(), text),
        Format::GraphQl => run(GraphQl::new(), text),
        Format::Confluence => run(Confluence::new(), text),
        Format::Percent => run(Percent::new(), text),
        Format::Xml => run(Xml::new(), text),
        Format::Multipart => run(Multipart::new(boundary?), text),
        Format::Pdf => run(PdfTail::new(), text),
        Format::File(kind) => run(FileTail::new(kind), text),
        Format::Binary => run(BinaryText::new(), text),
        Format::UrlEncoded {
            separator,
            percent,
            plus,
        } => run(UrlEncoded::with_decoding(separator, percent, plus), text),
        Format::Delimited { separator, name } => run(Delimited::new(separator, name), text),
        Format::Pairs => run(Pairs::new(), text),
    }
}

impl<'a> Walk<'a> {
    pub(super) fn new(about: About<'a>, rules: Option<&'a Rules>) -> Self {
        Self {
            about,
            rules,
            names: Vec::new(),
            lost: 0,
            rescan: false,
            root: None,
            found: Vec::new(),
            gave_up: false,
        }
    }

    /// Examines values that belong together. Their location comes first in the list of names.
    pub(super) fn part(&mut self, location: Location, examine: impl FnOnce(&mut Self)) {
        self.names.push(location.name().into());
        examine(self);
        self.names.pop();
    }

    /// Like [`Walk::part`], for the segments of a path.
    pub(super) fn rescan(&mut self, location: Location, examine: impl FnOnce(&mut Self)) {
        self.rescan = true;
        self.part(location, examine);
        self.rescan = false;
    }

    /// The values in their order, or `None` if something was not understood.
    pub(super) fn finish(self) -> Option<Vec<Found>> {
        (!self.gave_up).then_some(self.found)
    }

    pub(super) fn uses(&self, id: &'static str) -> bool {
        self.rules.is_some_and(|rules| rules.uses(id))
    }

    /// The pairs of a query or a cookie. `+` stays.
    pub(super) fn pairs(
        &self,
        text: &[u8],
        separator: u8,
        percent: bool,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let options = (separator, percent, false);
        let decoded = match self.rules {
            Some(rules) => Some(pairs_of_cpp(text, options, (&[], false), rules)),
            None => run(UrlEncoded::with_decoding(separator, percent, false), text),
        };
        let items = decoded.map(|decoded| decoded.items).unwrap_or_default();
        let pairs = items.into_iter().filter_map(|item| match item {
            Item::Field(name, value, _) => Some((name, value)),
            Item::Skipped(_) | Item::Entity(_) => None,
        });
        pairs.collect()
    }

    /// The names after the location, joined with dots. An empty name adds nothing, but a dot comes
    /// also after an empty first one.
    fn name(&self) -> Vec<u8> {
        let mut full = Vec::new();
        for (at, name) in self.names.iter().skip(1).enumerate() {
            if at > 0 && !name.is_empty() {
                full.push(b'.');
            }
            full.extend_from_slice(name);
        }
        full
    }

    fn first_location(&self) -> Option<Location> {
        let first = std::str::from_utf8(self.names.first()?).ok()?;
        crate::requests::location(first)
    }

    fn report(&mut self, kind: Kind, value: Value<'_>, name: Vec<u8>, text: &[u8]) {
        let depth = value.level.saturating_sub(1);
        let key = if depth == 0 {
            value.own.unwrap_or_default().to_vec()
        } else {
            name.clone()
        };
        self.found.push(Found {
            location: self.names.first().cloned().unwrap_or_default(),
            name,
            value: text.to_vec(),
            rescan: self.rescan,
            kind,
            key,
            depth,
            key_depth: value.key_depth,
            binary: value.in_binary,
            split: value.split,
            root: self.root,
            eighth_layer: false,
        });
    }

    fn leaf(&mut self, value: Value<'_>, text: &[u8]) {
        let name = self.name();
        if !name.is_empty() || !text.is_empty() {
            self.report(Kind::Leaf, value, name, text);
        }
    }

    /// Notes a token without a signature. C++ and Rust have no record for it.
    pub(super) fn token(&mut self, name: &[u8], text: &[u8]) {
        if self.rules.is_none() {
            let value = Value::new(Location::Header, Some(name), text);
            self.report(Kind::Token, value, name.to_vec(), text);
        }
    }

    /// Examines a value. It calls itself for the values inside, at most [`LEVELS`] times.
    pub(super) fn value(&mut self, value: Value<'_>) {
        if value.level == 1 {
            self.root = None;
        }
        self.names.extend(value.own.map(<[u8]>::to_vec));
        let own = value.own.unwrap_or_default();
        let depth = if self.lost > 0 && self.uses(DEPTH_LOST) {
            value.level.saturating_add(self.lost)
        } else {
            value.level
        };
        let levels = match self.rules {
            None => LEVELS,
            Some(_) => CPP_LEVELS,
        };
        if depth > levels {
            if !own.is_empty() || !value.bytes.is_empty() {
                self.leaf(value, value.bytes);
                // C++ keeps the name of a value that it does not take apart.
                if self.uses(NAME_RESTORED) {
                    return;
                }
            }
        } else if !own.is_empty() || !value.bytes.is_empty() {
            let (before, name) = (self.found.len(), self.name());
            if self.examine(value, own, depth).is_none() {
                return;
            }
            if value.level > CPP_LEVELS {
                self.mark_eighth_layer(before, &name, value.bytes);
            }
        }
        if value.own.is_some() {
            self.names.pop();
        }
    }

    /// Marks what Rust has found in a value of the eighth layer, unless it is the value itself.
    /// This one is a leaf for C++ too.
    fn mark_eighth_layer(&mut self, before: usize, name: &[u8], bytes: &[u8]) {
        let found = self.found.get_mut(before..).unwrap_or_default();
        match found {
            // Nothing is left that could carry the mark.
            [] => self.gave_up = true,
            [one] if one.name == name && one.value == bytes => {}
            all => all.iter_mut().for_each(|one| one.eighth_layer = true),
        }
    }

    /// Steps 3 to 13 of the text. `None` if C++ does not take the name away.
    fn examine(&mut self, value: Value<'_>, own: &[u8], depth: usize) -> Option<()> {
        let location = value.location;
        if is_not_divided(location, value.level, &self.name()) {
            self.leaf(value, value.bytes);
            return Some(());
        }

        let is_parameter = matches!(location, Location::UrlParam | Location::RefererParam);
        let mut bytes = value.bytes;
        if depth == 1 && is_parameter && !own.is_empty() && matches!(bytes, b"" | b"=") {
            bytes = own;
        }
        let is_path = depth == 1 && location == Location::Url && bytes.starts_with(b"/");
        let mut value = value;
        let mut file = None;
        let (text_of_base64, end_of_text);
        let mut is_decoded = false;
        let is_cpp = self.rules.is_some();
        let is_long = bytes.len() > PART_BYTES && !(is_cpp && matches!(value.pieces, Pieces::One));
        // Rust tests each part of a long value, and C++ each of its pieces.
        let is_kept = |parts: &[&[u8]]| {
            let last = parts.len().saturating_sub(1);
            parts.iter().enumerate().all(|(at, part)| {
                let is_middle = at > 0 && at < last && value.level == 1 && value.key_depth == 1;
                is_middle || is_as_is(part, is_path)
            })
        };
        let mut is_tested = !is_long;
        match value.pieces {
            Pieces::Ends(ends @ [_, _, ..]) if is_cpp => {
                let pieces = cut(bytes, ends);
                let is_kept = is_kept(&pieces);
                let is_same = is_kept && (is_long || is_as_is(bytes, is_path));
                if !is_same && self.uses(LONG_VALUE_PARTS) {
                    if !is_kept {
                        return self.first_piece(value, &pieces);
                    }
                    is_tested = false;
                }
            }
            _ if is_long => {
                let parts: Vec<_> = bytes.chunks(PART_BYTES).collect();
                if !is_kept(&parts) {
                    self.parts(value, own, &parts);
                    return Some(());
                }
            }
            _ => {}
        }
        if is_tested && let Ok(test) = base64::test(bytes, is_path.into(), &mut budget()) {
            self.gave_up |= value.after.is_some() && !matches!(test.finding, Finding::AsIs);
            file = test.file;
            let slash: &[u8] = if is_path { b"/" } else { b"" };
            match test.finding {
                Finding::Single { value: text } => {
                    text_of_base64 = [slash, &text].concat();
                    bytes = &text_of_base64;
                    is_decoded = true;
                    if let Pieces::Ends(_) = value.pieces {
                        end_of_text = [bytes.len()];
                        value.pieces = Pieces::Ends(&end_of_text);
                    }
                    self.names.push(BASE64.into());
                }
                Finding::KeyValue { key, value: text } if !text.is_empty() => {
                    self.value(value.inner(&[slash, key].concat(), &text));
                    return Some(());
                }
                Finding::Dual { value: text, .. } if !text.is_empty() => {
                    self.value(value.inner(BASE64, &text));
                }
                _ => {}
            }
        }
        let is_closed = self.divide(value, own, bytes, file, is_decoded, depth);
        if is_closed.is_some() && is_decoded {
            self.names.pop();
        }
        is_closed
    }

    /// Examines a long value of Rust of which a part is Base64, the first one not. Each part is
    /// examined alone.
    fn parts(&mut self, value: Value<'_>, own: &[u8], parts: &[&[u8]]) {
        // This follows only what a field of a document can be.
        self.gave_up |= self.rules.is_some() || value.level == 1;
        for (at, part) in parts.iter().enumerate() {
            let Ok(test) = test(part, false) else {
                self.gave_up = true;
                return;
            };
            let first = stats(part);
            let name = self.name();
            let place = place(value, own, &name, value.level, true);
            let context = self.context(value.location);
            let choice = select(part, &first, &place, &context, &mut budget());
            self.gave_up |= at == 0 && !matches!(choice, Ok(None));
            let text = match test.finding {
                Finding::Single { value: text } if at > 0 => Some(text),
                Finding::KeyValue { key, value: text } if !text.is_empty() => {
                    self.gave_up |= at == 0;
                    self.value(value.inner(key, &text));
                    continue;
                }
                Finding::Dual { value: text, .. } if !text.is_empty() => {
                    self.value(value.inner(BASE64, &text));
                    None
                }
                Finding::Single { .. } => {
                    self.gave_up = true;
                    return;
                }
                _ => None,
            };
            let bytes = text.as_deref().unwrap_or(part);
            let stats = stats(bytes);
            self.gave_up |= stats.utf16.is_some();
            self.names.extend(text.is_some().then(|| BASE64.to_vec()));
            let _ = self.itself(value, bytes, &stats, bytes);
            if text.is_some() {
                self.names.pop();
            }
        }
    }

    /// C++ got a value in two pieces, and only the first one is Base64 with a key. So the decoder of
    /// the text in it gets the second piece as it is, and this piece is examined as well.
    fn first_piece(&mut self, value: Value<'_>, pieces: &[&[u8]]) -> Option<()> {
        let test = pieces.first().map(|first| test(first, false));
        let (
            [_, second],
            Some(Ok(base64::Test {
                finding: Finding::KeyValue { key, value: text },
                ..
            })),
        ) = (pieces, test)
        else {
            self.gave_up = true;
            return Some(());
        };
        self.gave_up |= text.is_empty() || !is_as_is(second, false) || value.has_empty_end;
        self.value(Value {
            after: Some(second),
            ..value.inner(key, &text)
        });
        self.itself(value, second, &stats(second), second)
    }

    /// Steps 5 to 13.
    fn divide(
        &mut self,
        value: Value<'_>,
        own: &[u8],
        bytes: &[u8],
        file: Option<oas_decode::FileType>,
        is_decoded: bool,
        depth: usize,
    ) -> Option<()> {
        let location = value.location;
        // The first part of a long value decides.
        let is_one = self.rules.is_some() && matches!(value.pieces, Pieces::One);
        let is_long = bytes.len() > PART_BYTES && !is_one;
        let first = bytes.get(..PART_BYTES).filter(|_| is_long);
        let first = first.unwrap_or(bytes);
        let stats = stats(first);
        let mut text = match stats.utf16 {
            Some(endian) if !is_long => self.utf16(bytes, endian),
            Some(_) => {
                self.gave_up = true;
                return Some(());
            }
            None => bytes.to_vec(),
        };
        let name = self.name();
        let place = Place {
            file,
            ..place(value, own, &name, depth, is_long)
        };
        let context = self.context(location);
        let choose = |bytes: &[u8], context: &Context<'_>| {
            let choice = select(bytes, &stats, &place, context, &mut budget());
            choice.ok().flatten()
        };
        let mut choice = choose(first, &context);
        if choice.is_none() && location == Location::Cookie && stats.percent {
            let unquote = |bytes: &[u8]| {
                let mut out = Vec::new();
                detect::unquote(bytes, true, &mut out);
                out
            };
            choice = choose(&unquote(first), &context);
            if choice.is_some() {
                text = unquote(&text);
                if let Some(endian) = self::stats(&text).utf16 {
                    text = self.utf16(&text, endian);
                }
            }
        }

        if value.level == 1 && choice.is_some() {
            self.root = choice.as_ref().map(|choice| choice.format);
        }
        // The name with an operator stands before the text.
        let has_operator = !is_long && detect::is_nosql_key(own);
        let with_name = |text: &[u8]| [own, b"=", text].concat();
        if has_operator && (choice.is_none() || self.uses(NOSQL_PREFIX)) {
            text = with_name(&text);
        } else if has_operator {
            self.leaf(value, &with_name(bytes));
        }

        let mut start = 0;
        if let Some(choice) = choice {
            let text_with_next;
            let mut of_decoder = text.get(choice.offset..).unwrap_or_default();
            let end = of_decoder.len();
            if let Some(after) = value.after {
                text_with_next = [of_decoder, after].concat();
                of_decoder = &text_with_next;
            }
            let Some(decoded) = self.decode(value, choice.format, of_decoder) else {
                self.gave_up = true;
                return Some(());
            };
            self.items(value, choice.format, decoded.items);
            if value.after.is_some() {
                // The error must be in the next piece, or C++ examines other texts.
                let is_after = decoded.stopped_at.is_none_or(|at| at >= end);
                self.gave_up |= has_operator || !decoded.has_error || !is_after;
                return Some(());
            }
            if !decoded.has_error {
                return Some(());
            }
            if is_decoded && self.uses(NAME_RESTORED) {
                // C++ takes a name away here, and one more at the end of the value.
                self.names.pop();
                if matches!(location, Location::UrlParam | Location::Body) {
                    self.names.pop();
                    self.names.push(BASE64.into());
                }
            }
            let is_form = location == Location::Body
                && value.level == 1
                && self.about.boundary.is_some()
                && !stats.space
                && stats.amp
                && stats.two_equal
                && !detect::has_bare_utf8(first);
            if value.ends().len() > 1 && self.uses(VALUE_NOT_LOST) {
                // C++ has forgotten the pieces before the one with the error.
                start = piece_with(value.ends(), decoded.stopped_at);
                if choice.format == Format::Multipart {
                    self.open_part(value, &text, start);
                }
            } else if is_form {
                let context = Context {
                    boundary: None,
                    ..context
                };
                if let Some(choice) = choose(first, &context) {
                    self.root = Some(choice.format);
                    let of_decoder = text.get(choice.offset..).unwrap_or_default();
                    let Some(decoded) = self.decode(value, choice.format, of_decoder) else {
                        self.gave_up = true;
                        return Some(());
                    };
                    self.items(value, choice.format, decoded.items);
                    if !decoded.has_error && !is_long {
                        return Some(());
                    }
                }
            }
        }
        self.gave_up |= value.after.is_some();
        self.itself(value, bytes, &stats, text.get(start..).unwrap_or_default())?;
        if value.has_empty_end && !own.is_empty() && self.uses(EMPTY_PART) {
            // The end has the name without what the text before it adds.
            let of_text = is_decoded.then(|| self.names.pop()).flatten();
            self.leaf(value, b"");
            self.names.extend(of_text);
        }
        Some(())
    }

    fn context(&self, location: Location) -> Context<'a> {
        Context {
            // C++ reads it from the list of names too.
            location: self.first_location().unwrap_or(location),
            content_type: self.about.content_type,
            boundary: self.about.boundary,
            samples: self.about.samples,
            learned: self.about.learned,
            long_values: LongValues::Parts,
            part_headers: PartHeaders::Ignored,
        }
    }

    /// Steps 11 to 13.
    fn itself(&mut self, value: Value<'_>, bytes: &[u8], stats: &Stats, text: &[u8]) -> Option<()> {
        if value.location != Location::Url && !bytes.is_empty() {
            let is_list = |byte: &u8| byte.is_ascii_alphanumeric() || b"_=-.,()%".contains(byte);
            let mut split = Split::Semicolon;
            // Whether an empty piece comes first.
            let mut has_empty = false;
            let mut pieces: Vec<(&[u8], &[u8])> = Vec::new();
            if stats.can_split_semicolon && stats.semicolon {
                let runs = bytes.split(|byte| *byte == b';' || !is_list(byte));
                pieces.extend(runs.map(|piece| (&b"sem"[..], piece)));
                let first = bytes.iter().find(|byte| **byte == b';' || is_list(byte));
                has_empty = first == Some(&b';');
            } else if stats.can_split_pipe && stats.pipe {
                let runs = bytes.split(|byte| *byte == b'|');
                pieces.extend(runs.map(|piece| (&b"pipe"[..], piece)));
                split = Split::Pipe;
                has_empty = bytes.starts_with(b"|");
            }
            if !pieces.is_empty() {
                self.gave_up |= bytes.len() > PART_BYTES;
                let pieces = pieces.into_iter().filter(|(_, piece)| !piece.is_empty());
                for (at, (own, piece)) in pieces.enumerate() {
                    self.value(Value {
                        split: (at > 0 || has_empty).then_some(split),
                        ..value.inner(own, piece)
                    });
                }
                return Some(());
            }
        }
        // There can be a match without a name and a value.
        let inner = detect::json_param(text).map(|inner| inner.unwrap_or_default());
        match inner {
            Some((b"", b"")) if self.uses(VALUE_NOT_LOST) => {}
            Some((b"", b"")) | None => {
                self.leaf(value, text);
                let is_parameter =
                    matches!(value.location, Location::UrlParam | Location::RefererParam);
                if value.level == 1
                    && is_parameter
                    && text.len() >= CPP_PART_BYTES
                    && self.uses(EMPTY_PART)
                {
                    // The end is an empty value for C++, and the name takes its place.
                    self.leaf(value, value.own.unwrap_or_default());
                }
                return Some(());
            }
            Some((own, inner)) => self.value(value.inner(own, inner)),
        }
        // C++ goes back without closing this value.
        if self.uses(DEPTH_LOST) {
            self.lost = self.lost.saturating_add(1);
        }
        (!self.uses(NAME_RESTORED)).then_some(())
    }

    fn items(&mut self, value: Value<'_>, format: Format, items: Vec<Item>) {
        for item in items {
            match item {
                Item::Field(own, bytes, ends) => self.value(Value {
                    pieces: match format {
                        Format::Json => Pieces::One,
                        _ if ends.is_empty() => Pieces::Unknown,
                        _ => Pieces::Ends(&ends),
                    },
                    has_empty_end: has_empty_end(&ends),
                    in_binary: value.in_binary || format == Format::Binary,
                    below_multipart: value.below_multipart
                        || (value.level == 1 && format == Format::Multipart),
                    ..value.inner(&own, &bytes)
                }),
                Item::Skipped(what) => {
                    let last: &[u8] = match what {
                        Skipped::Pdf => b"PDF",
                        Skipped::File(_) => b"BinaryFileSkip",
                        Skipped::SensorData => b"SENSOR_DATA",
                    };
                    self.names.push(last.into());
                    self.report(Kind::Content, value, self.name(), b"");
                    self.names.pop();
                }
                Item::Entity(path) => {
                    self.names.push(path);
                    // Its path is no name that is scanned.
                    let inside = Value {
                        level: 2,
                        key_depth: 1,
                        in_binary: false,
                        split: None,
                        ..value
                    };
                    self.report(Kind::Leaf, inside, self.name(), ENTITY);
                    self.names.pop();
                }
            }
        }
    }

    /// Decodes a text, with the listed differences of the decoder.
    fn decode(&self, value: Value<'_>, format: Format, text: &[u8]) -> Option<Decoded> {
        let boundary = self.about.boundary;
        let Some(rules) = self.rules else {
            return decode(format, text, boundary);
        };
        match format {
            Format::UrlEncoded {
                separator,
                percent,
                plus,
            } => Some(pairs_of_cpp(
                text,
                (separator, percent, plus),
                (value.ends(), value.has_empty_end),
                rules,
            )),
            Format::Percent => Some(percent_of_cpp(
                text,
                (value.ends(), value.has_empty_end),
                rules,
            )),
            Format::Json => {
                // C++ stops at the first control character in a string.
                if let Some(before) = without_control_byte(text)
                    && rules.uses(JSON_CONTROL_BYTE)
                {
                    let mut decoded = json_of_cpp(before, self.name().is_empty(), rules)?;
                    decoded.has_error = true;
                    return Some(decoded);
                }
                let mut decoded = json_of_cpp(text, self.name().is_empty(), rules)?;
                if decoded.has_error
                    && let Some(before) = without_open_end(text)
                    && !decode(format, &before, None)?.has_error
                    && rules.uses(JSON_CUT_END)
                {
                    decoded.has_error = false;
                }
                Some(decoded)
            }
            Format::Confluence => {
                let mut decoded = decode(format, text, None)?;
                if without_trailing_byte(text).is_some() && rules.uses(CONFLUENCE_TRAILING_BYTE) {
                    decoded.has_error = false;
                }
                Some(decoded)
            }
            Format::Multipart if value.ends().len() < 2 => {
                let mut decoded = decode(format, text, boundary)?;
                for item in &mut decoded.items {
                    // C++ divides the data at each CR.
                    if let Item::Field(_, data, ends) = item
                        && !data.contains(&b'\r')
                    {
                        ends.push(data.len());
                    }
                }
                Some(decoded)
            }
            Format::Xml => xml_of_cpp(text, rules),
            _ => decode(format, text, boundary),
        }
    }

    /// The data of a part that has no end, as far as C++ had it before the last piece of the body.
    fn open_part(&mut self, value: Value<'_>, text: &[u8], start: usize) {
        let Some(before) = text.get(..start) else {
            return;
        };
        let find = |text: &[u8], part: &[u8]| text.windows(part.len()).position(|w| w == part);
        let after = |text: &[u8], part: &[u8]| {
            let at = find(text, part)?.checked_add(part.len())?;
            text.get(at..).map(<[u8]>::to_vec)
        };
        // One part and one piece before the last are enough here.
        let data = after(before, b"\r\n\r\n").unwrap_or_default();
        let name = after(before, b"name=\"").unwrap_or_default();
        let name = name.split(|byte| *byte == b'"').next().unwrap_or_default();
        self.gave_up |= value.ends().len() != 2;
        if data.len() >= CPP_PART_BYTES {
            self.names.push(name.to_vec());
            self.leaf(value, &data);
            self.names.pop();
        }
    }

    fn utf16(&self, bytes: &[u8], endian: Endian) -> Vec<u8> {
        let has_high = bytes.iter().any(|byte| *byte >= 0x80);
        if has_high && self.uses(UTF16_HIGH_BYTE) {
            return utf16_of_cpp(bytes, endian);
        }
        detect::utf16_to_utf8(bytes, endian, &mut budget()).unwrap_or_default()
    }
}

fn test(part: &[u8], is_path: bool) -> Result<base64::Test<'_>, LimitKind> {
    base64::test(part, is_path.into(), &mut budget())
}

/// Whether the test for Base64 leaves the text as it is.
fn is_as_is(part: &[u8], is_path: bool) -> bool {
    test(part, is_path).is_ok_and(|test| match test.finding {
        Finding::AsIs => true,
        Finding::Single { .. } => false,
        Finding::KeyValue { value, .. } | Finding::Dual { value, .. } => value.is_empty(),
    })
}

fn place<'a>(
    value: Value<'_>,
    key: &'a [u8],
    name: &'a [u8],
    depth: usize,
    is_long: bool,
) -> Place<'a> {
    Place {
        depth: u8::try_from(depth).unwrap_or(u8::MAX),
        key_depth: value.key_depth,
        key,
        name,
        whole: !is_long,
        below_multipart: value.below_multipart,
        in_binary: value.in_binary,
        file: None,
    }
}

/// Step 3.
fn is_not_divided(location: Location, level: usize, name: &[u8]) -> bool {
    match name {
        b"x-chkp-csrf-token" => {
            location == Location::Body
                || (level == 1 && matches!(location, Location::Cookie | Location::Header))
        }
        b"__fn1522082288" => level == 1 && location == Location::Cookie,
        _ => false,
    }
}

fn stats(bytes: &[u8]) -> Stats {
    let mut text = Vec::new();
    detect::decode_entities(bytes, &mut text);
    Stats::of(&text)
}

/// The start of the piece in which a decoder stopped, or of the last piece.
fn piece_with(ends: &[usize], stopped_at: Option<usize>) -> usize {
    let mut start = 0;
    let (_, before_last) = ends.split_last().unwrap_or((&0, &[]));
    for end in before_last {
        if stopped_at.is_some_and(|at| at < *end) {
            break;
        }
        start = *end;
    }
    start
}

/// C++ takes both bytes of a unit as signed numbers, so a high byte sets all bits above it.
fn utf16_of_cpp(bytes: &[u8], endian: Endian) -> Vec<u8> {
    let signed = |byte: u8| i32::from(i8::from_ne_bytes([byte]));
    let mut out = Vec::new();
    for unit in bytes.as_chunks::<2>().0 {
        let (high, low) = match (endian, *unit) {
            (Endian::Big, [high, low]) | (Endian::Little, [low, high]) => (high, low),
        };
        let unit = (signed(high) << 8) | signed(low);
        let bits = unit.cast_unsigned();
        let byte = |bits: u32| bits.to_le_bytes().first().copied().unwrap_or_default();
        let rest = |shift: u32| 0x80 | (byte(bits >> shift) & 0x3f);
        match bits {
            0xfeff | 0xffff_feff => {} // The mark for the order of the bytes.
            0..0x80 => out.push(byte(bits)),
            0x80..0x800 => out.extend([0xc0 | byte(bits >> 6), rest(0)]),
            _ => out.extend([0xe0 | byte(bits >> 12), rest(6), rest(0)]),
        }
    }
    out
}

/// A text as C++ collects it. It writes a piece at its end, so it loses the last one if it stops.
/// A piece is a run of plain bytes or of escapes.
#[derive(Default)]
struct Collected {
    /// Without the pieces that are too long for a name.
    kept: Vec<u8>,
    all: Vec<u8>,
    piece: Vec<u8>,
    is_escaped: bool,
    /// Where the parts end that are long enough to be examined at once.
    ends: Vec<usize>,
    /// So many bytes wait for more.
    waiting: usize,
}

impl Collected {
    fn push(&mut self, byte: u8, is_escaped: bool) {
        if self.is_escaped != is_escaped {
            self.end();
        }
        self.is_escaped = is_escaped;
        self.piece.push(byte);
        if is_escaped && self.piece.len() >= CPP_ESCAPED_BYTES {
            self.end();
        }
    }

    fn end(&mut self) {
        if self.kept.len().saturating_add(self.piece.len()) < CPP_NAME_BYTES {
            self.kept.extend_from_slice(&self.piece);
        }
        let mut end = self.all.len();
        let mut left = self.piece.len();
        while left > 0 {
            let fits = left.min(CPP_BUFFER_BYTES.saturating_sub(self.waiting));
            left = left.saturating_sub(fits);
            end = end.saturating_add(fits);
            self.waiting = self.waiting.saturating_add(fits);
            if self.waiting >= CPP_PART_BYTES {
                self.ends.push(end);
                self.waiting = 0;
            }
        }
        self.all.append(&mut self.piece);
    }

    /// The value and the ends of its parts.
    fn value(mut self) -> (Vec<u8>, Vec<usize>) {
        if self.waiting > 0 {
            self.ends.push(self.all.len());
        }
        (self.all, self.ends)
    }

    /// What C++ has examined if the end never comes.
    fn without_end(self) -> Option<(Vec<u8>, Vec<usize>)> {
        let all = self.all.get(..*self.ends.last()?)?;
        Some((all.to_vec(), Vec::new()))
    }

    fn end_plain(&mut self) {
        if !self.is_escaped {
            self.end();
        }
    }
}

fn hex(byte: u8) -> Option<u8> {
    let digit = char::from(byte).to_digit(16)?;
    u8::try_from(digit).ok()
}

/// The byte of an escape at the start of the text.
fn escape(rest: &[u8]) -> Option<u8> {
    match rest {
        [b'%', high, low, ..] => hex(*high)?.checked_mul(16)?.checked_add(hex(*low)?),
        _ => None,
    }
}

/// An escape that the end cuts off.
fn is_cut(rest: &[u8]) -> bool {
    matches!(rest, [b'%']) || matches!(rest, [b'%', digit] if digit.is_ascii_hexdigit())
}

/// Whether C++ stops at this `%` because of a byte in the escape.
fn has_raw(rest: &[u8], is_raw: impl Fn(u8) -> bool) -> bool {
    match rest {
        [b'%', byte, ..] if is_raw(*byte) => true,
        [b'%', digit, byte, ..] => digit.is_ascii_hexdigit() && is_raw(*byte),
        _ => false,
    }
}

/// Whether C++ stops in a piece that is not the last one. Then it never ends the open field.
fn is_left_open(stopped_at: Option<usize>, ends: &[usize], has_empty_end: bool) -> bool {
    let (_, before_last) = ends.split_last().unwrap_or((&0, &[]));
    let is_before = |at| has_empty_end || before_last.last().is_some_and(|start| at < *start);
    stopped_at.is_some_and(is_before)
}

/// Entries `url-raw-byte`, `url-cut-escape` and `long-name`.
fn pairs_of_cpp(
    text: &[u8],
    (separator, percent, plus): (u8, bool, bool),
    (ends, has_empty_end): (&[usize], bool),
    rules: &Rules,
) -> Decoded {
    let is_raw = |byte: u8| !(b' '..=b'~').contains(&byte);
    let mut items = Vec::new();
    let (mut name, mut value) = (Collected::default(), Collected::default());
    let named = |name: &mut Collected| {
        let name = std::mem::take(name);
        let is_shorter = name.kept.len() < name.all.len();
        if is_shorter && rules.uses(LONG_NAME) {
            name.kept
        } else {
            name.all
        }
    };
    let (mut is_in_value, mut is_open) = (false, false);
    let mut stopped_at = None;
    let mut has_raw_byte = false;
    let mut at = 0_usize;
    while let Some(rest @ [byte, ..]) = text.get(at..) {
        is_open = true;
        let part = if is_in_value { &mut value } else { &mut name };
        if ends.contains(&at) {
            part.end_plain();
        }
        has_raw_byte |= is_raw(*byte);
        let is_in_escape = percent && has_raw(rest, is_raw);
        if (is_raw(*byte) || is_in_escape) && rules.uses(URL_RAW_BYTE) {
            if is_in_escape {
                part.end_plain();
            }
            has_raw_byte = true;
            stopped_at = Some(at);
            break;
        }
        if percent && is_cut(rest) && rules.uses(URL_CUT_ESCAPE) {
            part.end_plain();
            break;
        }
        let mut length = 1;
        if percent && let Some(byte) = escape(rest) {
            part.push(byte, true);
            length = 3;
        } else if *byte == separator {
            part.end();
            let (value, ends) = std::mem::take(&mut value).value();
            items.push(Item::Field(named(&mut name), value, ends));
            (is_in_value, is_open) = (false, false);
        } else if *byte == b'=' && !is_in_value {
            part.end();
            is_in_value = true;
        } else if *byte == b'+' && plus {
            part.push(b' ', true);
        } else {
            part.push(*byte, false);
        }
        at = at.saturating_add(length);
    }
    if at >= text.len() {
        name.end();
        value.end();
    }
    let last = if is_left_open(stopped_at, ends, has_empty_end) {
        value.without_end()
    } else {
        is_open.then(|| value.value())
    };
    if let Some((value, ends)) = last {
        items.push(Item::Field(named(&mut name), value, ends));
    }
    Decoded {
        items,
        has_error: has_raw_byte,
        stopped_at,
    }
}

/// Entries `percent-raw-byte` and `percent-cut-escape`.
fn percent_of_cpp(text: &[u8], (ends, has_empty_end): (&[usize], bool), rules: &Rules) -> Decoded {
    let is_raw = |byte: u8| !(b' '..0x80).contains(&byte);
    let mut out = Collected::default();
    let mut stopped_at = None;
    let mut at = 0_usize;
    while let Some(rest @ [byte, ..]) = text.get(at..) {
        if *byte == b'%' || ends.contains(&at) {
            out.end_plain();
        }
        if (is_raw(*byte) || has_raw(rest, is_raw)) && rules.uses(PERCENT_RAW_BYTE) {
            stopped_at = Some(at);
            break;
        }
        if is_cut(rest) && rules.uses(PERCENT_CUT_ESCAPE) {
            break;
        }
        let escaped = escape(rest);
        out.push(escaped.unwrap_or(*byte), escaped.is_some());
        at = at.saturating_add(if escaped.is_some() { 3 } else { 1 });
    }
    if at >= text.len() {
        out.end();
    }
    let text_of_all = if is_left_open(stopped_at, ends, has_empty_end) {
        out.without_end()
    } else {
        Some(out.value())
    };
    let field = text_of_all.map(|(value, ends)| Item::Field(Vec::new(), value, ends));
    Decoded {
        items: field.into_iter().collect(),
        has_error: text.iter().any(|byte| is_raw(*byte)),
        stopped_at,
    }
}

/// Entry `json-empty-name`: below an empty name at the top, a path begins with a dot.
fn json_of_cpp(text: &[u8], is_outermost: bool, rules: &Rules) -> Option<Decoded> {
    /// Stands for the empty name. JSON has no such byte in a name.
    const MARK: &[u8] = b"\x7f\x7f";
    let mut marked = Vec::new();
    let (mut open, mut is_string, mut is_name) = (0_usize, false, false);
    let mut rest = text;
    while let [byte, after @ ..] = rest {
        let mut next = after;
        match byte {
            b'\\' if is_string => {
                marked.push(*byte);
                let (escaped, after) = after.split_at_checked(1).unwrap_or((after, &[]));
                marked.extend_from_slice(escaped);
                rest = after;
                continue;
            }
            b'"' => {
                let is_empty = !is_string && after.starts_with(b"\"");
                if is_empty && open == 1 && is_name {
                    marked.push(b'"');
                    marked.extend_from_slice(MARK);
                    marked.push(b'"');
                    next = after.get(1..).unwrap_or_default();
                    rest = next;
                    continue;
                }
                is_string = !is_string;
            }
            b'{' | b'[' if !is_string => {
                open = open.saturating_add(1);
                is_name = *byte == b'{';
            }
            b'}' | b']' if !is_string => open = open.saturating_sub(1),
            b':' if !is_string => is_name = false,
            b',' if !is_string => is_name = open == 1 && text.starts_with(b"{"),
            _ => {}
        }
        marked.push(*byte);
        rest = next;
    }
    let mut decoded = decode(Format::Json, text, None)?;
    let with_mark = decode(Format::Json, &marked, None)?;
    if marked.len() == text.len() || with_mark.has_error != decoded.has_error {
        return Some(decoded);
    }
    for (item, marked) in decoded.items.iter_mut().zip(with_mark.items) {
        if let (Item::Field(name, ..), Item::Field(marked, ..)) = (item, marked)
            && let Some(below) = marked.strip_prefix(MARK)
            && below.starts_with(b".")
            && is_outermost
            && rules.uses(JSON_EMPTY_NAME)
        {
            *name = below.to_vec();
        }
    }
    Some(decoded)
}

/// Entries `xml-reference-kept` and `xml-after-error`. The text is changed so that it has the
/// fields of C++.
fn xml_of_cpp(text: &[u8], rules: &Rules) -> Option<Decoded> {
    let original = decode(Format::Xml, text, None)?;
    let mut changed = Vec::new();
    let mut rest = text;
    while let [byte, after @ ..] = rest {
        rest = after;
        let end = |sign: u8| after.iter().position(|byte| *byte == sign);
        match byte {
            b'&' if let Some(end) = end(b';')
                && let Some(name) = after.get(..end)
                && is_unknown_entity(name)
                && rules.uses(XML_REFERENCE_KEPT) =>
            {
                rest = after.get(end..).and_then(|rest| rest.get(1..))?;
            }
            b'<' if let Some((name, value)) = unquoted_attribute(after)
                && rules.uses(XML_AFTER_ERROR) =>
            {
                // The element is open, and the value is a text in it.
                changed.push(b'<');
                changed.extend_from_slice(name);
                changed.push(b'>');
                rest = value;
            }
            // C++ reads nothing after such a tag.
            b'<' if has_wrong_end(after) && rules.uses(XML_AFTER_ERROR) => break,
            _ => changed.push(*byte),
        }
    }
    let decoded = decode(Format::Xml, &changed, None)?;
    Some(Decoded {
        has_error: original.has_error,
        ..decoded
    })
}

fn is_unknown_entity(name: &[u8]) -> bool {
    let known: [&[u8]; 5] = [b"lt", b"gt", b"amp", b"quot", b"apos"];
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric();
    name.first().is_some_and(u8::is_ascii_alphabetic)
        && name.iter().all(is_name)
        && !known.contains(&name)
}

/// The name of an element, and what follows the `=` of its first attribute if that is no quote.
fn unquoted_attribute(tag: &[u8]) -> Option<(&[u8], &[u8])> {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric();
    let (name, rest) = tag.split_at_checked(tag.iter().position(|byte| !is_name(byte))?)?;
    let rest = rest.strip_prefix(b" ")?;
    let (attribute, rest) = rest.split_at_checked(rest.iter().position(|byte| !is_name(byte))?)?;
    let value = rest.strip_prefix(b"=")?;
    let is_open = !matches!(value.first(), None | Some(b'"' | b'\''));
    (is_open && !name.is_empty() && !attribute.is_empty()).then_some((name, value))
}

/// Whether a `/` that does not end the tag follows the name of an element.
fn has_wrong_end(tag: &[u8]) -> bool {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b':';
    let end = tag.iter().position(|byte| !is_name(byte));
    let rest = end.filter(|end| *end > 0).and_then(|end| tag.get(end..));
    matches!(rest, Some([b'/', byte, ..]) if *byte != b'>')
}
