//! Whole requests. The answers are from the C++ agent.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use flate2::read::GzDecoder;
use oas_decode::{Leaf, LimitKind, Limits, Location, Skipped, Window};
use oas_engine::{Engine, Inspection, Model, NoExceptions, Report, RequestHead, Switches, Trace};
use oas_eval::compare::Allowed;
use oas_eval::compare_requests::{
    Compared, Level, PerConfidence, RequestResult, Setup, Summary, compare_request_with,
    replay_request,
};
use oas_eval::golden::read_lines;
use oas_eval::learned::TestLearned;
use oas_eval::oracle::OracleRequest;
use oas_eval::policy::TestPolicy;
use oas_eval::requests::RequestCase;

fn file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let model = File::open(file("../../testdata/waap.data.gz")).unwrap();
    let mut data = Vec::new();
    GzDecoder::new(model).read_to_end(&mut data).unwrap();
    Model::load(&data).unwrap()
});

type Bytes = Vec<u8>;
/// Location, full name and value.
type Row = (&'static str, Bytes, Bytes);

/// The values that reach the scanner. The parts of a long one are joined.
#[derive(Default)]
struct Values(Vec<Row>);

impl Trace for Values {
    fn value(&mut self, leaf: &Leaf<'_>, rescan: bool) {
        // Tests of the engine and the rules of the comparison look at the segments of a path.
        if rescan {
            return;
        }
        let (location, name) = (leaf.location.name(), leaf.name.to_vec());
        match (self.0.last_mut(), leaf.window) {
            (Some(last), Window::Middle | Window::Last) => {
                last.2.extend(leaf.value);
            }
            _ => self.0.push((location, name, leaf.value.to_vec())),
        }
    }

    fn content(&mut self, location: Location, name: &[u8], _: Skipped, _: bool) {
        self.0.push((location.name(), name.to_vec(), Vec::new()));
    }
}

fn ours(case: &RequestCase, data: &Data) -> Vec<Row> {
    inspect(case, data).0
}

fn inspect(case: &RequestCase, data: &Data) -> (Vec<Row>, Report) {
    let engine = Engine {
        model: &MODEL,
        learned: &data.learned,
        exceptions: &NoExceptions,
        limits: Limits::default(),
        switches: Switches::CPP,
        any_score: false,
    };
    let headers = case.headers.iter();
    let headers: Vec<_> = headers.map(|(name, value)| (&**name, &**value)).collect();
    let head = RequestHead {
        method: &case.method,
        uri: &case.uri,
        headers: &headers,
    };
    let mut values = Values::default();
    let mut inspection = Inspection::head(&engine, &head, &mut values);
    inspection.body(&case.body());
    let report = inspection.finish();
    assert!(report.is_complete());
    (values.0, report)
}

/// What a request holds, read in a simple way.
///
/// This knows only the forms that the explained requests have. It uses nothing of `oas_decode` and
/// nothing of the rules.
mod simple {
    use super::*;

    /// Without padding, and whatever the last bits are.
    const BASE64: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
    );
    /// The usual value of the header `intervention`.
    const CLEAN: &[u8] = b"<https://example.com/a>; level=\"warning\"";
    const ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";

    /// The headers that are examined with the values that they have here.
    const EXAMINED: [&str; 9] = [
        "x-monitor",
        "x-note",
        "x-data",
        "x-value",
        "x-list",
        "priority",
        "intervention",
        "x-newrelic-id",
        "x-ucbrowser-ua",
    ];

    pub fn request(case: &RequestCase) -> Vec<Row> {
        let mut all = Vec::new();
        uri(&mut all, &case.uri, "url", "url_param");
        let headers = case.headers.iter();
        let headers = headers.map(|(name, value)| (name.to_ascii_lowercase(), value));
        for (name, value) in headers.collect::<BTreeMap<_, _>>() {
            let name = String::from_utf8(name).unwrap();
            if name == "referer" {
                uri(&mut all, value, "referer", "referer_param");
            } else if name == "cookie" {
                for (name, value) in pairs(value, b';', false, false) {
                    let name = name.trim_ascii_start();
                    Field::new("cookie", Some(name)).examine(&value, &mut all);
                }
            } else if EXAMINED.contains(&&*name) && value != CLEAN {
                let field = Field::new("header", Some(name.as_bytes()));
                field.examine(value, &mut all);
            }
        }
        let multipart = case.headers.iter().any(|(_, value)| {
            let value = value.to_ascii_lowercase();
            value.starts_with(b"multipart/form-data; boundary=b")
        });
        let field = Field {
            is_form: multipart,
            ..Field::new("body", None)
        };
        field.examine(&case.body(), &mut all);
        all
    }

    fn uri(all: &mut Vec<Row>, uri: &[u8], base: &'static str, parameter: &'static str) {
        let at = uri.iter().position(|byte| *byte == b'?');
        let (path, query) = uri.split_at(at.unwrap_or(uri.len()));
        // `/edit/5;v=1` has a parameter, and `/view;w?a=1` has none.
        let text = |bytes| std::str::from_utf8(bytes).unwrap_or("-");
        if let Some((path, name)) = text(path).split_once(';') {
            if name.contains('=') {
                Field::new(base, None).examine(path.as_bytes(), all);
                let rest = &uri[path.len() + 1..];
                for (name, value) in pairs(rest, b'&', is_escaped(rest), false) {
                    Field::new(parameter, Some(&name)).examine(&value, all);
                }
            } else {
                Field::new(base, None).examine(uri, all);
            }
            return;
        }
        Field::new(base, None).examine(path, all);
        if let [_, query @ ..] = query {
            for (name, value) in pairs(query, b'&', is_escaped(query), false) {
                Field::new(parameter, Some(&name)).examine(&value, all);
            }
        }
    }

    #[derive(Clone)]
    struct Field {
        location: &'static str,
        names: Vec<Bytes>,
        depth: usize,
        is_form: bool,
    }

    impl Field {
        fn new(location: &'static str, name: Option<&[u8]>) -> Self {
            Self {
                location,
                names: name.into_iter().map(<[u8]>::to_vec).collect(),
                depth: 0,
                is_form: false,
            }
        }

        fn inner(&self, name: &[u8]) -> Self {
            let mut field = self.clone();
            field.names.push(name.to_vec());
            field.depth += 1;
            field
        }

        fn leaf(&self, value: &[u8], all: &mut Vec<Row>) {
            let mut name = self.names.first().cloned().unwrap_or_default();
            for more in self.names.iter().skip(1).filter(|name| !name.is_empty()) {
                name.push(b'.');
                name.extend(more);
            }
            if !name.is_empty() || !value.is_empty() {
                all.push((self.location, name, value.to_vec()));
            }
        }

        fn examine(&self, value: &[u8], all: &mut Vec<Row>) {
            let own = self.names.last().cloned().unwrap_or_default();
            if own.is_empty() && value.is_empty() {
                return;
            }
            if self.depth == 8 {
                return self.leaf(value, all);
            }
            let is_parameter = self.location.ends_with("_param");
            let mut value = value.to_vec();
            if self.depth == 0 && is_parameter && matches!(&*value, b"" | b"=") {
                value = own.clone();
            }
            let mut field = self.clone();
            if self.location == "url"
                && self.depth == 0
                && let Some((None, text)) = from_base64(&value[1..])
            {
                field.names.push(b"#base64".to_vec());
                value = [b"/", &*text].concat();
            }
            match from_base64(&value) {
                Some((None, text)) if is_too_similar(&value, &text) => {
                    self.inner(b"#base64").examine(&text, all);
                }
                Some((None, text)) => {
                    field.names.push(b"#base64".to_vec());
                    value = text;
                }
                Some((Some(key), text)) => return self.inner(&key).examine(&text, all),
                None => {}
            }

            if let Some(text) = from_utf16(&value) {
                return field.leaf(&text, all);
            }
            if self.location == "cookie" && value.windows(3).any(|bytes| bytes == b"%c1") {
                // It is decoded all the same, and the text is examined as well.
                let is_query = value.contains(&b'&');
                value = if is_query { value } else { unescape(&value) };
                if !is_query {
                    field.inner(b"").leaf(&value, all);
                }
            }
            let mut fields = field.fields(&value);
            if fields.is_none() && self.location == "cookie" {
                // The escapes of a cookie are decoded if this helps.
                let text = unescape(&value);
                if text.starts_with(b"[") {
                    fields = field.fields(&text);
                }
            }
            if fields.is_none()
                && let Some(pieces) = field.pieces(&value)
            {
                for (name, piece) in pieces {
                    field.inner(&name).examine(&piece, all);
                }
                return;
            }
            let has_operator = own.contains(&b'$') && b"])}".contains(own.last().unwrap());
            let with_name = [&*own, b"=", &value].concat();
            if has_operator {
                field.leaf(&with_name, all);
            }
            if let Some((fields, is_whole)) = fields {
                for (name, value) in fields {
                    if value == ENTITY {
                        let mut entity = field.clone();
                        entity.names.push(name);
                        entity.leaf(&value, all);
                    } else {
                        field.inner(&name).examine(&value, all);
                    }
                }
                if is_whole {
                    return;
                }
            } else if has_operator {
                return;
            }
            field.leaf(&value, all);
        }

        /// The fields in a value, and whether nothing else is in it.
        fn fields(&self, value: &[u8]) -> Option<(Vec<(Bytes, Bytes)>, bool)> {
            let one = |name: &[u8], value: &[u8]| (vec![(name.to_vec(), value.to_vec())], true);
            let has = |part: &[u8]| value.windows(part.len()).any(|bytes| bytes == part);
            let count = |byte: u8| value.iter().filter(|other| **other == byte).count();
            let is_xml_place = !self.location.contains("url") && !self.location.contains("referer");

            if value.starts_with(b"[%22") || value.starts_with(b"{%22") {
                return Some(one(b"", &unescape(value)));
            }
            if value.starts_with(b"[") || value.starts_with(b"{") {
                return json_fields(value);
            }
            if value.starts_with(b"s:") && value.ends_with(b"\";") {
                let text = php(value);
                return Some(text.map_or((Vec::new(), false), |text| one(b"String", text)));
            }
            let is_html = |tag: &&str| value[1..].starts_with(tag.as_bytes());
            let tags = ["script", "svg", "img", "iframe", "b"];
            if value.starts_with(b"<") && is_xml_place && !tags.iter().any(is_html) {
                return xml(value);
            }
            if self.is_form && self.depth == 0 && value.starts_with(b"--B") {
                return form(value).map(|fields| (fields, true));
            }
            // The query of a URL.
            let query = url_query(value);
            if let Some(query) = query {
                let is_clean = !has_raw(query);
                return Some((pairs(query, b'&', is_escaped(value), true), is_clean));
            }
            let has_space = value.iter().any(u8::is_ascii_whitespace);
            if count(b'&') > 0 && count(b'=') > 1 && (!has_space || self.is_cookie()) {
                let is_clean = !has_raw(value);
                let is_whole = is_clean && !(self.is_form && value.len() > 65_536);
                return Some((pairs(value, b'&', is_escaped(value), true), is_whole));
            }
            if has(b"%") && is_escaped(value) {
                return Some(one(b"", &unescape(value)));
            }
            // A name and JSON.
            if let Some(at) = value.iter().position(|byte| *byte == b'=')
                && (value[at + 1..].starts_with(b"{\"") || value[at + 1..].starts_with(b"[\""))
                && value[..at]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            {
                return Some(one(&value[..at], &value[at + 1..]));
            }
            None
        }

        /// The pieces of a list, without empty ones.
        fn pieces(&self, value: &[u8]) -> Option<Vec<(Bytes, Bytes)>> {
            if self.names == [b"commas"] {
                let pieces = value.split(|byte| *byte == b',');
                return Some(
                    pieces
                        .map(|piece| (b"comma".to_vec(), piece.to_vec()))
                        .collect(),
                );
            }
            // The reference stands for a `|`, but there is none in the text. So the only piece is the
            // text itself.
            if value == b"a&#124;b" {
                return Some(vec![(b"pipe".to_vec(), value.to_vec())]);
            }
            for (name, separator) in [("sem", b';'), ("pipe", b'|')] {
                let others: &[u8] = if separator == b';' {
                    b".-_,()=%"
                } else {
                    b":?.-_,]/()+= "
                };
                let is_list = |byte: &u8| {
                    byte.is_ascii_alphanumeric() || *byte == separator || others.contains(byte)
                };
                if self.location != "url" && value.contains(&separator) && value.iter().all(is_list)
                {
                    let pieces = value.split(|byte| *byte == separator);
                    let pieces = pieces.filter(|piece| !piece.is_empty());
                    let name = name.as_bytes();
                    let pieces = pieces.map(|piece| (name.to_vec(), piece.to_vec()));
                    return Some(pieces.collect());
                }
            }
            None
        }

        fn is_cookie(&self) -> bool {
            self.location == "cookie" && self.depth == 0
        }
    }

    /// Whether a query has a byte that must be escaped there.
    fn has_raw(text: &[u8]) -> bool {
        text.iter().any(|byte| !(b' '..=b'~').contains(byte))
    }

    /// Whether two digits follow each `%`. At the end one can be missing, or both.
    fn is_escaped(text: &[u8]) -> bool {
        let mut rest = text;
        while let Some(at) = rest.iter().position(|byte| *byte == b'%') {
            rest = &rest[at + 1..];
            let is_sign = rest.first() == Some(&b'%');
            if !is_sign && !rest.iter().take(2).all(u8::is_ascii_hexdigit) {
                return false;
            }
        }
        // `%c1` is no UTF-8.
        !text.windows(3).any(|bytes| bytes == b"%c1")
            && !text
                .iter()
                .any(|byte| b"\"<>[]{}|\\^` ".contains(byte) || !(33..127).contains(byte))
    }

    fn unescape(text: &[u8]) -> Bytes {
        let mut out = Vec::new();
        let mut at = 0;
        while at < text.len() {
            let digits = text.get(at + 1..at + 3).unwrap_or_default();
            let digits = std::str::from_utf8(digits).unwrap_or_default();
            let byte = u8::from_str_radix(digits, 16);
            if text[at] == b'%'
                && digits.len() == 2
                && let Ok(byte) = byte
            {
                out.push(byte);
                at += 3;
            } else {
                out.push(text[at]);
                at += 1;
            }
        }
        out
    }

    fn pairs(text: &[u8], separator: u8, percent: bool, plus: bool) -> Vec<(Bytes, Bytes)> {
        let decode = |text: &[u8]| {
            let mut text = text.to_vec();
            if plus {
                text.iter_mut()
                    .filter(|byte| **byte == b'+')
                    .for_each(|byte| *byte = b' ');
            }
            if percent { unescape(&text) } else { text }
        };
        let pairs = text.split(|byte| *byte == separator).map(|pair| {
            let mut parts = pair.splitn(2, |byte| *byte == b'=');
            let name = parts.next().unwrap();
            (decode(name), decode(parts.next().unwrap_or_default()))
        });
        pairs.collect()
    }

    fn url_query(value: &[u8]) -> Option<&[u8]> {
        let at = value.iter().position(|byte| *byte == b'?')?;
        let (path, query) = (&value[..at], &value[at + 1..]);
        let path = path.strip_prefix(b"https:/").unwrap_or(path);
        let is_path = |byte: &u8| byte.is_ascii_alphanumeric() || b"/.-_:;@\x05".contains(byte);
        (path.starts_with(b"/") && path.iter().all(is_path) && query.contains(&b'='))
            .then_some(query)
    }

    fn php(value: &[u8]) -> Option<&[u8]> {
        let rest = value.strip_prefix(b"s:")?;
        let at = rest.iter().position(|byte| *byte == b':')?;
        let length: usize = std::str::from_utf8(&rest[..at]).ok()?.parse().ok()?;
        let text = rest[at + 1..].strip_prefix(b"\"")?.strip_suffix(b"\";")?;
        // A quote inside is an error.
        (text.len() == length && !text.contains(&b'"')).then_some(text)
    }

    /// The fields up to an error, if the first 16 bytes look like JSON.
    fn json_fields(text: &[u8]) -> Option<(Vec<(Bytes, Bytes)>, bool)> {
        let start = &text[..text.len().min(16)];
        // Here a quote after two backslashes ends a string.
        let mut ends = start
            .windows(4)
            .filter(|bytes| bytes.starts_with(br#"\\""#));
        if ends.any(|bytes| !b" ,:]}".contains(&bytes[3])) {
            return None;
        }
        if let Some(fields) = json(text) {
            return Some((fields, true));
        }
        let end: &[u8] = if text[0] == b'{' { b"}" } else { b"]" };
        let mut cuts = (16..text.len()).rev();
        let fields = cuts.find_map(|cut| json(&[&text[..cut], end].concat()))?;
        Some((fields, false))
    }

    fn json(text: &[u8]) -> Option<Vec<(Bytes, Bytes)>> {
        // A byte from 0x80 on becomes a character that nobody uses, and then a byte again.
        let marked: String = text
            .iter()
            .map(|byte| match byte {
                0..0x80 => char::from(*byte),
                _ => char::from_u32(0xe000 + u32::from(*byte)).unwrap(),
            })
            .collect();
        let bytes = |text: &str| {
            let mut out = Vec::new();
            for char in text.chars() {
                match u32::from(char) {
                    code @ 0xe080..=0xe0ff => out.push((code - 0xe000) as u8),
                    _ => out.extend(char.to_string().bytes()),
                }
            }
            out
        };
        let value: serde_json::Value = serde_json::from_str(&marked).ok()?;
        let mut fields = Vec::new();
        let mut open = vec![(String::new(), value)];
        while let Some((name, value)) = open.pop() {
            let inner: Vec<_> = match value {
                serde_json::Value::Array(items) => {
                    items.into_iter().map(|item| (name.clone(), item)).collect()
                }
                serde_json::Value::Object(items) => {
                    let join = |own: &str| {
                        [&*name, own].join(if name.is_empty() || own.is_empty() {
                            ""
                        } else {
                            "."
                        })
                    };
                    items
                        .into_iter()
                        .map(|(own, item)| (join(&own), item))
                        .collect()
                }
                serde_json::Value::String(text) => {
                    fields.push((bytes(&name), bytes(&text)));
                    continue;
                }
                other => {
                    fields.push((bytes(&name), other.to_string().into()));
                    continue;
                }
            };
            open.extend(inner.into_iter().rev());
        }
        Some(fields)
    }

    fn form(text: &[u8]) -> Option<Vec<(Bytes, Bytes)>> {
        let find = |text: &[u8], part: &[u8]| text.windows(part.len()).position(|w| w == part);
        let mut fields = Vec::new();
        let mut rest = text;
        while !rest.starts_with(b"--B--") {
            let name = &rest[find(rest, b"name=\"")? + 6..];
            let name = &name[..find(name, b"\"")?];
            let data = &rest[find(rest, b"\r\n\r\n")? + 4..];
            let end = find(data, b"\r\n--B")?;
            fields.push((name.to_vec(), data[..end].to_vec()));
            rest = &data[end + 2..];
        }
        Some(fields)
    }

    /// Elements, attributes and texts. Of all errors it knows only the ones that occur here.
    fn xml(text: &[u8]) -> Option<(Vec<(Bytes, Bytes)>, bool)> {
        let mut fields = Vec::new();
        let mut rest = text;
        let mut is_whole = true;
        if let Some(document) =
            rest.strip_prefix(b"<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///c\">]>")
        {
            fields.push((Vec::new(), ENTITY.to_vec()));
            rest = document;
        }
        let path = |open: &[Element]| {
            let names: Vec<_> = open.iter().map(|element| &*element.name).collect();
            names.join(&b'.')
        };
        let mut open: Vec<Element> = Vec::new();
        while let Some(at) = rest.iter().position(|byte| *byte == b'<') {
            if let Some(last) = open.last_mut() {
                last.text.extend_from_slice(&rest[..at]);
            }
            let end = at + rest[at..].iter().position(|byte| *byte == b'>')?;
            let tag = &rest[at + 1..end];
            rest = &rest[end + 1..];
            if tag.starts_with(b"<") {
                return Some((fields, false));
            }
            if let Some(name) = tag.strip_prefix(b"/") {
                is_whole &= open.last().is_some_and(|open| open.name == name);
                let (value, is_right) = references(&open.last()?.text);
                is_whole &= is_right;
                if !value.is_empty() || !open.last()?.has_inner {
                    fields.push((path(&open), value));
                }
                open.pop();
                continue;
            }
            if let Some(last) = open.last_mut() {
                last.has_inner = true;
            }
            let is_end = |byte: &u8| !byte.is_ascii_alphanumeric() && *byte != b':';
            let (name, attribute) = tag.split_at(tag.iter().position(is_end).unwrap_or(tag.len()));
            open.push(Element {
                name: name.to_vec(),
                ..Element::default()
            });
            if let [b' ', attribute @ .., b'\''] = attribute {
                let mut parts = attribute.split(|byte| b"='".contains(byte));
                let name = parts.next().unwrap();
                let name = [&*path(&open), b".", name].concat();
                fields.push((name, parts.nth(1).unwrap().to_vec()));
            } else {
                is_whole &= attribute.is_empty();
            }
        }
        Some((fields, is_whole && open.is_empty() && rest.is_empty()))
    }

    #[derive(Default)]
    struct Element {
        name: Bytes,
        text: Bytes,
        has_inner: bool,
    }

    /// Decodes the references of a text. A `&` that begins none goes away with the name after it.
    fn references(text: &[u8]) -> (Bytes, bool) {
        let mut out = Vec::new();
        let mut is_right = true;
        if text.contains(&0) {
            is_right = false;
        }
        let text: Bytes = text.iter().copied().filter(|byte| *byte != 0).collect();
        let mut parts = text.split(|byte| *byte == b'&');
        out.extend(parts.next().unwrap());
        for part in parts {
            let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'#';
            let end = part
                .iter()
                .position(|byte| !is_name(byte))
                .unwrap_or(part.len());
            let (name, rest) = part.split_at(end);
            match (name, rest) {
                (b"lt", [b';', rest @ ..]) => out.extend([b"<", rest].concat()),
                (b"gt", [b';', rest @ ..]) => out.extend([b">", rest].concat()),
                (b"#60", [b';', rest @ ..]) => out.extend([b"<", rest].concat()),
                (b"#62", [b';', rest @ ..]) => out.extend([b">", rest].concat()),
                (_, [b';', ..]) => out.extend([b"&", part].concat()),
                _ => {
                    is_right = false;
                    out.extend(rest);
                }
            }
        }
        (out.trim_ascii().to_vec(), is_right)
    }

    /// Two bytes for each character, the lower one first.
    fn from_utf16(text: &[u8]) -> Option<Bytes> {
        let units = text.chunks(2);
        let highs = units.clone().filter(|unit| unit.get(1) == Some(&0)).count();
        if text.len() % 2 > 0 || highs < 3 || text.windows(2).any(|bytes| bytes == [0, 0]) {
            return None;
        }
        let mut out = Vec::new();
        for unit in units {
            let unit = u16::from_le_bytes([unit[0], unit[1]]);
            match unit {
                0..0x80 => out.push(unit as u8),
                0x80..0x800 => out.extend([0xc0 | (unit >> 6) as u8, 0x80 | (unit & 63) as u8]),
                _ => {
                    out.push(0xe0 | (unit >> 12) as u8);
                    out.extend([0x80 | (unit >> 6 & 63) as u8, 0x80 | (unit & 63) as u8]);
                }
            }
        }
        Some(out)
    }

    /// Base64 has more kinds of characters than a usual text. If it has not, both can be meant.
    fn is_too_similar(code: &[u8], text: &[u8]) -> bool {
        let entropy = |data: &[u8]| {
            let mut counts = [0_u32; 256];
            data.iter().for_each(|byte| counts[usize::from(*byte)] += 1);
            let counts = counts.into_iter().filter(|count| *count > 0);
            let shares = counts.map(|count| f64::from(count) / data.len() as f64);
            -shares.map(|share| share * share.log2()).sum::<f64>()
        };
        let padding = code.iter().filter(|byte| **byte == b'=').count() as f64;
        !text.is_empty() && !code.contains(&b',') && entropy(code) - entropy(text) + padding < 0.25
    }

    /// A key and the text, if the value is Base64 of a text.
    fn from_base64(value: &[u8]) -> Option<(Option<Bytes>, Bytes)> {
        let text = std::str::from_utf8(value).ok()?;
        // `None` for the text: it is binary.
        let decode = |code: &str| {
            let data = code.trim_end_matches('=');
            let padding = code.len() - data.len();
            let text = BASE64.decode(data).ok()?;
            let others = text
                .iter()
                .filter(|byte| !matches!(byte, b' '..=b'~' | b'\n' | b'\t'));
            let others = others.count();
            if code.len() < 8 || padding > 2 || text.len() < 5 {
                return None;
            }
            let is_text = others * 10 < text.len();
            let is_short = text.len() < 16 && others * 2 > text.len() && padding == 0;
            let is_word = is_short || is_too_similar(code.as_bytes(), &text);
            Some((text, is_text, is_word))
        };
        if let Some((_, code)) = text.split_once("base64,") {
            let (text, is_text, _) = decode(code)?;
            return Some((None, if is_text { text } else { Vec::new() }));
        }
        match decode(text) {
            Some((text, true, _)) => return Some((None, text)),
            Some((_, false, false)) => return Some((None, Vec::new())),
            _ => {}
        }
        let (key, code) = text.split_once('=')?;
        match decode(code) {
            Some((text, true, _)) => Some((Some(key.into()), text)),
            _ => None,
        }
    }
}

/// The entries that explain a request, and the ids of these requests.
type Entries = &'static [(&'static [&'static str], &'static [u64])];

/// What is expected for one file. All other requests are equal.
struct Expected {
    name: &'static str,
    requests: usize,
    equal: u64,
    doubtful: &'static [u64],
    depth: &'static [u64],
    layers: &'static [u64],
    explained: Entries,
    /// How many requests show an entry.
    of_entries: &'static [(&'static str, u64)],
    /// The requests over a limit that C++ blocks, for critical, high and medium.
    blocked_over_a_limit: [u64; 3],
    exit_code: u8,
}

const REQUEST: Expected = Expected {
    name: "request",
    requests: 5177,
    equal: 4932,
    doubtful: &[203, 204, 205, 3082, 3645, 3650, 3674],
    depth: &[213, 1875, 1876, 1877],
    layers: &[
        1855, 1857, 1858, 1859, 1860, 1861, 1862, 1863, 1864, 1865, 1866, 3091,
    ],
    explained: &[
        (&["eighth-layer"], &[3129]),
        (&["empty-part"], &[3675]),
        (&["json-empty-name"], &[3084]),
        (&["long-name"], &[3077, 3078, 3079]),
        (
            &["long-value-parts"],
            &[3083, 3655, 3663, 3666, 3668, 3671, 3673],
        ),
        (
            &["name-restored"],
            &[
                1585, 1586, 1741, 1854, 1856, 2532, 2533, 2536, 2537, 3716, 3871, 3903, 4128, 4213,
                4269, 4295, 5047, 5170,
            ],
        ),
        (
            &["nosql-prefix"],
            &[
                1886, 1887, 1891, 1892, 1896, 1897, 1901, 1902, 3678, 3681, 3682, 3723, 3728, 3746,
                3881, 3934, 3954, 4015, 4039, 4049, 4069, 4106, 4123, 4187, 4199, 4225, 4245, 4261,
                4355, 4366, 4384, 4409, 4428, 4438, 4462, 4489, 4534, 4559, 4600, 4636, 4667, 4732,
                4794, 4816, 4842, 4940, 5036, 5089, 5108, 5126, 5141,
            ],
        ),
        (
            &["percent-cut-escape"],
            &[
                782, 783, 784, 785, 786, 787, 788, 789, 798, 799, 800, 801, 802, 803, 804, 805,
                3055, 3688, 3689, 3705, 3714, 3788, 3790, 3816, 3829, 3836, 3894, 3920, 3933, 3939,
                3943, 3946, 3993, 4006, 4018, 4042, 4063, 4076, 4077, 4120, 4137, 4189, 4212, 4233,
                4255, 4264, 4321, 4441, 4447, 4487, 4514, 4592, 4613, 4640, 4656, 4701, 4724, 4789,
                4791, 4804, 4922, 4939, 4957, 4984, 5005, 5017, 5107, 5127, 5146, 5147, 5164,
            ],
        ),
        (&["percent-raw-byte"], &[1605]),
        (&["query-nul"], &[3059]),
        (&["url-cut-escape"], &[46, 47, 48, 3053]),
        (
            &["url-raw-byte"],
            &[
                3784, 3823, 3875, 3929, 4103, 4112, 4223, 4243, 4246, 4274, 4333, 4404, 4422, 4446,
                4493, 4563, 4627, 4736, 4881, 4909, 4931, 4935, 4949, 4991, 4998, 5152,
            ],
        ),
        (&["utf16-high-byte"], &[3138]),
        (&["value-not-lost"], &[3116]),
        (&["xml-after-error"], &[268, 4008, 4327, 4785]),
        (&["xml-reference-kept"], &[1575, 1711, 1712, 1713, 1714]),
        (&["long-value-parts", "value-not-lost"], &[3115]),
        (
            &["name-restored", "nosql-prefix"],
            &[4543, 4821, 4889, 4953],
        ),
        (&["name-restored", "value-not-lost"], &[4550]),
        (
            &["nosql-prefix", "percent-cut-escape"],
            &[3917, 4204, 4357, 4907],
        ),
        (&["nosql-prefix", "url-raw-byte"], &[3735, 4312, 4685, 4954]),
        (&["percent-cut-escape", "url-raw-byte"], &[4119]),
        (
            &["depth-lost", "name-restored", "nosql-prefix"],
            &[3996, 4491],
        ),
        (
            &["name-restored", "nosql-prefix", "value-not-lost"],
            &[3710, 3785, 4038, 4360, 4500, 4913, 5095, 5128],
        ),
        (
            &[
                "name-restored",
                "nosql-prefix",
                "url-raw-byte",
                "value-not-lost",
            ],
            &[3753],
        ),
    ],
    of_entries: &[
        ("depth-lost", 2),
        ("eighth-layer", 1),
        ("empty-part", 1),
        ("json-empty-name", 1),
        ("long-name", 3),
        ("long-value-parts", 8),
        ("name-restored", 34),
        ("nosql-prefix", 74),
        ("percent-cut-escape", 76),
        ("percent-raw-byte", 1),
        ("query-nul", 1),
        ("url-cut-escape", 4),
        ("url-raw-byte", 32),
        ("utf16-high-byte", 1),
        ("value-not-lost", 12),
        ("xml-after-error", 4),
        ("xml-reference-kept", 5),
    ],
    blocked_over_a_limit: [13, 13, 13],
    exit_code: 5,
};

const POLICY: Expected = Expected {
    name: "request_policy",
    requests: 700,
    equal: 666,
    doubtful: &[23],
    depth: &[],
    layers: &[],
    explained: &[(
        &["percent-cut-escape"],
        &[
            53, 72, 76, 120, 121, 144, 172, 227, 265, 277, 290, 302, 307, 356, 383, 401, 420, 435,
            444, 448, 463, 469, 493, 521, 532, 547, 548, 558, 561, 611, 648, 658, 669,
        ],
    )],
    of_entries: &[("percent-cut-escape", 33)],
    blocked_over_a_limit: [0, 0, 0],
    exit_code: 5,
};

const LEARNED: Expected = Expected {
    name: "request_learned",
    requests: 800,
    equal: 792,
    doubtful: &[],
    depth: &[],
    layers: &[],
    explained: &[
        (&["percent-cut-escape"], &[77, 554]),
        (&["percent-raw-byte"], &[387, 434, 442, 607, 625, 705]),
    ],
    of_entries: &[("percent-cut-escape", 2), ("percent-raw-byte", 6)],
    blocked_over_a_limit: [0, 0, 0],
    exit_code: 0,
};

/// Requests with a value that only repeats itself in the last layer. It is examined completely
/// (`deep.md`), so they are not over the limit any more. These are explained now, with the entries of
/// the table above.
const LEFT_THE_LIMIT: &[u64] = &[
    46, 47, 48, 782, 783, 784, 785, 786, 787, 788, 789, 798, 799, 800, 801, 802, 803, 804, 805,
    3053, 3055, 3688, 3689, 3705, 3714, 3788, 3790, 3816, 3829, 3836, 3894, 3917, 3920, 3933, 3939,
    3943, 3946, 3993, 4006, 4018, 4042, 4063, 4076, 4077, 4119, 4120, 4137, 4189, 4204, 4212, 4233,
    4255, 4264, 4321, 4357, 4441, 4447, 4487, 4514, 4592, 4613, 4640, 4656, 4701, 4724, 4789, 4791,
    4804, 4907, 4922, 4939, 4957, 4984, 5005, 5017, 5107, 5108, 5127, 5146, 5147, 5164,
];
/// These left the limit too. The first one repeats itself, and only its name is longer. The others
/// have eight layers, and nothing is left to decode in the last one.
const ALSO_LEFT: [u64; 5] = [3129, 1852, 1854, 1856, 3090];

/// One request with everything that is known about it.
struct Done {
    case: RequestCase,
    cpp: OracleRequest,
    compared: Compared,
}

struct Data {
    policy: Option<TestPolicy>,
    learned: TestLearned,
}

impl Data {
    fn of(name: &str) -> Self {
        let read = |file_name| std::fs::read(file("tests/golden").join(file_name)).unwrap();
        let policy = || TestPolicy::from_json(&read("policy.json")).unwrap();
        let learned = || TestLearned::from_json(&read("learned.json")).unwrap();
        Self {
            policy: (name == "request_policy").then(policy),
            learned: if name == "request_learned" {
                learned()
            } else {
                TestLearned::default()
            },
        }
    }

    fn setup(&self) -> Setup<'_> {
        Setup {
            model: &MODEL,
            learned: &self.learned,
            policy: self.policy.as_ref(),
        }
    }
}

/// Compares all requests of a file. The inputs of C++ must give the same scans and scores, also if
/// the requests differ.
fn compare(name: &str, data: &Data) -> Vec<Done> {
    let allowed = Allowed::read(&file("../../docs/differences")).unwrap();
    let cases: Vec<RequestCase> = read_lines(&format!("{name}.cases"));
    let answers: Vec<OracleRequest> = read_lines(&format!("{name}.oracle"));
    assert_eq!(cases.len(), answers.len());
    let pairs: Vec<_> = cases.into_iter().zip(answers).collect();
    // Four threads, each with a part of the file.
    let size = pairs.len().div_ceil(4);
    std::thread::scope(|scope| {
        let threads: Vec<_> = pairs
            .chunks(size)
            .map(|pairs| {
                scope.spawn(|| {
                    let setup = data.setup();
                    let done = pairs.iter().map(|(case, cpp)| {
                        assert_eq!(case.id, cpp.id);
                        for level in [Level::Scans, Level::Scores] {
                            let result = replay_request(case, cpp, &setup, level);
                            assert_eq!(result, RequestResult::Equal, "{name} {}", case.id);
                        }
                        Done {
                            compared: compare_request_with(
                                case,
                                cpp,
                                &allowed,
                                &setup,
                                Level::Verdict,
                            ),
                            case: case.clone(),
                            cpp: cpp.clone(),
                        }
                    });
                    done.collect::<Vec<_>>()
                })
            })
            .collect();
        let done = threads.into_iter().map(|thread| thread.join().unwrap());
        done.flatten().collect()
    })
}

fn check(expected: &Expected) -> Vec<Done> {
    let name = expected.name;
    let data = Data::of(name);
    let all = compare(name, &data);
    let mut results = BTreeMap::new();
    for (entries, ids) in expected.explained {
        let result = RequestResult::Explained(entries.iter().copied().collect());
        results.extend(ids.iter().map(|id| (*id, result.clone())));
    }
    for (ids, result) in [
        (expected.doubtful, RequestResult::DoubtfulParts),
        (expected.depth, RequestResult::OverALimit(LimitKind::Depth)),
        (
            expected.layers,
            RequestResult::OverALimit(LimitKind::Layers),
        ),
    ] {
        results.extend(ids.iter().map(|id| (*id, result.clone())));
    }

    let mut summary = Summary::default();
    for one in &all {
        let (id, found) = (one.case.id, &one.compared.result);
        let result = results.remove(&id).unwrap_or(RequestResult::Equal);
        assert_eq!(*found, result, "{name} {id}");
        let new = Some(&one.compared.verdicts);
        summary.add(id, "", found, &one.cpp.verdict, new, &BTreeSet::new());
        if let RequestResult::Explained(_) = found {
            assert_eq!(
                ours(&one.case, &data),
                simple::request(&one.case),
                "{name} {id}"
            );
        }
    }
    assert!(results.is_empty(), "{results:?}");
    assert_eq!(
        (all.len(), summary.equal),
        (expected.requests, expected.equal)
    );
    let entries: Vec<_> = summary.explained.iter().map(|(id, n)| (*id, *n)).collect();
    assert_eq!(entries, expected.of_entries);
    assert_eq!((summary.near_threshold, summary.unusable), (0, 0));
    // No request that C++ blocks passes, for none of the confidences.
    assert_eq!(summary.old_blocks_new_passes, PerConfidence::default());
    let blocked = summary.old_blocks_over_a_limit;
    let blocked = [blocked.critical, blocked.high, blocked.medium];
    assert_eq!(blocked, expected.blocked_over_a_limit);
    assert_eq!(summary.exit_code(), expected.exit_code);
    all
}

/// Of these requests, how many C++ blocks for each confidence, and how many of those Rust blocks.
fn blocked(all: &[Done], ids: &BTreeSet<u64>) -> ([usize; 3], [usize; 3]) {
    let chosen: Vec<_> = all
        .iter()
        .filter(|one| ids.contains(&one.case.id))
        .collect();
    assert_eq!(chosen.len(), ids.len());
    let count = |at: usize, with_ours: bool| {
        let is_blocked = |one: &&&Done| {
            one.cpp.verdict.as_array()[at] && (!with_ours || one.compared.verdicts.as_array()[at])
        };
        chosen.iter().filter(is_blocked).count()
    };
    (
        [0, 1, 2].map(|at| count(at, false)),
        [0, 1, 2].map(|at| count(at, true)),
    )
}

fn over_a_limit(expected: &Expected, left: &[u64]) -> BTreeSet<u64> {
    let ids = [expected.depth, expected.layers, left].concat();
    ids.into_iter().collect()
}

#[test]
fn request() {
    let all = check(&REQUEST);
    let mut before = over_a_limit(&REQUEST, LEFT_THE_LIMIT);
    before.extend(ALSO_LEFT);
    assert_eq!(before.len(), 102);
    // Rust blocks all that C++ blocks, also over the limit.
    assert_eq!(blocked(&all, &before), ([60, 70, 74], [60, 70, 74]));
    let still = over_a_limit(&REQUEST, &[]);
    assert_eq!(blocked(&all, &still), ([13, 13, 13], [13, 13, 13]));
    // C++ leaves the cut escape out. In 5108 it does not find it at all, because of the name.
    let cut = ["percent-cut-escape", "url-cut-escape"];
    let explained = REQUEST.explained.iter();
    let of_cut = explained.filter(|(entries, _)| cut.iter().any(|id| entries.contains(id)));
    let mut ids: BTreeSet<u64> = of_cut.flat_map(|(_, ids)| *ids).copied().collect();
    assert!(ids.insert(5108));
    assert!(ids.iter().eq(LEFT_THE_LIMIT));
    same_best(&all);
}

#[test]
fn request_policy() {
    let all = check(&POLICY);
    let ids: BTreeSet<u64> = POLICY.explained[0].1.iter().copied().collect();
    assert_eq!(blocked(&all, &ids), ([12, 16, 18], [12, 16, 18]));
    // The exception for the whole request names a parameter of the body.
    let of_body = &all[26];
    assert_eq!(of_body.case.id, 27);
    assert_eq!(of_body.compared.verdicts.as_array(), [true; 3]);
}

#[test]
fn request_learned() {
    check(&LEARNED);
}

/// The comparison looks at place, text and keywords of the best finding. Score and types have to be
/// the same as well.
fn same_best(all: &[Done]) {
    let data = Data::of("request");
    let mut compared = 0;
    for one in all
        .iter()
        .filter(|one| one.compared.result == RequestResult::Equal)
    {
        // The user limits are no part of the inspection.
        if one.cpp.limits.which.is_some() {
            continue;
        }
        let (_, report) = inspect(&one.case, &data);
        let mut pairs = vec![(&one.cpp.best.head, &report.best_after_head)];
        if one.cpp.stage2.end.is_some() {
            pairs.push((&one.cpp.best.body, &report.best));
        }
        for (cpp, ours) in pairs {
            let (Some(cpp), Some(ours)) = (cpp, ours) else {
                assert!(cpp.is_none() && ours.is_none(), "{}", one.case.id);
                continue;
            };
            let types: BTreeSet<_> = cpp.attack_types.iter().cloned().collect();
            assert_eq!(ours.attack_types, types, "{}", one.case.id);
            assert_eq!(ours.score.scored, cpp.after_filter, "{}", one.case.id);
            assert_eq!(ours.score.pairs, cpp.pairs, "{}", one.case.id);
            assert_eq!(ours.score.parts.len(), cpp.parts.len(), "{}", one.case.id);
            let distance = (ours.score.score - cpp.score).abs();
            assert!(distance <= 1e-9 * cpp.score, "{}", one.case.id);
            compared += 1;
        }
    }
    assert!(compared > 2000, "{compared}");
}
