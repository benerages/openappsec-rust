//! The known ways in which the C++ parsers differ from the decoders.
//!
//! Each rule rewrites the input so that its fields are what C++ finds in the original. A
//! difference is explained only if these are the fields of C++, so a field that is missing for
//! another reason is never explained.

use std::collections::{BTreeMap, BTreeSet};
use std::{iter, mem};

use super::Field;

pub const URL_RAW_BYTE: &str = "url-raw-byte";
pub const URL_CUT_ESCAPE: &str = "url-cut-escape";
pub const URL_PERCENT_SIGN: &str = "url-percent-sign";
pub const URL_NAME_SPACE: &str = "url-name-space";
pub const URL_LONG_NAME: &str = "url-long-name";
pub const JSON_ONE_BYTE: &str = "json-one-byte";
pub const JSON_EMPTY_NAME: &str = "json-empty-name";
pub const JSON_SURROGATE: &str = "json-surrogate";
pub const JSON_CONTROL_BYTE: &str = "json-control-byte";

pub const IDS: &[&str] = &[
    URL_RAW_BYTE,
    URL_CUT_ESCAPE,
    URL_PERCENT_SIGN,
    URL_NAME_SPACE,
    URL_LONG_NAME,
    JSON_ONE_BYTE,
    JSON_EMPTY_NAME,
    JSON_SURROGATE,
    JSON_CONTROL_BYTE,
];

#[derive(Debug)]
pub struct Rewritten {
    pub input: Vec<u8>,
    /// The rules that changed something.
    pub used: BTreeSet<&'static str>,
    /// What C++ keeps of the names that are too long for it, by the place of the field.
    long_names: BTreeMap<usize, Vec<u8>>,
    /// The last field, if C++ stopped inside it.
    cut: Option<Field>,
    /// Every outermost JSON name begins with a byte that does not belong to it.
    has_marks: bool,
}

/// Goes before the outermost JSON names. An empty name is then in the path like any other.
const MARK: u8 = b'x';

impl Rewritten {
    fn new(len: usize) -> Self {
        Self {
            input: Vec::with_capacity(len),
            used: BTreeSet::new(),
            long_names: BTreeMap::new(),
            cut: None,
            has_marks: false,
        }
    }

    fn uses(&mut self, id: &'static str, listed: &[&'static str]) -> bool {
        let is_listed = listed.contains(&id);
        if is_listed {
            self.used.insert(id);
        }
        is_listed
    }

    /// Makes the fields of the rewritten input the ones of C++.
    pub fn restore(&self, fields: &mut [Field]) {
        for (at, (name, _)) in fields.iter_mut().enumerate() {
            if self.has_marks && !name.is_empty() {
                name.remove(0);
            }
            if let Some(kept) = self.long_names.get(&at) {
                name.clone_from(kept);
            }
        }
        if let (Some(last), Some(cut)) = (fields.last_mut(), &self.cut) {
            last.clone_from(cut);
        }
    }

    fn field_ended(&mut self, at: usize, field: &mut Parts, listed: &[&'static str]) {
        field.name.end_piece();
        let name = mem::take(field).name;
        if name.is_shorter && self.uses(URL_LONG_NAME, listed) {
            self.long_names.insert(at, name.kept);
        }
    }

    /// C++ stops inside this field.
    fn field_cut(&mut self, field: Parts, listed: &[&'static str]) {
        // If the rule is not listed, the field stays whole and is not the one of C++.
        if !field.name.is_shorter || self.uses(URL_LONG_NAME, listed) {
            self.cut = Some((field.name.kept, field.value.kept));
        }
    }
}

/// C++ drops each piece of a name that would bring it to this length.
const CPP_NAME_BYTES: usize = 64 * 1024;
/// So many bytes from escapes are one piece at most.
const CPP_ESCAPED_BYTES: usize = 16;

/// A field as C++ collects it.
#[derive(Default)]
struct Parts {
    name: Part,
    value: Part,
    /// The name has ended.
    is_in_value: bool,
}

impl Parts {
    fn current(&mut self) -> &mut Part {
        if self.is_in_value {
            &mut self.value
        } else {
            &mut self.name
        }
    }

    fn name_ended(&mut self) {
        self.name.end_piece();
        self.is_in_value = true;
        self.value.has_no_limit = true;
    }
}

/// A name or value as C++ collects it. A piece is what stands between escapes in one chunk, the
/// bytes of escapes in a row, or a byte that C++ took for a part of an escape.
#[derive(Default)]
struct Part {
    kept: Vec<u8>,
    /// C++ still has these bytes in its hands. It loses them if it stops here.
    piece: Vec<u8>,
    is_escaped: bool,
    is_shorter: bool,
    has_no_limit: bool,
}

impl Part {
    fn push(&mut self, byte: u8, is_escaped: bool) {
        if self.is_escaped != is_escaped {
            self.end_piece();
        }
        self.is_escaped = is_escaped;
        self.piece.push(byte);
        if is_escaped && self.piece.len() >= CPP_ESCAPED_BYTES {
            self.end_piece();
        }
    }

    fn push_alone(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.end_piece();
            self.push(byte, false);
        }
        self.end_piece();
    }

    fn end_piece(&mut self) {
        let len = self.kept.len().saturating_add(self.piece.len());
        if self.has_no_limit || len < CPP_NAME_BYTES {
            self.kept.append(&mut self.piece);
        } else {
            self.is_shorter = true;
            self.piece.clear();
        }
    }

    /// The bytes of escapes are collected across chunks and beyond the start of a further escape.
    fn end_text(&mut self) {
        if !self.is_escaped {
            self.end_piece();
        }
    }
}

/// The rule by which C++ stops here, and whether this is in an escape.
fn url_stop(rest: &[u8]) -> Option<(&'static str, bool)> {
    let is_raw = |byte: &u8| !(b' '..=b'~').contains(byte);
    match rest {
        [byte, ..] if is_raw(byte) => Some((URL_RAW_BYTE, false)),
        [b'%'] => Some((URL_CUT_ESCAPE, true)),
        [b'%', digit] if digit.is_ascii_hexdigit() => Some((URL_CUT_ESCAPE, true)),
        [b'%', byte, ..] if is_raw(byte) => Some((URL_RAW_BYTE, true)),
        [b'%', digit, byte, ..] if digit.is_ascii_hexdigit() && is_raw(byte) => {
            Some((URL_RAW_BYTE, true))
        }
        _ => None,
    }
}

/// The byte of an escape with these digits.
pub fn escaped_byte(high: u8, low: u8) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let byte = digit(high)?.checked_mul(16)?.checked_add(digit(low)?)?;
    u8::try_from(byte).ok()
}

/// Rewrites URL-encoded input by the listed rules.
pub fn urlencoded(chunks: &[Vec<u8>], listed: &[&'static str]) -> Rewritten {
    let input = chunks.concat();
    let mut out = Rewritten::new(input.len());
    // How much is left after each chunk.
    let mut left = input.len();
    let mut ends = chunks
        .iter()
        .map(|chunk| {
            left = left.saturating_sub(chunk.len());
            left
        })
        .peekable();
    let mut fields = 0_usize;
    let mut field = Parts::default();
    // C++ skips spaces at the start of a name, and also after each decoded byte in it.
    let mut skips_spaces = true;
    let mut rest = &input[..];
    while let [byte, after @ ..] = rest {
        while ends.next_if(|left| *left >= rest.len()).is_some() {
            field.current().end_text();
        }
        if let Some((id, is_in_escape)) = url_stop(rest)
            && out.uses(id, listed)
        {
            if is_in_escape {
                field.current().end_text();
            }
            out.field_cut(field, listed);
            return out;
        }
        rest = after;
        match (byte, after) {
            (b' ', _) if !field.is_in_value && skips_spaces && out.uses(URL_NAME_SPACE, listed) => {
                continue;
            }
            (b'%', [sign @ (b'&' | b'+' | b'='), after @ ..])
                if (!field.is_in_value || *sign != b'=') && out.uses(URL_PERCENT_SIGN, listed) =>
            {
                out.input.extend_from_slice(match sign {
                    b'&' => b"%25%26",
                    b'+' => b"%25%2B",
                    _ => b"%25%3D",
                });
                field.current().push_alone(&[b'%', *sign]);
                skips_spaces = true;
                rest = after;
                continue;
            }
            (b'%', [high, low, after @ ..])
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                out.input.extend_from_slice(&[b'%', *high, *low]);
                field
                    .current()
                    .push(escaped_byte(*high, *low).unwrap_or_default(), true);
                skips_spaces = true;
                rest = after;
                continue;
            }
            // A sign that begins no escape. The rewritten input must not make one of it.
            (b'%', _) => {
                out.input.extend_from_slice(b"%25");
                field.current().push_alone(b"%");
                // C++ takes the next byte for a part of the escape.
                if let [next @ b' '..=b'~', after @ ..] = after
                    && !b"%&+".contains(next)
                    && (field.is_in_value || *next != b'=')
                {
                    out.input.push(*next);
                    field.current().push_alone(&[*next]);
                    skips_spaces = true;
                    rest = after;
                }
                continue;
            }
            (b'&', _) => {
                out.field_ended(fields, &mut field, listed);
                fields = fields.saturating_add(1);
                skips_spaces = true;
            }
            (b'=', _) if !field.is_in_value => field.name_ended(),
            (b'+', _) => {
                field.current().push(b' ', true);
                skips_spaces = true;
            }
            _ => {
                field.current().push(*byte, false);
                skips_spaces = false;
            }
        }
        out.input.push(*byte);
    }
    out.field_ended(fields, &mut field, listed);
    out
}

/// Rewrites JSON by the listed rules. `stopped` tells that C++ reported an error.
pub fn json(input: &[u8], stopped: bool, listed: &[&'static str]) -> Rewritten {
    let mut out = Rewritten::new(input.len());
    if stopped && input.len() == 1 && out.uses(JSON_ONE_BYTE, listed) {
        return out;
    }
    out.has_marks = listed.contains(&JSON_EMPTY_NAME);
    let mut names = Names::default();
    for token in tokens(input) {
        let place = names.next(token);
        if place == Place::BelowEmpty {
            out.uses(JSON_EMPTY_NAME, listed);
        }
        let start = out.input.len();
        let control = token
            .iter()
            .position(|byte| *byte < b' ')
            .filter(|_| stopped && token.starts_with(b"\""));
        if let Some(at) = control
            && out.uses(JSON_CONTROL_BYTE, listed)
        {
            // C++ stops here. The decoder reports no string without its end either.
            out.input.extend(token.iter().take(at));
            break;
        }
        let text = string_text(token).filter(|text| has_lone_surrogate(text));
        match text.and_then(cpp_text) {
            Some(text) if out.uses(JSON_SURROGATE, listed) => out.input.extend(quoted(&text)),
            _ => out.input.extend_from_slice(token),
        }
        if place == Place::Outermost && out.has_marks {
            out.input.insert(start.saturating_add(1), MARK);
        }
    }
    out
}

fn tokens(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    iter::from_fn(move || {
        let (token, after) = next_token(rest)?;
        rest = after;
        Some(token)
    })
}

/// Splits JSON after a string, a comment or a single byte.
pub fn next_token(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, after) = rest.split_first()?;
    let len = match rest {
        [b'"', ..] => string_len(after).saturating_add(2),
        [b'/', b'/', ..] => find(rest, b"\n"),
        [b'/', b'*', body @ ..] => find(body, b"*/").saturating_add(4),
        _ => 1,
    };
    Some(rest.split_at_checked(len).unwrap_or((rest, &[])))
}

/// What is between the quotes of a string. `None` for other tokens and without its end.
pub fn string_text(token: &[u8]) -> Option<&[u8]> {
    let after = token.strip_prefix(b"\"")?;
    let (text, end) = after.split_at_checked(string_len(after))?;
    (!end.is_empty()).then_some(text)
}

fn quoted(text: &[u8]) -> Vec<u8> {
    let mut out = vec![b'"'];
    for &byte in text {
        match byte {
            b'"' | b'\\' => out.extend([b'\\', byte]),
            ..b' ' => out.extend(format!("\\u{byte:04x}").bytes()),
            _ => out.push(byte),
        }
    }
    out.push(b'"');
    out
}

/// Follows the names in JSON up to the first byte that does not fit.
#[derive(Default)]
struct Names {
    /// The open objects and arrays, `true` for an object.
    levels: Vec<bool>,
    /// A string that comes next is a name.
    is_next: bool,
    /// The last outermost name is empty.
    is_empty: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// A name that begins a path.
    Outermost,
    /// A name that is not empty, somewhere below an outermost one that is.
    BelowEmpty,
    Other,
}

impl Names {
    fn next(&mut self, token: &[u8]) -> Place {
        match token {
            [b'{'] => {
                self.levels.push(true);
                self.is_next = true;
            }
            [b'['] => {
                self.levels.push(false);
                self.is_next = false;
            }
            [b'}' | b']'] => {
                self.levels.pop();
                self.is_next = false;
            }
            [b','] => self.is_next = self.levels.last() == Some(&true),
            [b':'] => self.is_next = false,
            [b'"', text @ ..] if self.is_next => {
                let is_empty = text == b"\"";
                if self.levels.iter().filter(|is_object| **is_object).count() == 1 {
                    self.is_empty = is_empty;
                    return Place::Outermost;
                }
                if self.is_empty && !is_empty {
                    return Place::BelowEmpty;
                }
            }
            _ => {}
        }
        Place::Other
    }
}

/// Length of what comes before `end`, or of everything.
fn find(data: &[u8], end: &[u8]) -> usize {
    data.windows(end.len())
        .position(|part| part == end)
        .unwrap_or(data.len())
}

/// Length of a string without its quotes.
fn string_len(data: &[u8]) -> usize {
    let mut is_escaped = false;
    data.iter()
        .position(|&byte| {
            let ends = byte == b'"' && !is_escaped;
            is_escaped = byte == b'\\' && !is_escaped;
            ends
        })
        .unwrap_or(data.len())
}

/// The UTF-16 unit of `\uXXXX` and what follows it.
fn escaped_unit(data: &[u8]) -> Option<(u16, &[u8])> {
    let (digits, after) = data.strip_prefix(b"\\u")?.split_at_checked(4)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let digits = str::from_utf8(digits).ok()?;
    Some((u16::from_str_radix(digits, 16).ok()?, after))
}

/// The byte that a backslash and `name` stand for.
fn escaped_name(name: u8) -> Option<u8> {
    match name {
        b'"' | b'\\' | b'/' => Some(name),
        b'b' => Some(0x08),
        b'f' => Some(0x0c),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        _ => None,
    }
}

/// Decodes a string. `None` if an escape is not valid.
pub fn text(mut text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut units = Vec::new();
    loop {
        if let Some((unit, after)) = escaped_unit(text) {
            units.push(unit);
            text = after;
            continue;
        }
        out.extend(String::from_utf16_lossy(&units).bytes());
        units.clear();
        let Some((&byte, after)) = text.split_first() else {
            return Some(out);
        };
        text = after;
        if byte == b'\\' {
            let (&name, after) = after.split_first()?;
            out.push(escaped_name(name)?);
            text = after;
        } else {
            out.push(byte);
        }
    }
}

/// Whether the string has a surrogate without its partner. `false` also if an escape is not valid:
/// neither side goes on after it.
fn has_lone_surrogate(mut text: &[u8]) -> bool {
    let mut is_lone = false;
    while let Some((_, after)) = text.split_first() {
        text = match (escaped_unit(text), text) {
            (Some((0xd800..=0xdbff, after)), _) => match escaped_unit(after) {
                Some((0xdc00..=0xdfff, after)) => after,
                _ => {
                    is_lone = true;
                    after
                }
            },
            (Some((unit, after)), _) => {
                is_lone |= (0xdc00..=0xdfff).contains(&unit);
                after
            }
            (None, [b'\\', name, after @ ..]) if escaped_name(*name).is_some() => after,
            (None, [b'\\', ..]) => return false,
            _ => after,
        };
    }
    is_lone
}

/// How C++ decodes a string that has a surrogate without its partner. `None` if the result is not
/// defined.
fn cpp_text(mut text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((&byte, after)) = text.split_first() {
        if byte != b'\\' {
            out.push(byte);
            text = after;
            continue;
        }
        let Some((unit, after)) = escaped_unit(text) else {
            // After a shift the string can end here, then C++ reads its closing quote.
            let (&name, after) = after.split_first().unwrap_or((&b'"', &[]));
            if name == b'u' {
                return None;
            }
            out.push(escaped_name(name).unwrap_or(b'?'));
            text = after;
            continue;
        };
        text = after;
        let (first, second) = match (unit, escaped_unit(after)) {
            // C++ takes any second unit as the partner.
            (0xd800..=0xdbff, Some((second, after))) => {
                text = after;
                (unit, Some(0xdc00 | (second & 0x3ff)))
            }
            // C++ drops the byte that follows.
            (0xd800..=0xdbff, None) => {
                out.push(b'?');
                text = after.get(1..).unwrap_or_default();
                continue;
            }
            // The three bytes UTF-8 would have for this number.
            (0xdc00..=0xdfff, _) => {
                let last = |bits: u16| 0x80 | u8::try_from(bits & 0x3f).unwrap_or_default();
                out.extend([0xed, last(unit >> 6), last(unit)]);
                continue;
            }
            _ => (unit, None),
        };
        let decoded = char::decode_utf16([first].into_iter().chain(second));
        out.extend(decoded.filter_map(Result::ok).collect::<String>().bytes());
    }
    Some(out)
}
