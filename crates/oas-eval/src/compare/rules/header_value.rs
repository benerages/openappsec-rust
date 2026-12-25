//! Differences in header values. The headers of the parts of a multipart body and the header
//! `Content-Type` have the same ones.

use std::collections::BTreeSet;
use std::mem;

use super::url::escaped_byte;
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field};

pub(super) const INVALID_ESCAPE: &str = "header-invalid-escape";
pub(super) const QUOTED_SEMICOLON: &str = "header-quoted-semicolon";
pub(super) const EMPTY_FIELD: &str = "header-empty-field";

pub(crate) const IDS: &[&str] = &[INVALID_ESCAPE, QUOTED_SEMICOLON, EMPTY_FIELD];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    Some(Found {
        fields: find_fields(input, true),
        is_complete: true,
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    // C++ reports no error for any header value.
    if c.cpp_error {
        return BTreeSet::new();
    }
    explain_with(c.cpp, IDS, allowed, |rules| {
        cpp_fields(c.input, true, rules)
    })
}

/// Tells whether the rule with an id applies.
pub(super) type Rules<'a> = &'a dyn Fn(&str) -> bool;

/// The listed ones of `ids` that have an effect, if C++ found exactly the fields that `expected`
/// gives with all of them. Else none.
pub(super) fn explain_with(
    cpp: &[Field],
    ids: &[&'static str],
    allowed: &Allowed,
    expected: impl Fn(Rules<'_>) -> Vec<Field>,
) -> BTreeSet<&'static str> {
    let is_listed = |id: &str| allowed.contains(id);
    if expected(&is_listed) != cpp {
        return BTreeSet::new();
    }
    let has_effect = |id: &&str| expected(&|other| other != *id && is_listed(other)) != cpp;
    ids.iter().copied().filter(has_effect).collect()
}

/// The fields as `docs/behaviour/header.md` says. `plus` tells whether `+` is a space in values.
pub(super) fn find_fields(input: &[u8], plus: bool) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut rest = Some(input);
    while let Some(field) = rest {
        let from_name = field
            .split_at(field.iter().take_while(|b| is_space(**b)).count())
            .1;
        let (name, end) = until(from_name, b"=;");
        let (value, end) = match end {
            [b'=', b'"', quoted @ ..] => {
                let (value, ignored) = until(quoted, b"\"");
                (value, until(ignored, b";").1)
            }
            [b'=', value @ ..] => until(value, b";"),
            _ => (&[][..], end),
        };
        fields.push((text(name, false), text(value, plus)));
        rest = end.strip_prefix(b";");
    }
    fields
}

/// Splits before the first of these bytes.
fn until<'a>(data: &'a [u8], ends: &[u8]) -> (&'a [u8], &'a [u8]) {
    let len = data.iter().take_while(|byte| !ends.contains(byte));
    data.split_at(len.count())
}

fn text(mut text: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::new();
    while let [byte, after @ ..] = text {
        let escaped = match text {
            [b'%', high, low, after @ ..] => escaped_byte(*high, *low).map(|b| (b, after)),
            [b'+', after @ ..] if plus => Some((b' ', after)),
            _ => None,
        };
        let (byte, after) = escaped.unwrap_or((*byte, after));
        out.push(byte);
        text = after;
    }
    out
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// So many decoded bytes are one group in C++. Then it writes them.
const CPP_GROUP: usize = 16;

/// Where C++ is in a field.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    /// Before the first byte of the name.
    #[default]
    Start,
    Name,
    Value,
    Quoted,
    /// After the closing quote.
    Ignored,
}

/// A field as C++ collects it.
#[derive(Default)]
struct Open {
    place: Place,
    name: Vec<u8>,
    value: Vec<u8>,
    /// Decoded bytes that C++ has not written yet.
    group: Vec<u8>,
    /// The text of the name since its last start. C++ can write it again.
    since_start: Vec<u8>,
    /// It does so as soon as a further byte comes.
    writes_again: bool,
}

impl Open {
    fn is_in_value(&self) -> bool {
        matches!(self.place, Place::Value | Place::Quoted)
    }

    fn written(&mut self) -> &mut Vec<u8> {
        if self.is_in_value() {
            &mut self.value
        } else {
            &mut self.name
        }
    }

    fn write_group(&mut self) {
        let group = mem::take(&mut self.group);
        self.written().extend(group);
    }

    fn write(&mut self, text: &[u8]) {
        self.write_group();
        self.written().extend_from_slice(text);
        self.since_start.extend_from_slice(text);
    }

    fn write_decoded(&mut self, byte: u8) {
        self.group.push(byte);
        if self.group.len() >= CPP_GROUP {
            self.write_group();
        }
        self.since_start.clear();
    }

    /// Takes a `%` that begins no escape as text, mostly together with the byte after it.
    fn write_invalid(&mut self, text: &[u8]) {
        if self.is_in_value() {
            // What was decoded before stays in the group and so comes later.
            self.value.extend_from_slice(text);
        } else {
            self.write(text);
            self.writes_again = text.len() > 1;
        }
    }

    fn end(&mut self, fields: &mut Vec<Field>) {
        self.write_group();
        let field = mem::take(self);
        fields.push((field.name, field.value));
    }
}

/// What C++ makes of a header value under the given rules.
pub(super) fn cpp_fields(input: &[u8], plus: bool, applies: Rules<'_>) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut open = Open::default();
    let mut rest = input;
    let mut ends_after_decoded = false;
    while let [byte, after @ ..] = rest {
        rest = after;
        if open.place == Place::Start {
            if is_space(*byte) {
                continue;
            }
            open.place = Place::Name;
        }
        if mem::take(&mut open.writes_again) {
            open.name.extend_from_slice(&open.since_start);
        }
        match (open.place, *byte, after) {
            (Place::Ignored, b';', _) => open.end(&mut fields),
            (Place::Ignored, ..) => {}
            (_, b'%', [high, low, after @ ..]) if let Some(decoded) = escaped_byte(*high, *low) => {
                open.write_decoded(decoded);
                rest = after;
            }
            (_, b'%', _) if is_cut(after) && applies(INVALID_ESCAPE) => {
                ends_after_decoded = !open.group.is_empty();
                open.group.clear();
                break;
            }
            // The first digit is valid. The byte after it is an ordinary one, and a start.
            (_, b'%', [digit, after @ ..]) if digit.is_ascii_hexdigit() => {
                open.write(&[b'%', *digit]);
                open.since_start.clear();
                rest = after;
            }
            (_, b'%', [b'%', ..]) if applies(INVALID_ESCAPE) => open.write_invalid(b"%"),
            (_, b'%', [next, after @ ..]) if applies(INVALID_ESCAPE) => {
                open.write_invalid(&[b'%', *next]);
                rest = after;
            }
            (Place::Quoted, b'"', _) => {
                open.write_group();
                open.place = Place::Ignored;
            }
            (Place::Quoted, b';', _) if applies(QUOTED_SEMICOLON) => open.end(&mut fields),
            (Place::Name | Place::Value, b';', _) => open.end(&mut fields),
            (Place::Name, b'=', _) => {
                open.write_group();
                open.place = Place::Value;
                if let [b'"', after @ ..] = after {
                    open.place = Place::Quoted;
                    rest = after;
                }
            }
            (Place::Value | Place::Quoted, b'+', _) if plus => open.write_decoded(b' '),
            _ => open.write(&[*byte]),
        }
    }
    let has_empty_field =
        open.place == Place::Ignored || ends_after_decoded || !open.group.is_empty();
    open.end(&mut fields);
    if has_empty_field && applies(EMPTY_FIELD) {
        fields.push(Field::default());
    }
    fields
}

/// Whether an escape has only these bytes after the `%`, and the input ends.
fn is_cut(after: &[u8]) -> bool {
    match after {
        [] => true,
        [digit] => digit.is_ascii_hexdigit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Parser, decode};

    /// Both must agree on every row of these pieces.
    #[test]
    fn the_decoder_finds_the_same() {
        let args = Args::default();
        let mut rows = vec![Vec::new()];
        for _ in 0..5 {
            rows = rows
                .iter()
                .flat_map(|row| b"a4%+=;\" \x0b".map(|byte| [&row[..], &[byte]].concat()))
                .collect();
            for row in &rows {
                let found = find(&args, row).unwrap();
                let decoded = decode(Parser::HeaderValue, &args, &[row]);
                assert_eq!(found.fields, decoded.fields, "{}", row.escape_ascii());
                assert!(found.is_complete && decoded.outcome == Outcome::Complete);
            }
        }
    }

    /// Without a rule, the state machine must do what the decoder does.
    #[test]
    fn no_rule_is_no_difference() {
        let mut rows = vec![Vec::new()];
        for _ in 0..5 {
            rows = rows
                .iter()
                .flat_map(|row| b"a4%+=;\" ".map(|byte| [&row[..], &[byte]].concat()))
                .collect();
            for row in &rows {
                for plus in [false, true] {
                    let cpp = cpp_fields(row, plus, &|_| false);
                    assert_eq!(cpp, find_fields(row, plus), "{}", row.escape_ascii());
                }
            }
        }
    }

    #[test]
    fn each_rule_gives_the_fields_of_cpp() {
        for (id, input, fields) in [
            (EMPTY_FIELD, "a=\"b\"", &[("a", "b"), ("", "")][..]),
            (EMPTY_FIELD, "a=\"b\"x", &[("a", "b"), ("", "")]),
            (EMPTY_FIELD, "a=\"b\"x;", &[("a", "b"), ("", "")]),
            (EMPTY_FIELD, "a=1+", &[("a", "1 "), ("", "")]),
            (EMPTY_FIELD, "a%41", &[("aA", ""), ("", "")]),
            (EMPTY_FIELD, "a+", &[("a+", "")]),
            (
                EMPTY_FIELD,
                "a=+++++++++++++++",
                &[("a", "               "), ("", "")],
            ),
            (
                EMPTY_FIELD,
                "a=++++++++++++++++",
                &[("a", "                ")],
            ),
            (QUOTED_SEMICOLON, "a=\"b;c\"", &[("a", "b"), ("c\"", "")]),
            (INVALID_ESCAPE, "a=%;b=1", &[("a", "%;b=1")]),
            (INVALID_ESCAPE, "a=\"b%\"", &[("a", "b%\"")]),
            (INVALID_ESCAPE, "a=%41%zz", &[("a", "%zAz")]),
            (INVALID_ESCAPE, "a=%41%%42", &[("a", "%AB")]),
            (INVALID_ESCAPE, "ab%zcd=1", &[("ab%zab%zcd", "1")]),
            (INVALID_ESCAPE, "ab%41%zcd=1", &[("abA%z%zcd", "1")]),
            (INVALID_ESCAPE, "a%=1;b=2", &[("a%=a%=1", ""), ("b", "2")]),
            // Something has to follow before the name is written again.
            (INVALID_ESCAPE, "a%;", &[("a%;", "")]),
            (INVALID_ESCAPE, "a%z;", &[("a%za%z", ""), ("", "")]),
            (INVALID_ESCAPE, "%z%zb", &[("%z%z%z%z%zb", "")]),
            (INVALID_ESCAPE, "a=x%4", &[("a", "x")]),
            (INVALID_ESCAPE, "a%4", &[("a", "")]),
            (INVALID_ESCAPE, "a=%41%", &[("a", "")]),
            (INVALID_ESCAPE, "a=%41%4g", &[("a", "A%4g")]),
        ] {
            let fields: Vec<_> = fields
                .iter()
                .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
                .collect();
            let found = cpp_fields(input.as_bytes(), true, &|rule| rule == id);
            assert_eq!(found, fields, "{id}: {input}");
        }
        // The decoded byte is still in the group at the end. A cut escape drops it.
        for (input, value) in [("a=%41%z", "%zA"), ("a=%41%", ""), ("a=x%41%z%", "x%z")] {
            let all = cpp_fields(input.as_bytes(), true, &|_| true);
            let first = (b"a".to_vec(), value.as_bytes().to_vec());
            assert_eq!(all, [first, Field::default()], "{input}");
        }
    }
}
