//! Differences in JSON.

use std::collections::BTreeSet;
use std::iter;

use super::{Rewritten, are_in_place};
use crate::compare::{Allowed, Compared, Field, fields};

const ONE_BYTE: &str = "json-one-byte";
const EMPTY_NAME: &str = "json-empty-name";
const SURROGATE: &str = "json-surrogate";
const CONTROL_BYTE: &str = "json-control-byte";
const CUT_END: &str = "json-cut-end";

pub(crate) const IDS: &[&str] = &[ONE_BYTE, EMPTY_NAME, SURROGATE, CONTROL_BYTE, CUT_END];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, c.cpp_error, allowed);
    let Some(mut expected) = fields::find(c.parser, c.args, &rewritten.input) else {
        return BTreeSet::new();
    };
    if c.cpp_error == expected.is_complete || !are_forms_of(c.cpp, &c.ours.fields, &rewritten.used)
    {
        return BTreeSet::new();
    }
    if allowed.contains(EMPTY_NAME) {
        for (path, _) in expected
            .fields
            .iter_mut()
            .filter(|(path, _)| !path.is_empty())
        {
            path.remove(0);
        }
    }
    rewritten.explains(c, &expected.fields)
}

/// Whether each field of C++ is equal to the one of the decoder at the same place, or in the form
/// of a used rule. Only a rule by which C++ stops explains that the decoder found more.
fn are_forms_of(cpp: &[Field], ours: &[Field], used: &BTreeSet<&str>) -> bool {
    let stops = used.contains(CONTROL_BYTE) || used.contains(ONE_BYTE);
    let is_form = |cpp: &[u8], ours: &[u8]| {
        cpp == ours
            || (used.contains(SURROGATE)
                && String::from_utf8_lossy(ours).contains(char::REPLACEMENT_CHARACTER))
    };
    let is_path = |cpp: &[u8], ours: &[u8]| {
        is_form(cpp, ours) || (used.contains(EMPTY_NAME) && cpp.strip_prefix(b".") == Some(ours))
    };
    are_in_place(cpp, ours, stops, |cpp, ours| {
        is_path(&cpp.0, &ours.0) && is_form(&cpp.1, &ours.1)
    })
}

/// Goes before the outermost names, if `EMPTY_NAME` is listed. An empty name is then in the path
/// like any other.
const MARK: u8 = b'x';

/// Rewrites the input by the listed rules. `stopped` tells that C++ reported an error.
fn rewrite(input: &[u8], stopped: bool, allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    let cut = without_open_end(input).filter(|_| !stopped);
    let input = match &cut {
        Some(before) if out.uses(CUT_END, allowed) => before,
        _ => input,
    };
    if stopped && input.len() == 1 && out.uses(ONE_BYTE, allowed) {
        return out;
    }
    let has_marks = allowed.contains(EMPTY_NAME);
    let mut names = Names::default();
    for token in tokens(input) {
        let place = names.next(token);
        if place == Place::BelowEmpty {
            out.uses(EMPTY_NAME, allowed);
        }
        let start = out.input.len();
        let control = token
            .iter()
            .position(|byte| *byte < b' ')
            .filter(|_| stopped && token.starts_with(b"\""));
        if let Some(at) = control
            && out.uses(CONTROL_BYTE, allowed)
        {
            // C++ stops here. The decoder reports no string without its end either.
            out.input.extend(token.iter().take(at));
            break;
        }
        let text = string_text(token).filter(|text| has_lone_surrogate(text));
        match text.and_then(cpp_text) {
            Some(text) if out.uses(SURROGATE, allowed) => out.input.extend(quoted(&text)),
            _ => out.input.extend_from_slice(token),
        }
        if place == Place::Outermost && has_marks {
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
pub(crate) fn next_token(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, after) = rest.split_first()?;
    let len = match rest {
        [b'"', ..] => string_len(after).saturating_add(2),
        [b'/', b'/', ..] => find(rest, b"\n"),
        [b'/', b'*', body @ ..] => find(body, b"*/").saturating_add(4),
        _ => 1,
    };
    Some(rest.split_at_checked(len).unwrap_or((rest, &[])))
}

/// The input before the first control character in a string.
pub(crate) fn without_control_byte(input: &[u8]) -> Option<&[u8]> {
    let mut start = 0_usize;
    for token in tokens(input) {
        let control = token.iter().position(|byte| *byte < b' ');
        if let Some(at) = control.filter(|_| token.starts_with(b"\"")) {
            return input.get(..start.saturating_add(at));
        }
        start = start.saturating_add(token.len());
    }
    None
}

/// The input without the comment or the string that its end cuts. A space stands for it, because
/// input of one byte has a rule of its own. The rest is complete only if this came after a complete
/// value.
pub(crate) fn without_open_end(input: &[u8]) -> Option<Vec<u8>> {
    let last = tokens(input).last()?;
    let is_open = match last {
        [b'"', ..] => string_text(last).is_none(),
        [b'/', b'*', body @ ..] => !body.ends_with(b"*/"),
        _ => false,
    };
    let before = input.strip_suffix(last).filter(|_| is_open)?;
    Some([before, b" "].concat())
}

/// What is between the quotes of a string. `None` for other tokens and without its end.
pub(crate) fn string_text(token: &[u8]) -> Option<&[u8]> {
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
pub(crate) fn text(mut text: &[u8]) -> Option<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(fields: &[(&[u8], &[u8])]) -> Vec<Field> {
        let fields = fields.iter();
        fields.map(|(a, b)| (a.to_vec(), b.to_vec())).collect()
    }

    #[test]
    fn each_json_field_of_cpp_needs_its_own_of_the_decoder() {
        let lone = "x\u{fffd}".as_bytes();
        let stop = CONTROL_BYTE;
        let (text, name) = (SURROGATE, EMPTY_NAME);
        for (cpp, found, rule, expected) in [
            (
                &[(&b"a"[..], &b"1"[..])][..],
                &[(&b"a"[..], &b"1"[..])][..],
                stop,
                true,
            ),
            (&[(b"a", b"x?")], &[(b"a", lone)], text, true),
            (&[(b"x?", b"1")], &[(lone, b"1")], text, true),
            (&[(b"a", b"x?")], &[(b"a", lone)], name, false),
            (&[(b"a", b"x?")], &[(b"a", b"x")], text, false),
            (&[(b"a", b"x?")], &[(b"b", lone)], text, false),
            (&[(b".a", b"1")], &[(b"a", b"1")], name, true),
            (&[(b".a", b"1")], &[(b"a", b"1")], text, false),
            (&[(b"a", b"1")], &[(b"a", b"1"), (b"b", b"2")], stop, true),
            (&[(b"a", b"1")], &[(b"a", b"1"), (b"b", b"2")], text, false),
            (&[(b"b", b"2")], &[(b"a", b"1"), (b"b", b"2")], stop, false),
            (&[(b"a", b"1"), (b"b", b"2")], &[(b"a", b"1")], stop, false),
        ] {
            let result = are_forms_of(&owned(cpp), &owned(found), &BTreeSet::from([rule]));
            assert_eq!(result, expected, "{cpp:?} {found:?} {rule}");
        }
    }
}
