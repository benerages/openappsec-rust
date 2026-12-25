//! Differences in JSON.

use std::collections::BTreeSet;

use super::Rewritten;
use crate::compare::{Allowed, Compared, Parser, decode};

const ONE_BYTE: &str = "json-one-byte";
const EMPTY_NAME: &str = "json-empty-name";
const SURROGATE: &str = "json-surrogate";
const CONTROL_BYTE: &str = "json-control-byte";

pub(crate) const IDS: &[&str] = &[ONE_BYTE, EMPTY_NAME, SURROGATE, CONTROL_BYTE];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let mut rewritten = rewrite(c.input, c.cpp_error, allowed);
    let expected = decode(Parser::Json, c.args, &[&rewritten.input]).fields;
    let mut fields = c.cpp.to_vec();
    if allowed.contains(EMPTY_NAME) {
        for ((path, _), (expected, _)) in fields.iter_mut().zip(&expected) {
            if path.strip_prefix(b".") == Some(expected) {
                path.remove(0);
                rewritten.used.insert(EMPTY_NAME);
            }
        }
    }
    rewritten.explains(&fields, &expected)
}

/// Rewrites the input by the listed rules. `stopped` tells that C++ reported an error.
fn rewrite(input: &[u8], stopped: bool, allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    if stopped && input.len() == 1 && out.uses(ONE_BYTE, allowed) {
        return out;
    }
    let mut rest = input;
    while let Some((_, after)) = rest.split_first() {
        let len = match rest {
            [b'"', ..] => string_len(after).saturating_add(2),
            [b'/', b'/', ..] => find(rest, b"\n"),
            [b'/', b'*', body @ ..] => find(body, b"*/").saturating_add(4),
            _ => 1,
        };
        let (token, after) = rest.split_at_checked(len).unwrap_or((rest, &[]));
        rest = after;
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
        // A string without its end is no value.
        let text = (token.len() == len)
            .then_some(token)
            .and_then(|token| token.strip_prefix(b"\"")?.strip_suffix(b"\""))
            .filter(|text| has_lone_surrogate(text));
        match text.and_then(cpp_text) {
            Some(text) if out.uses(SURROGATE, allowed) => {
                out.input.push(b'"');
                for byte in text {
                    if matches!(byte, b'"' | b'\\') {
                        out.input.push(b'\\');
                    }
                    out.input.push(byte);
                }
                out.input.push(b'"');
            }
            _ => out.input.extend_from_slice(token),
        }
    }
    out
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
            (None, [b'\\', name, after @ ..]) if b"\"\\/bfnrt".contains(name) => after,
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
            out.push(match name {
                b'"' | b'\\' | b'/' => name,
                b'b' => 0x08,
                b'f' => 0x0c,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'u' => return None,
                _ => b'?',
            });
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
