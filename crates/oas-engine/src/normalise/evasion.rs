//! Finds and repairs broken escapes.

use regex::bytes::Regex;

use super::{copy_to, start};

/// Contains `%([g-zG-Z][0-9a-zA-Z]|[0-9a-zA-Z][g-zG-Z])`.
pub fn contains_invalid_hex(value: &[u8]) -> bool {
    let mut triples = value.windows(3);
    triples.any(|triple| matches!(triple, [b'%', a, b] if invalid_hex(*a, *b).is_some()))
}

/// Makes a valid escape of each one that `contains_invalid_hex` finds. Keeps the length.
pub fn fix_invalid_hex(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut rest = value;
    while let Some(after) = copy_to(b'%', rest, out) {
        out.push(b'%');
        rest = match after {
            [a, b, after @ ..] if let Some(byte) = invalid_hex(*a, *b) => {
                out.extend([hex_digit(byte >> 4), hex_digit(byte & 0x0F)]);
                after
            }
            _ => after,
        };
    }
}

/// What C++ makes of two letters or digits after a `%`. `None` if they are a valid escape, or
/// something else.
fn invalid_hex(a: u8, b: u8) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(36);
    let (a, b) = (digit(a)?, digit(b)?);
    if a < 16 && b < 16 {
        return None;
    }
    u8::try_from((a << 4).wrapping_add(b) & 0xFF).ok()
}

fn hex_digit(value: u8) -> u8 {
    let digit = char::from_digit(value.into(), 16);
    digit
        .and_then(|digit| u8::try_from(digit).ok())
        .unwrap_or_default()
}

/// The first of `unquoted` and `value` that contains `(?:^|[^%])(%[0-9a-f]%[0-9a-f])`. Only lower
/// case counts.
pub fn find_broken_utf8<'a>(value: &'a [u8], unquoted: &'a [u8]) -> Option<&'a [u8]> {
    [unquoted, value]
        .into_iter()
        .find(|text| has_broken_utf8(text))
}

fn has_broken_utf8(text: &[u8]) -> bool {
    let is_digit = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    let is_broken = |four: &[u8]| matches!(four, [b'%', a, b'%', b] if is_digit(a) && is_digit(b));
    text.get(..4).is_some_and(is_broken)
        || text
            .windows(5)
            .any(|five| matches!(five, [before, four @ ..] if *before != b'%' && is_broken(four)))
}

/// Joins `%a%b` to `%ab`.
pub fn fix_broken_utf8(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    // Where the `%` is that can lose the next one.
    let mut last = None;
    let mut before = 0_u8;
    for (at, &byte) in value.iter().enumerate() {
        if byte == b'%' {
            let distance = last.map(|last| at.saturating_sub(last));
            let next = value.get(at.saturating_add(1));
            if distance == Some(2)
                && before.is_ascii_hexdigit()
                && next.is_some_and(u8::is_ascii_hexdigit)
            {
                last = None;
                before = byte;
                continue;
            }
            if distance != Some(1) {
                last = Some(at);
            }
        }
        out.push(byte);
        before = byte;
    }
}

/// Has two or more escapes `%XX`.
pub fn has_percent_encoding(value: &[u8]) -> bool {
    // An escape has only one `%`, so two of them never overlap.
    let is_escape = |triple: &&[u8]| matches!(triple, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit());
    value.windows(3).filter(is_escape).nth(1).is_some()
}

/// Replaces `from` by `to`, from left to right. An empty `from` changes nothing. `from` is meant to
/// be a short, fixed text: at each byte, up to its whole length is compared.
pub fn replace_all(value: &[u8], from: &[u8], to: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let Some(&first) = from.first() else {
        out.extend_from_slice(value);
        return;
    };
    let mut rest = value;
    while let Some((&byte, after)) = rest.split_first() {
        if byte == first
            && let Some(after) = rest.strip_prefix(from)
        {
            out.extend_from_slice(to);
            rest = after;
        } else {
            out.push(byte);
            rest = after;
        }
    }
}

/// Replaces every match by the text `with`. A `$` in it has no meaning.
pub fn sub(pattern: &Regex, value: &[u8], with: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut end = 0;
    for found in pattern.find_iter(value) {
        out.extend_from_slice(value.get(end..found.start()).unwrap_or_default());
        out.extend_from_slice(with);
        end = found.end();
    }
    out.extend_from_slice(value.get(end..).unwrap_or_default());
}
