//! The known ways in which the C++ parsers differ from the decoders.
//!
//! Each rule rewrites the input so that the decoder finds in it what C++ finds in the original.
//! A difference is explained only if the decoder then finds the same fields as C++, so a field
//! that is missing for another reason is never explained.

use std::collections::BTreeSet;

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

/// How the fields in the rewritten input relate to the ones C++ found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    Equal,
    /// C++ stopped inside the last field and reports only its beginning, which can be empty.
    LastIsCut,
}

pub struct Rewritten {
    pub input: Vec<u8>,
    pub matches: Match,
    /// The rules that changed something.
    pub used: BTreeSet<&'static str>,
}

/// Rewrites URL-encoded input by the listed rules.
pub fn urlencoded(input: &[u8], listed: &[&'static str]) -> Rewritten {
    let mut out = Rewritten {
        input: Vec::with_capacity(input.len()),
        matches: Match::Equal,
        used: BTreeSet::new(),
    };
    let mut in_name = true;
    // C++ skips spaces at the start of a name, and also after each decoded byte in it.
    let mut skips_spaces = true;
    let mut rest = input;
    while let [byte, after @ ..] = rest {
        rest = after;
        if !(b' '..=b'~').contains(byte) && out.uses(URL_RAW_BYTE, listed) {
            out.matches = Match::LastIsCut;
            break;
        }
        match (byte, after) {
            (b' ', _) if in_name && skips_spaces && out.uses(URL_NAME_SPACE, listed) => {
                continue;
            }
            (b'%', [] | [b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'])
                if out.uses(URL_CUT_ESCAPE, listed) =>
            {
                out.matches = Match::LastIsCut;
                break;
            }
            (b'%', [sign @ (b'&' | b'+' | b'='), after @ ..])
                if (in_name || *sign != b'=') && out.uses(URL_PERCENT_SIGN, listed) =>
            {
                out.input.extend_from_slice(match sign {
                    b'&' => b"%25%26",
                    b'+' => b"%25%2B",
                    _ => b"%25%3D",
                });
                skips_spaces = true;
                rest = after;
                continue;
            }
            (b'%', [high, low, after @ ..])
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                out.input.extend_from_slice(&[b'%', *high, *low]);
                skips_spaces = true;
                rest = after;
                continue;
            }
            // A sign that begins no escape. The rewritten input must not make one of it.
            (b'%', [next, after @ ..]) if (b' '..=b'~').contains(next) && *next != b'%' => {
                out.input.extend_from_slice(&[b'%', b'2', b'5', *next]);
                (in_name, skips_spaces) = match next {
                    b'&' => (true, true),
                    b'=' => (false, false),
                    _ => (in_name, true),
                };
                rest = after;
                continue;
            }
            (b'%', _) => {
                out.input.extend_from_slice(b"%25");
                continue;
            }
            (b'&', _) => (in_name, skips_spaces) = (true, true),
            (b'=', _) => in_name = false,
            (b'+', _) => skips_spaces = true,
            _ => skips_spaces = false,
        }
        out.input.push(*byte);
    }
    out
}

/// C++ drops each piece of a name that would bring it to this length.
const CPP_NAME_BYTES: usize = 64 * 1024;

/// Whether `found` is what C++ can keep of the longer `name`.
pub fn is_kept_of_long_name(found: &[u8], name: &[u8]) -> bool {
    let mut left = name.iter();
    name.len() >= CPP_NAME_BYTES
        && found.len() < CPP_NAME_BYTES
        && found.iter().all(|byte| left.any(|other| other == byte))
}

/// Rewrites JSON by the listed rules. `stopped` tells that C++ reported an error.
pub fn json(input: &[u8], stopped: bool, listed: &[&'static str]) -> Rewritten {
    let mut out = Rewritten {
        input: Vec::with_capacity(input.len()),
        matches: Match::Equal,
        used: BTreeSet::new(),
    };
    if stopped && input.len() == 1 && out.uses(JSON_ONE_BYTE, listed) {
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
            && out.uses(JSON_CONTROL_BYTE, listed)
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
            Some(text) if out.uses(JSON_SURROGATE, listed) => {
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

impl Rewritten {
    fn uses(&mut self, id: &'static str, listed: &[&'static str]) -> bool {
        let is_listed = listed.contains(&id);
        if is_listed {
            self.used.insert(id);
        }
        is_listed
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
