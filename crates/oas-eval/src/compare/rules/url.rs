//! Differences in URL-encoded fields.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use super::Rewritten;
use crate::compare::{Allowed, Compared, Field, Parser, fields};

const RAW_BYTE: &str = "url-raw-byte";
const CUT_ESCAPE: &str = "url-cut-escape";
const PERCENT_SIGN: &str = "url-percent-sign";
const NAME_SPACE: &str = "url-name-space";
const LONG_NAME: &str = "url-long-name";

pub(crate) const IDS: &[&str] = &[RAW_BYTE, CUT_ESCAPE, PERCENT_SIGN, NAME_SPACE, LONG_NAME];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let used = explain_pieces(c, c.chunks, allowed);
    // A parser without arguments accepts only a case that has none.
    let has_args = c.args.check(Parser::Percent).is_err();
    if !used.is_empty() || !has_args {
        return used;
    }
    // The answers for cases with arguments are for the input as a whole, also if the case has
    // several pieces.
    explain_pieces(c, &[c.input.to_vec()], allowed)
}

/// Explains the answer of C++ if it got the input in these pieces.
fn explain_pieces(
    c: &Compared<'_>,
    chunks: &[Vec<u8>],
    allowed: &Allowed,
) -> BTreeSet<&'static str> {
    let kept = rewrite(chunks, c.args.url_encoded(), allowed);
    // C++ reports an error for a raw byte and for nothing else.
    if c.cpp_error != kept.rewritten.used.contains(RAW_BYTE) {
        return BTreeSet::new();
    }
    let Some(mut expected) = fields::find(c.parser, c.args, &kept.rewritten.input) else {
        return BTreeSet::new();
    };
    kept.restore(&mut expected.fields);
    kept.rewritten.explains(c, &expected.fields)
}

/// What C++ keeps of the fields.
struct Kept {
    /// The input with the same fields, but whole.
    rewritten: Rewritten,
    /// What C++ keeps of the names that are too long for it, by the place of the field.
    long_names: BTreeMap<usize, Vec<u8>>,
    /// The last field, if C++ stopped inside it.
    cut: Option<Field>,
}

impl Kept {
    /// Makes the fields of the rewritten input the ones of C++.
    fn restore(&self, fields: &mut [Field]) {
        for (at, (name, _)) in fields.iter_mut().enumerate() {
            if let Some(kept) = self.long_names.get(&at) {
                name.clone_from(kept);
            }
        }
        if let (Some(last), Some(cut)) = (fields.last_mut(), &self.cut) {
            last.clone_from(cut);
        }
    }

    fn field_ended(&mut self, at: usize, field: &mut Parts, allowed: &Allowed) {
        field.name.end_piece();
        let name = mem::take(field).name;
        if name.is_shorter && self.rewritten.uses(LONG_NAME, allowed) {
            self.long_names.insert(at, name.kept);
        }
    }

    /// C++ stops inside this field.
    fn field_cut(&mut self, field: Parts, allowed: &Allowed) {
        // If the rule is not listed, the field stays whole and is not the one of C++.
        if !field.name.is_shorter || self.rewritten.uses(LONG_NAME, allowed) {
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

/// C++ reports an error for such a byte and stops.
pub(crate) fn is_raw(byte: &u8) -> bool {
    !(b' '..=b'~').contains(byte)
}

/// The rule by which C++ stops here, and whether this is in an escape. Without `percent` there are
/// no escapes.
fn url_stop(rest: &[u8], percent: bool) -> Option<(&'static str, bool)> {
    match rest {
        [byte, ..] if is_raw(byte) => Some((RAW_BYTE, false)),
        _ if !percent => None,
        [b'%'] => Some((CUT_ESCAPE, true)),
        [b'%', digit] if digit.is_ascii_hexdigit() => Some((CUT_ESCAPE, true)),
        [b'%', byte, ..] if is_raw(byte) => Some((RAW_BYTE, true)),
        [b'%', digit, byte, ..] if digit.is_ascii_hexdigit() && is_raw(byte) => {
            Some((RAW_BYTE, true))
        }
        _ => None,
    }
}

/// The byte of an escape with these digits.
pub(crate) fn escaped_byte(high: u8, low: u8) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let byte = digit(high)?.checked_mul(16)?.checked_add(digit(low)?)?;
    u8::try_from(byte).ok()
}

/// Rewrites the input by the listed rules. The options are the separator, and whether `%XX` and `+`
/// are decoded.
fn rewrite(
    chunks: &[Vec<u8>],
    (separator, percent, plus): (u8, bool, bool),
    allowed: &Allowed,
) -> Kept {
    let input = chunks.concat();
    let mut kept = Kept {
        rewritten: Rewritten::with_capacity(input.len()),
        long_names: BTreeMap::new(),
        cut: None,
    };
    // How much is left after each chunk.
    let mut left = input.len();
    let mut ends = chunks
        .iter()
        .map(|chunk| {
            left = left.saturating_sub(chunk.len());
            left
        })
        .peekable();
    // Whether the byte is more than itself, in a name or in a value.
    let has_meaning = |byte: u8, is_in_value: bool| {
        byte == separator || (plus && byte == b'+') || (!is_in_value && byte == b'=')
    };
    let mut fields = 0_usize;
    let mut field = Parts::default();
    // C++ skips spaces at the start of a name, and also after each decoded byte in it.
    let mut skips_spaces = true;
    let mut rest = &input[..];
    while let [byte, after @ ..] = rest {
        while ends.next_if(|left| *left >= rest.len()).is_some() {
            field.current().end_text();
        }
        if let Some((id, is_in_escape)) = url_stop(rest, percent)
            && kept.rewritten.uses(id, allowed)
        {
            if is_in_escape {
                field.current().end_text();
            }
            kept.field_cut(field, allowed);
            return kept;
        }
        rest = after;
        match (byte, after) {
            (b' ', _)
                if !field.is_in_value
                    && skips_spaces
                    && kept.rewritten.uses(NAME_SPACE, allowed) =>
            {
                continue;
            }
            (b'%', [sign, after @ ..])
                if percent
                    && has_meaning(*sign, field.is_in_value)
                    && kept.rewritten.uses(PERCENT_SIGN, allowed) =>
            {
                let escaped = format!("%25%{sign:02X}");
                kept.rewritten.input.extend_from_slice(escaped.as_bytes());
                field.current().push_alone(&[b'%', *sign]);
                skips_spaces = true;
                rest = after;
                continue;
            }
            (b'%', [high, low, after @ ..])
                if percent && high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                kept.rewritten.input.extend_from_slice(&[b'%', *high, *low]);
                field
                    .current()
                    .push(escaped_byte(*high, *low).unwrap_or_default(), true);
                skips_spaces = true;
                rest = after;
                continue;
            }
            // A sign that begins no escape. The rewritten input must not make one of it.
            (b'%', _) if percent => {
                kept.rewritten.input.extend_from_slice(b"%25");
                field.current().push_alone(b"%");
                // C++ takes the next byte for a part of the escape.
                if let [next @ b' '..=b'~', after @ ..] = after
                    && *next != b'%'
                    && !has_meaning(*next, field.is_in_value)
                {
                    kept.rewritten.input.push(*next);
                    field.current().push_alone(&[*next]);
                    skips_spaces = true;
                    rest = after;
                }
                continue;
            }
            (byte, _) if *byte == separator => {
                kept.field_ended(fields, &mut field, allowed);
                fields = fields.saturating_add(1);
                skips_spaces = true;
            }
            (b'=', _) if !field.is_in_value => field.name_ended(),
            (b'+', _) if plus => {
                field.current().push(b' ', true);
                skips_spaces = true;
            }
            _ => {
                field.current().push(*byte, false);
                skips_spaces = false;
            }
        }
        kept.rewritten.input.push(*byte);
    }
    kept.field_ended(fields, &mut field, allowed);
    kept
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;
    use serde_json::json;

    use super::*;
    use crate::compare::{Consent, decode};

    /// The ids that explain what C++ makes of the input.
    fn explained(
        id: &'static str,
        args: &serde_json::Value,
        chunks: &[&[u8]],
        (name, value): (&[u8], &[u8]),
    ) -> BTreeSet<&'static str> {
        let args = serde_json::from_value(args.clone()).unwrap();
        let compared = Compared {
            parser: Parser::Urlencoded,
            input: &chunks.concat(),
            chunks: &chunks
                .iter()
                .map(|chunk| chunk.to_vec())
                .collect::<Vec<_>>(),
            args: &args,
            cpp: &[(name.to_vec(), value.to_vec())],
            cpp_error: id == RAW_BYTE,
            ours: &decode(Parser::Urlencoded, &args, chunks),
        };
        explain(&compared, &Allowed([(id, Consent::NotNeeded)].into()))
    }

    #[test]
    fn a_listed_rule_explains_the_same_forms_with_any_separator() {
        let long_name = [&[b'a'; CPP_NAME_BYTES][..], b"=1"].concat();
        for (separator, percent_sign, kept) in [
            ("&", &b"a=%&b"[..], &b"%&b"[..]),
            (";", b"a=%;b", b"%;b"),
            ("|", b"a=%|b", b"%|b"),
        ] {
            for (id, input, name, value) in [
                (RAW_BYTE, &b"a=\n"[..], &b"a"[..], &b""[..]),
                (CUT_ESCAPE, b"a=3%4", b"a", b"3"),
                (PERCENT_SIGN, percent_sign, b"a", kept),
                (NAME_SPACE, b" a=1", b"a", b"1"),
                (LONG_NAME, &long_name, b"", b"1"),
            ] {
                let args = json!({"separator": separator});
                assert_eq!(
                    explained(id, &args, &[input], (name, value)),
                    BTreeSet::from([id]),
                    "{id} {separator}"
                );
            }
        }
        // With another separator, `&` is an ordinary byte.
        let args = json!({"separator": ";"});
        let found = explained(PERCENT_SIGN, &args, &[b"a=%&b;c=1"], (b"a", b"%&b;c=1"));
        assert_eq!(found, BTreeSet::new());
    }

    #[test]
    fn without_percent_no_rule_for_escapes_explains_anything() {
        let args = json!({"percent": false});
        for (id, input, name, value) in [
            (CUT_ESCAPE, &b"a=3%4"[..], &b"a"[..], &b"3"[..]),
            (CUT_ESCAPE, b"a=3%", b"a", b"3"),
            (PERCENT_SIGN, b"a=%&b", b"a", b"%&b"),
            (PERCENT_SIGN, b"a=%+", b"a", b"%+"),
        ] {
            assert_eq!(
                explained(id, &args, &[input], (name, value)),
                BTreeSet::new(),
                "{id}"
            );
        }
        // The others still do.
        for (id, input, name, value) in [
            (RAW_BYTE, &b"a=%\n"[..], &b"a"[..], &b""[..]),
            (NAME_SPACE, b" %4=%4", b"%4", b"%4"),
        ] {
            assert_eq!(
                explained(id, &args, &[input], (name, value)),
                BTreeSet::from([id])
            );
        }
    }

    #[test]
    fn without_plus_no_rule_explains_a_plus_in_a_name() {
        let args = json!({"plus": false});
        for id in IDS {
            for (input, name) in [
                (&b"+a=1"[..], &b"a"[..]),
                (b"+a=1", b" a"),
                (b"a+ b=1", b"a+b"),
                (b"a%+b=1", b"a%b"),
            ] {
                assert_eq!(
                    explained(id, &args, &[input], (name, b"1")),
                    BTreeSet::new(),
                    "{id}"
                );
            }
        }
        // With plus, C++ skips the space after it.
        assert_eq!(
            explained(NAME_SPACE, &json!({}), &[b"a+ b=1"], (b"a b", b"1")),
            BTreeSet::from([NAME_SPACE])
        );
    }

    /// Without arguments, the answers of C++ are for the pieces of an input. With arguments they are
    /// for the input as a whole.
    #[test]
    fn only_with_arguments_the_input_counts_as_a_whole_too() {
        let chunks = [&b"a=x"[..], b"y\n"];
        let used = || BTreeSet::from([RAW_BYTE]);
        for (args, value, expected) in [
            (json!({}), &b"x"[..], used()),
            (json!({}), b"", BTreeSet::new()),
            (json!({"separator": "&"}), b"x", used()),
            (json!({"separator": "&"}), b"", used()),
            (json!({"separator": "&"}), b"xy", BTreeSet::new()),
        ] {
            let found = explained(RAW_BYTE, &args, &chunks, (b"a", value));
            assert_eq!(found, expected, "{args} {}", value.escape_ascii());
        }
    }

    /// Both must agree on every row of these pieces, whatever the options are.
    #[test]
    fn the_decoder_and_find_agree_with_every_option() {
        let pieces = ["a", "4", "%", "+", "=", "&", ";", " ", "\u{fc}"];
        let mut rows = vec![String::new()];
        for _ in 0..4 {
            rows = rows
                .iter()
                .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                .collect();
            for separator in ["&", ";"] {
                for (percent, plus) in [(true, true), (true, false), (false, true), (false, false)]
                {
                    let args = json!({"separator": separator, "percent": percent, "plus": plus});
                    let args = serde_json::from_value(args).unwrap();
                    for row in &rows {
                        let found = fields::find(Parser::Urlencoded, &args, row.as_bytes());
                        let found = found.unwrap();
                        let decoded = decode(Parser::Urlencoded, &args, &[row.as_bytes()]);
                        let is_complete = decoded.outcome == Outcome::Complete;
                        assert_eq!(found.fields, decoded.fields, "{row}");
                        assert_eq!(found.is_complete, is_complete, "{row}");
                    }
                }
            }
        }
    }
}
