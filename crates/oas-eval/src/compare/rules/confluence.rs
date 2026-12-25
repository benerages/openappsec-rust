//! Differences in Confluence macros.

use std::collections::BTreeSet;

use super::Rewritten;
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

const TRAILING_BYTE: &str = "confluence-trailing-byte";

pub(crate) const IDS: &[&str] = &[TRAILING_BYTE];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    Some(find_macro(input))
}

fn find_macro(input: &[u8]) -> Found {
    let nothing = Found {
        fields: Vec::new(),
        is_complete: false,
    };
    let Some(input) = input.strip_prefix(b"{") else {
        return nothing;
    };
    let Some((name, attributes)) = split_once(input, b':') else {
        return nothing;
    };
    if name.contains(&b'"') {
        return nothing;
    }
    let end = split_once(attributes, b'}');
    let (attributes, after) = end.unwrap_or((attributes, b""));
    let field = |attribute| {
        let (attribute, value) = split_once(attribute, b'=').unwrap_or((attribute, b""));
        ([name, b".", attribute].concat(), value.to_vec())
    };
    let mut fields: Vec<_> = attributes.split(|byte| *byte == b'|').map(field).collect();
    if end.is_none() {
        // Nothing ends the last one.
        fields.pop();
    }
    Found {
        fields,
        is_complete: end.is_some() && after.is_empty(),
    }
}

fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let mut parts = data.splitn(2, |byte| *byte == separator);
    Some((parts.next()?, parts.next()?))
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, allowed);
    let expected = find_macro(&rewritten.input);
    // C++ reports an error for malformed input and for nothing else.
    if c.cpp_error == expected.is_complete {
        return BTreeSet::new();
    }
    rewritten.explains(c, &expected.fields)
}

/// Leaves out the byte that C++ does not notice.
fn rewrite(input: &[u8], allowed: &Allowed) -> Rewritten {
    let mut rewritten = Rewritten::with_capacity(input.len());
    let whole = without_trailing_byte(input)
        .filter(|_| rewritten.uses(TRAILING_BYTE, allowed))
        .unwrap_or(input);
    rewritten.input.extend_from_slice(whole);
    rewritten
}

/// The macro before the byte that C++ does not notice.
pub(crate) fn without_trailing_byte(input: &[u8]) -> Option<&[u8]> {
    let (_, before) = input.split_last()?;
    ends_without_value(before).then_some(before)
}

/// Whether this is a whole macro, and its last attribute has no `=`.
fn ends_without_value(input: &[u8]) -> bool {
    let last = input
        .strip_suffix(b"}")
        .and_then(|input| split_once(input, b':'))
        .and_then(|(_, attributes)| attributes.rsplit(|byte| *byte == b'|').next());
    find_macro(input).is_complete && last.is_some_and(|last| !last.contains(&b'='))
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;
    use serde_json::json;

    use super::*;
    use crate::compare::{Consent, Field, Parser, decode};

    fn args() -> Args {
        serde_json::from_value(json!({})).unwrap()
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces = ["{", "}", ":", "=", "|", "\"", "a", "\0", "bc"];
        let mut rows = ["", "{a:", "{a:b=", "{a:b=c|"].map(str::to_owned).to_vec();
        for _ in 0..4 {
            rows = rows
                .iter()
                .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                .collect();
            for row in &rows {
                let found = find(&args(), row.as_bytes()).unwrap();
                let decoded = decode(Parser::Confluence, &args(), &[row.as_bytes()]);
                assert_eq!(found.fields, decoded.fields, "{row}");
                let is_complete = decoded.outcome == Outcome::Complete;
                assert_eq!(found.is_complete, is_complete, "{row}");
            }
        }
    }

    /// Explains the difference if C++ found these fields.
    fn ids(
        input: &[u8],
        cpp: &[Field],
        cpp_error: bool,
        is_listed: bool,
    ) -> BTreeSet<&'static str> {
        let listed = is_listed.then_some((TRAILING_BYTE, Consent::NotNeeded));
        let compared = Compared {
            parser: Parser::Confluence,
            input,
            chunks: &[input.to_vec()],
            args: &args(),
            cpp,
            cpp_error,
            ours: &decode(Parser::Confluence, &args(), &[input]),
        };
        explain(&compared, &Allowed(listed.into_iter().collect()))
    }

    #[test]
    fn one_byte_after_an_attribute_without_a_value_is_explained() {
        for (input, is_explained) in [
            (&b"{a:b}x"[..], true),
            (b"{a:b}}", true),
            (b"{a:}\0", true),
            (b"{a:b=c|d}x", true),
            (b"{a:b}xy", false),
            (b"{a:b=c}x", false),
            (b"{a:b=}x", false),
            (b"{a:d|b=c}x", false),
            (b"{a:b}", false),
            (b"{a\"b}x", false),
            (b"{a:b", false),
            (b"", false),
        ] {
            let context = input.escape_ascii();
            let fields = find(&args(), input).unwrap().fields;
            let is_found = !ids(input, &fields, false, true).is_empty();
            assert_eq!(is_found, is_explained, "{context}");
            // C++ has no error then, and the rule has to be listed.
            assert!(ids(input, &fields, true, true).is_empty(), "{context}");
            assert!(ids(input, &fields, false, false).is_empty(), "{context}");
            let more = [fields, vec![(b"z".to_vec(), vec![])]].concat();
            assert!(ids(input, &more, false, true).is_empty(), "{context}");
        }
    }
}
