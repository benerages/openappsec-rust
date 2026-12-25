//! Differences in pairs.

use std::collections::BTreeSet;

use super::Rewritten;
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

const NAME_SPACE: &str = "pairs-name-space";
const CONTROL_BYTE: &str = "pairs-control-byte";

pub(crate) const IDS: &[&str] = &[NAME_SPACE, CONTROL_BYTE];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let fields = split(input).into_iter();
    let fields = fields.map(|(name, value)| (name.to_vec(), value.unwrap_or_default().to_vec()));
    Some(Found {
        fields: fields.collect(),
        is_complete: !input.iter().any(is_control),
    })
}

/// The name and the value of each field, `None` without a `=`.
fn split(input: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
    let mut fields = Vec::new();
    let mut brackets = 0_i64;
    let mut next = Some(input);
    while let Some(rest) = next {
        let (name, end, after) = split_at(rest, |byte| matches!(byte, b'=' | b'&'));
        if end != Some(b'=') {
            fields.push((name, None));
            next = end.map(|_| after);
            continue;
        }
        let (value, end, after) = split_at(after, |byte| {
            brackets = match byte {
                b'{' | b'[' => brackets.saturating_add(1),
                b'}' | b']' => brackets.saturating_sub(1),
                _ => brackets,
            };
            byte == b'&' && brackets == 0
        });
        fields.push((name, Some(value)));
        next = end.map(|_| after);
    }
    fields
}

/// What comes before the first byte that `is_end`, this byte, and what follows it.
fn split_at(data: &[u8], mut is_end: impl FnMut(u8) -> bool) -> (&[u8], Option<u8>, &[u8]) {
    let at = data.iter().position(|byte| is_end(*byte));
    let split = at.and_then(|at| data.split_at_checked(at));
    match split {
        Some((before, [end, after @ ..])) => (before, Some(*end), after),
        _ => (data, None, &[]),
    }
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, allowed);
    // C++ reports an error for a control character and for nothing else.
    if c.cpp_error != rewritten.used.contains(CONTROL_BYTE) {
        return BTreeSet::new();
    }
    let Some(expected) = find(c.args, &rewritten.input) else {
        return BTreeSet::new();
    };
    rewritten.explains(c, &expected.fields)
}

fn is_space(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

/// C++ reports an error for such a byte and stops.
fn is_control(byte: &u8) -> bool {
    *byte < b' ' && !is_space(byte)
}

/// Rewrites the input by the listed rules.
fn rewrite(input: &[u8], allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    for (at, (name, value)) in split(input).into_iter().enumerate() {
        if at > 0 {
            out.input.push(b'&');
        }
        if name.iter().any(is_control) && out.uses(CONTROL_BYTE, allowed) {
            // Neither the name nor a value is left.
            break;
        }
        // C++ begins the name again after each space.
        let kept = name.rsplit(is_space).next().unwrap_or_default();
        let is_shorter = kept.len() < name.len() && out.uses(NAME_SPACE, allowed);
        out.input
            .extend_from_slice(if is_shorter { kept } else { name });
        let Some(value) = value else {
            continue;
        };
        out.input.push(b'=');
        if value.iter().any(is_control) && out.uses(CONTROL_BYTE, allowed) {
            break;
        }
        out.input.extend_from_slice(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Field, Parser, decode};

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces = [&b"a"[..], b"=", b"&", b"{", b"]", b" ", b"\x01", b"\x7f"];
        let args = Args::default();
        let mut rows = vec![Vec::new()];
        for _ in 0..=4 {
            for row in &rows {
                let found = find(&args, row).unwrap();
                let decoded = decode(Parser::Pairs, &args, &[row]);
                let is_complete = decoded.outcome == Outcome::Complete;
                assert_eq!(found.fields, decoded.fields, "{}", row.escape_ascii());
                assert_eq!(found.is_complete, is_complete, "{}", row.escape_ascii());
            }
            rows = rows
                .iter()
                .flat_map(|row| pieces.iter().map(move |piece| [row, *piece].concat()))
                .collect();
        }
    }

    fn explained(
        input: &[u8],
        cpp: &[Field],
        cpp_error: bool,
        ids: &[&'static str],
    ) -> BTreeSet<&'static str> {
        let args = Args::default();
        let compared = Compared {
            parser: Parser::Pairs,
            input,
            chunks: &[input.to_vec()],
            args: &args,
            cpp,
            cpp_error,
            ours: &decode(Parser::Pairs, &args, &[input]),
        };
        let allowed = ids.iter().map(|id| (*id, Consent::NotNeeded)).collect();
        explain(&compared, &Allowed(allowed))
    }

    /// What C++ finds, and the rules for it.
    #[test]
    fn a_rule_says_exactly_what_cpp_keeps() {
        let both: &[_] = &[NAME_SPACE, CONTROL_BYTE];
        for (input, fields, ids) in [
            (&b"a b=1"[..], &[("b", "1")][..], &both[..1]),
            (b"a =1&b=2 ", &[("", "1"), ("b", "2 ")], &both[..1]),
            (b"a\nb\tc", &[("c", "")], &both[..1]),
            (b"a=x\x01y&b=2", &[("a", "")], &both[1..]),
            (b"a=1&b\0=2", &[("a", "1"), ("", "")], &both[1..]),
            (b"a b=1&c=\x01", &[("b", "1"), ("c", "")], both),
        ] {
            let context = input.escape_ascii();
            let stops = ids.contains(&CONTROL_BYTE);
            let cpp: Vec<Field> = fields
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into()))
                .collect();
            let used = ids.iter().copied().collect();
            assert_eq!(explained(input, &cpp, stops, IDS), used, "{context}");
            // Not without the error, an entry or a field.
            assert!(explained(input, &cpp, !stops, IDS).is_empty(), "{context}");
            for id in ids {
                let others: Vec<_> = IDS.iter().copied().filter(|other| other != id).collect();
                assert!(
                    explained(input, &cpp, stops, &others).is_empty(),
                    "{context}"
                );
            }
            assert!(
                explained(input, &cpp[1..], stops, IDS).is_empty(),
                "{context}"
            );
        }
    }
}
