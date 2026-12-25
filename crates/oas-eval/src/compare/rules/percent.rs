//! Differences in percent encoding.

use std::collections::BTreeSet;

use super::{Rewritten, url};
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

const CUT_ESCAPE: &str = "percent-cut-escape";
const RAW_BYTE: &str = "percent-raw-byte";

pub(crate) const IDS: &[&str] = &[CUT_ESCAPE, RAW_BYTE];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let mut value = Vec::new();
    let mut rest = input;
    while let [byte, after @ ..] = rest {
        let escaped = match rest {
            [b'%', high, low, after @ ..] => url::escaped_byte(*high, *low).map(|b| (b, after)),
            _ => None,
        };
        let (byte, after) = escaped.unwrap_or((*byte, after));
        value.push(byte);
        rest = after;
    }
    Some(Found {
        fields: vec![(Vec::new(), value)],
        is_complete: !input.iter().any(is_raw),
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, allowed);
    // C++ reports an error for a raw byte and for nothing else.
    if c.cpp_error != rewritten.used.contains(RAW_BYTE) {
        return BTreeSet::new();
    }
    let Some(expected) = find(c.args, &rewritten.input) else {
        return BTreeSet::new();
    };
    rewritten.explains(c, &expected.fields)
}

/// C++ reports an error for such a byte and stops.
fn is_raw(byte: &u8) -> bool {
    matches!(byte, ..b' ' | 0x80..)
}

/// What stands in a row in the input.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Plain,
    Escapes,
}

/// Cuts the input after what C++ keeps of it, by the listed rules. C++ writes a run at its end, so
/// it loses the open one if it stops.
fn rewrite(input: &[u8], allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    let mut run = None;
    // So much of the output is written. The open run follows.
    let mut written = 0;
    let mut rest = input;
    while let [byte, ..] = rest {
        // The start of an escape ends a run of plain bytes, but not one of escapes.
        if *byte == b'%' && run == Some(Run::Plain) {
            run = None;
            written = out.input.len();
        }
        let stop = match rest {
            [byte, ..] if is_raw(byte) => Some(RAW_BYTE),
            [b'%'] => Some(CUT_ESCAPE),
            [b'%', digit] if digit.is_ascii_hexdigit() => Some(CUT_ESCAPE),
            [b'%', byte, ..] if is_raw(byte) => Some(RAW_BYTE),
            [b'%', digit, byte, ..] if digit.is_ascii_hexdigit() && is_raw(byte) => Some(RAW_BYTE),
            _ => None,
        };
        if let Some(id) = stop
            && out.uses(id, allowed)
        {
            out.input.truncate(written);
            break;
        }
        let (next, len) = match rest {
            [b'%', high, low, ..] if url::escaped_byte(*high, *low).is_some() => {
                (Some(Run::Escapes), 3)
            }
            // This `%` begins no escape. C++ took the byte after it for a part of one, and writes
            // both at once.
            [b'%', byte, ..] if *byte != b'%' => (None, 2),
            [b'%', ..] => (None, 1),
            _ => (Some(Run::Plain), 1),
        };
        if next != run {
            written = out.input.len();
        }
        let (token, after) = rest.split_at_checked(len).unwrap_or((rest, &[]));
        out.input.extend_from_slice(token);
        if next.is_none() {
            written = out.input.len();
        }
        run = next;
        rest = after;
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
        let pieces = [&b"a"[..], b"4", b"%", b"+", b"\n", b"\x7f", b"\xc3", b"%41"];
        let args = Args::default();
        let mut rows = vec![Vec::new()];
        for _ in 0..=4 {
            for row in &rows {
                let found = find(&args, row).unwrap();
                let decoded = decode(Parser::Percent, &args, &[row]);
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
            parser: Parser::Percent,
            input,
            chunks: &[input.to_vec()],
            args: &args,
            cpp,
            cpp_error,
            ours: &decode(Parser::Percent, &args, &[input]),
        };
        let allowed = ids.iter().map(|id| (*id, Consent::NotNeeded)).collect();
        explain(&compared, &Allowed(allowed))
    }

    /// What C++ finds, and the rule for it.
    #[test]
    fn a_rule_says_exactly_what_cpp_keeps() {
        for (input, value, id) in [
            (&b"a%4"[..], &b"a"[..], CUT_ESCAPE),
            (b"%41%4", b"", CUT_ESCAPE),
            (b"%41b%42%43%", b"Ab", CUT_ESCAPE),
            (b"%zz%4", b"%zz", CUT_ESCAPE),
            (b"a\nb", b"", RAW_BYTE),
            (b"a%41\nb", b"a", RAW_BYTE),
            (b"%41bc\n", b"A", RAW_BYTE),
            (b"a%41%\n", b"a", RAW_BYTE),
            (b"a%4\xc3", b"a", RAW_BYTE),
            (b"a%%\0~", b"a%", RAW_BYTE),
            (b"%zz\n", b"%z", RAW_BYTE),
        ] {
            let context = input.escape_ascii();
            let is_raw = id == RAW_BYTE;
            let cpp = [(Vec::new(), value.to_vec())];
            let used = BTreeSet::from([id]);
            assert_eq!(explained(input, &cpp, is_raw, IDS), used, "{context}");
            // Not without the error, the entry, or a part of the value.
            assert!(explained(input, &cpp, !is_raw, IDS).is_empty(), "{context}");
            let others: Vec<_> = IDS.iter().copied().filter(|other| *other != id).collect();
            assert!(
                explained(input, &cpp, is_raw, &others).is_empty(),
                "{context}"
            );
            let wrong = [(Vec::new(), [value, b"4"].concat())];
            assert!(
                explained(input, &wrong, is_raw, IDS).is_empty(),
                "{context}"
            );
        }
    }
}
