//! Differences in JSON inside a JSON string.

use std::collections::BTreeSet;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared};

const NAME: &[u8] = b"json_unscreened";
/// After so many bytes of output, C++ adds the name once more.
const CPP_OUTPUT_BYTES: usize = 4_095;

const LONG_NAME: &str = "screened-name";

pub(crate) const IDS: &[&str] = &[LONG_NAME];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let mut value = Vec::new();
    let mut rest = input.get(1..).unwrap_or_default();
    loop {
        rest = match rest {
            [] => break,
            [b'"', after @ ..] => after,
            // The second byte of the escape is missing.
            [b'\\'] => {
                return Some(Found {
                    fields: Vec::new(),
                    is_complete: false,
                });
            }
            [b'\\', byte, after @ ..] => {
                if !matches!(byte, b'\\' | b'"') {
                    value.push(b'\\');
                }
                value.push(*byte);
                after
            }
            [byte, after @ ..] => {
                value.push(*byte);
                after
            }
        };
    }
    Some(Found {
        fields: vec![(NAME.to_vec(), value)],
        is_complete: true,
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    // No input has such a name, so the rule changes the field. The value is whole.
    let Some(mut expected) = find(c.args, c.input) else {
        return BTreeSet::new();
    };
    let more = expected.fields.first().map_or(0, |(_, value)| {
        value
            .len()
            .checked_div(CPP_OUTPUT_BYTES)
            .unwrap_or_default()
    });
    if c.cpp_error || more == 0 || !allowed.contains(LONG_NAME) {
        return BTreeSet::new();
    }
    for (name, _) in &mut expected.fields {
        *name = NAME.repeat(more.saturating_add(1));
    }
    if c.cpp == expected.fields {
        BTreeSet::from([LONG_NAME])
    } else {
        BTreeSet::new()
    }
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Field, Parser, decode};

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces = [&b"a"[..], b"\"", b"\\", b"n", b"\n", b"\xc3"];
        let args = Args::default();
        let mut rows = vec![Vec::new()];
        for _ in 0..=5 {
            for row in &rows {
                let found = find(&args, row).unwrap();
                let decoded = decode(Parser::ScreenedJson, &args, &[row]);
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
            parser: Parser::ScreenedJson,
            input,
            chunks: &[input.to_vec()],
            args: &args,
            cpp,
            cpp_error,
            ours: &decode(Parser::ScreenedJson, &args, &[input]),
        };
        let allowed = ids.iter().map(|id| (*id, Consent::NotNeeded)).collect();
        explain(&compared, &Allowed(allowed))
    }

    #[test]
    fn the_name_stands_once_more_after_each_4095_bytes() {
        for (len, times) in [(4_095, 2), (8_189, 2), (8_190, 3), (20_000, 5)] {
            let value = vec![b'a'; len];
            let input = [b"x", &value[..]].concat();
            let cpp = |times: usize| [(b"json_unscreened".repeat(times), value.clone())];
            let used = BTreeSet::from([LONG_NAME]);
            assert_eq!(explained(&input, &cpp(times), false, IDS), used, "{len}");
            assert!(explained(&input, &cpp(times + 1), false, IDS).is_empty());
            assert!(explained(&input, &cpp(times), true, IDS).is_empty());
            assert!(explained(&input, &cpp(times), false, &[]).is_empty());
        }
        // The length of the output counts, not the one of the input.
        let input = [b"x", &b"\\\"".repeat(4_094)[..]].concat();
        let cpp = [(b"json_unscreened".repeat(2), vec![b'"'; 4_094])];
        assert!(explained(&input, &cpp, false, IDS).is_empty());
    }
}
