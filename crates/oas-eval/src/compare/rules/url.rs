//! Differences in URL-encoded fields.

use std::collections::BTreeSet;

use super::{Match, Rewritten};
use crate::compare::{Allowed, Compared, Parser, decode};

const RAW_BYTE: &str = "url-raw-byte";
const CUT_ESCAPE: &str = "url-cut-escape";
const PERCENT_SIGN: &str = "url-percent-sign";
const NAME_SPACE: &str = "url-name-space";

pub(crate) const IDS: &[&str] = &[RAW_BYTE, CUT_ESCAPE, PERCENT_SIGN, NAME_SPACE];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, allowed);
    let expected = decode(Parser::Urlencoded, c.args, &[&rewritten.input]).fields;
    rewritten.explains(c.cpp, &expected)
}

/// Rewrites the input by the listed rules.
fn rewrite(input: &[u8], allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    let mut in_name = true;
    // C++ skips spaces at the start of a name, and also after each decoded byte in it.
    let mut skips_spaces = true;
    let mut rest = input;
    while let [byte, after @ ..] = rest {
        rest = after;
        if !(b' '..=b'~').contains(byte) && out.uses(RAW_BYTE, allowed) {
            out.matches = Match::LastIsCut;
            break;
        }
        match (byte, after) {
            (b' ', _) if in_name && skips_spaces && out.uses(NAME_SPACE, allowed) => {
                continue;
            }
            (b'%', [] | [b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'])
                if out.uses(CUT_ESCAPE, allowed) =>
            {
                out.matches = Match::LastIsCut;
                break;
            }
            (b'%', [sign @ (b'&' | b'+' | b'='), after @ ..])
                if (in_name || *sign != b'=') && out.uses(PERCENT_SIGN, allowed) =>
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
