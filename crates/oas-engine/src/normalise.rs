//! Undoes escapes, so that the patterns see the text behind them.
//!
//! The rules are in `docs/behaviour/normalise.md`. `unescape` runs all steps, and the scan also
//! uses some of them alone. A step that writes clears its `out` first. The steps for percent
//! escapes and HTML entities are in `oas_decode::detect`.

mod evasion;
mod text;

pub use evasion::{
    contains_invalid_hex, find_broken_utf8, fix_broken_utf8, fix_invalid_hex, has_percent_encoding,
    replace_all, sub,
};
pub use text::{
    backslashes, filter_unicode, filter_utf7, fix_nbsp, is_binary_text, trim_spaces,
    unescape_unicode,
};

use oas_decode::{Budget, LimitKind, detect};

type Step = fn(&[u8], &mut Vec<u8>);

/// Runs every step once. The result has only bytes below 0x80 and is never longer than `value`.
///
/// Clears `out` first. `tmp` is only there to use its memory again. Counts the length of `value`
/// once as work. At the limit, `out` stays empty.
pub fn unescape(
    value: &[u8],
    out: &mut Vec<u8>,
    tmp: &mut Vec<u8>,
    budget: &mut Budget,
) -> Result<(), LimitKind> {
    const AFTER_THE_FIRST: [Step; 12] = [
        filter_unicode,
        filter_utf7,
        unquote,
        fix_nbsp,
        filter_unicode,
        detect::decode_entities,
        backslashes,
        filter_unicode,
        unquote,
        unescape_unicode,
        filter_unicode,
        trim_spaces,
    ];
    out.clear();
    budget.work(value.len())?;
    fix_nbsp(value, out);
    for step in AFTER_THE_FIRST {
        step(out, tmp);
        std::mem::swap(out, tmp);
    }
    out.make_ascii_lowercase();
    Ok(())
}

fn unquote(value: &[u8], out: &mut Vec<u8>) {
    detect::unquote(value, true, out);
}

/// Empties `out` and makes room for a result that is not longer than `value`.
fn start(value: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(value.len());
}

/// Copies `rest` up to the first `mark`. Returns what follows the mark, or `None` without one.
fn copy_to<'a>(mark: u8, rest: &'a [u8], out: &mut Vec<u8>) -> Option<&'a [u8]> {
    let at = rest.iter().position(|byte| *byte == mark);
    let (before, after) = at.and_then(|at| rest.split_at_checked(at)).unzip();
    out.extend_from_slice(before.unwrap_or(rest));
    after.and_then(|after| after.get(1..))
}

/// The value of a hexadecimal digit.
fn hex(digit: u8) -> Option<u8> {
    let value = char::from(digit).to_digit(16)?;
    u8::try_from(value).ok()
}
