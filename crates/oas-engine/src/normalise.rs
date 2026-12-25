//! Undoes escapes, so that the patterns see the text behind them.

mod entities;
mod evasion;
mod text;

use oas_decode::{Budget, LimitKind};

/// Clears `out` first. `tmp` is only there to use its memory again.
pub fn unescape(
    _value: &[u8],
    _out: &mut Vec<u8>,
    _tmp: &mut Vec<u8>,
    _budget: &mut Budget,
) -> Result<(), LimitKind> {
    Err(LimitKind::Work) // Stub: task 17
}
