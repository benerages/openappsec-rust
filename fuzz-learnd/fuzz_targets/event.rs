//! Reads events. The first byte chooses the form of the body, the rest is the body.
//!
//! A body gives at most 1000 rows with a value for each column, and white space between its tokens
//! changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_learnd::tuning::event::{EventLimits, Form, columns, rows};

/// Puts white space around each sign that is not part of a string.
fn spaced(body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(body.len() * 3);
    let (mut string, mut escape) = (false, false);
    for byte in body {
        if string {
            result.push(*byte);
            string = escape || *byte != b'"';
            escape = !escape && *byte == b'\\';
            continue;
        }
        if b"{}[],:".contains(byte) {
            result.extend([b' ', b'\n', *byte, b'\t', b'\r']);
        } else {
            result.push(*byte);
            string = *byte == b'"';
        }
    }
    result
}

fuzz_target!(|data: &[u8]| {
    let Some((first, body)) = data.split_first() else {
        return;
    };
    let form = || {
        if first % 2 == 0 {
            Form::One
        } else {
            Form::Many
        }
    };
    // A small limit too, so that both ends of it are reached.
    let small = EventLimits {
        logs: 2,
        text_bytes: 8,
        elements: 2,
    };
    for limits in [EventLimits::DEFAULT, small] {
        let result = rows(body, form(), &limits);
        if let Ok(rows) = &result {
            assert!((1..=limits.logs as usize).contains(&rows.len()));
            assert!(rows.iter().all(|row| row.values.len() == columns().len()));
        }
        assert!(result == rows(&spaced(body), form(), &limits));
    }
});
