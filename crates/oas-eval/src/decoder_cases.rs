//! Turns recorded requests into inputs for the decoders.
//!
//! The result is what `compare` and the tool of the C++ agent read.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, BufRead, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::compare::Parser;
use crate::corpus::{Case, read_cases};

#[derive(Debug, Default)]
pub struct Written {
    /// Different inputs.
    pub inputs: u64,
    pub lines: u64,
}

#[derive(Serialize)]
struct Line {
    id: u64,
    parser: Parser,
    chunks: Vec<String>,
}

/// Writes the query string, form body and JSON body of every case, up to `limit` inputs.
///
/// Every input has one line with the whole and, if it is longer than one byte, one line with
/// three pieces. The ids count from 1. An empty input
/// and one that was there before are left out.
pub fn decoder_cases(cases: impl BufRead, mut out: impl Write, limit: u64) -> io::Result<Written> {
    let mut written = Written::default();
    let mut seen = HashSet::new();
    for case in read_cases(cases) {
        let case = case.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        for (parser, input) in inputs(&case) {
            if written.inputs >= limit {
                return Ok(written);
            }
            if !seen.insert(fingerprint(parser, input)) {
                continue;
            }
            written.inputs = written.inputs.saturating_add(1);
            for chunks in [vec![input], pieces(input)] {
                if chunks.is_empty() {
                    continue;
                }
                written.lines = written.lines.saturating_add(1);
                let line = Line {
                    id: written.lines,
                    parser,
                    chunks: chunks.iter().map(|chunk| STANDARD.encode(chunk)).collect(),
                };
                serde_json::to_writer(&mut out, &line)?;
                out.write_all(b"\n")?;
            }
        }
    }
    Ok(written)
}

fn inputs(case: &Case) -> impl Iterator<Item = (Parser, &[u8])> {
    let mut uri = case.uri.splitn(2, |byte| *byte == b'?');
    let query = uri.nth(1).filter(|query| !query.is_empty());
    let query = query.map(|query| (Parser::Urlencoded, query));

    let mut is_form = false;
    let mut is_json = case.body.starts_with(b"{") || case.body.starts_with(b"[");
    for (name, value) in &case.headers {
        if !name.trim_ascii().eq_ignore_ascii_case(b"content-type") {
            continue;
        }
        let media_type = value.split(|byte| *byte == b';').next().unwrap_or_default();
        let media_type = media_type.trim_ascii().to_ascii_lowercase();
        is_form |= media_type == b"application/x-www-form-urlencoded";
        is_json |= media_type.ends_with(b"/json") || media_type.ends_with(b"+json");
    }
    let has_body = !case.body.is_empty();
    let form = (has_body && is_form).then_some((Parser::Urlencoded, &*case.body));
    let json = (has_body && is_json).then_some((Parser::Json, &*case.body));
    query.into_iter().chain(form).chain(json)
}

/// Cuts the input in three, or two if it has only two bytes. Shorter ones have no pieces.
fn pieces(input: &[u8]) -> Vec<&[u8]> {
    if input.len() < 2 {
        return Vec::new();
    }
    let third = input.len().div_euclid(3);
    let (first, rest) = input.split_at_checked(third).unwrap_or((input, &[]));
    let (second, last) = rest
        .split_at_checked(rest.len().div_euclid(2))
        .unwrap_or((rest, &[]));
    [first, second, last]
        .into_iter()
        .filter(|piece| !piece.is_empty())
        .collect()
}

/// 128 bits, so that a large corpus need not stay in memory and two inputs never share a value
/// in practice.
fn fingerprint(parser: Parser, input: &[u8]) -> (u64, u64) {
    let half = |number: u8| {
        let mut hasher = DefaultHasher::new();
        (number, parser, input).hash(&mut hasher);
        hasher.finish()
    };
    (half(0), half(1))
}
