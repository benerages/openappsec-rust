//! Differences in the header `Content-Type`.

use std::collections::BTreeSet;

use super::header_value::{
    EMPTY_FIELD, INVALID_ESCAPE, QUOTED_SEMICOLON, cpp_fields, explain_with, find_fields,
};
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field};

const BOUNDARY_PLUS: &str = "header-boundary-plus";

pub(crate) const IDS: &[&str] = &[BOUNDARY_PLUS];

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    Some(Found {
        fields: type_and_boundary(find_fields(input, false)),
        is_complete: true,
    })
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    // C++ reports no error for any header value.
    if c.cpp_error {
        return BTreeSet::new();
    }
    let ids = [BOUNDARY_PLUS, INVALID_ESCAPE, QUOTED_SEMICOLON, EMPTY_FIELD];
    explain_with(c.cpp, &ids, allowed, |applies| {
        type_and_boundary(cpp_fields(c.input, applies(BOUNDARY_PLUS), applies))
    })
}

/// The fields in the form of the comparison: the name of the kind, and the boundary if there is
/// one.
fn type_and_boundary(fields: Vec<Field>) -> Vec<Field> {
    let mut fields = fields.into_iter();
    let (media_type, _) = fields.next().unwrap_or_default();
    let boundary = fields
        .rfind(|(name, _)| name.eq_ignore_ascii_case(b"boundary"))
        .map(|(_, value)| (b"boundary".to_vec(), value))
        .filter(|(_, value)| !value.is_empty());
    let kind = (b"type".to_vec(), kind(&media_type).into());
    [kind].into_iter().chain(boundary).collect()
}

/// The name of the kind of content, as `docs/behaviour/header.md` says.
fn kind(media_type: &[u8]) -> &'static str {
    let text = media_type.split(|byte| *byte == 0).next();
    let text = text.unwrap_or_default().to_ascii_lowercase();
    let subtype = text.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    if text.ends_with(b"+xml") {
        "Xml"
    } else if !text.contains(&b'/') {
        "Unknown"
    } else if subtype == b"xml" {
        "Xml"
    } else if subtype == b"json" || text.starts_with(b"application/json") {
        "Json"
    } else if text.starts_with(b"application/graphql") {
        "GraphQl"
    } else if text.starts_with(b"text/html") {
        "Html"
    } else if text.starts_with(b"multipart/form-data") {
        "Multipart"
    } else if text.starts_with(b"application/x-www-form-urlencoded") {
        "UrlEncoded"
    } else if text.starts_with(b"application/vnd.ms-sync.wbxml") {
        "Wbxml"
    } else {
        "Unknown"
    }
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Parser, decode};

    /// Both must agree on every row of these pieces.
    #[test]
    fn the_decoder_finds_the_same() {
        let args = Args::default();
        let pieces = [
            "Boundary",
            "=",
            "+",
            ";",
            "\"",
            "%",
            "41",
            "\0",
            "/",
            "xml",
            "json",
            "text/html",
            "application/json",
            "application/graphql",
            "multipart/form-data",
            "application/x-www-form-urlencoded",
            "application/vnd.ms-sync.wbxml",
        ];
        for start in ["", "a/b;boundary=", "a;boundary=x;BOUNDARY"] {
            let mut rows = vec![start.to_owned()];
            for _ in 0..4 {
                rows = rows
                    .iter()
                    .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                    .collect();
                for row in &rows {
                    let found = find(&args, row.as_bytes()).unwrap();
                    let decoded = decode(Parser::ContentType, &args, &[row.as_bytes()]);
                    assert_eq!(found.fields, decoded.fields, "{row:?}");
                    assert!(found.is_complete && decoded.outcome == Outcome::Complete);
                }
            }
        }
    }
}
