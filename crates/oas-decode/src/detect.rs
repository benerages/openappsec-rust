//! Recognises formats and small encodings in a value.

use crate::{Budget, Endian, FileType, LimitKind, Stats};

pub fn is_url_encoded(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn looks_like_json(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_screened_json(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_sensor_data(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_php(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_confluence(_value: &[u8]) -> bool {
    false // Stub: task 13
}

/// Where the JSON starts after its prefix.
pub fn prefixed_json(_value: &[u8]) -> Option<usize> {
    None // Stub: task 13
}

/// Name and value of `name={...`. Outer `None`: no match. Inner `None`: match with an empty name
/// and value.
pub fn json_param(_value: &[u8]) -> Option<Option<(&[u8], &[u8])>> {
    None // Stub: task 13
}

/// Where the query string of a URL starts.
pub fn query_offset(_value: &[u8], _stats: &Stats) -> Option<usize> {
    None // Stub: task 13
}

pub fn has_bare_utf8(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn has_bad_utf8(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_nosql_key(_name: &[u8]) -> bool {
    false // Stub: task 13
}

/// `value` is the text after `<`.
pub fn starts_with_html_tag(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn is_wbxml(_value: &[u8]) -> bool {
    false // Stub: task 13
}

pub fn file_type(_value: &[u8]) -> Option<FileType> {
    None // Stub: task 13
}

pub fn has_pdf_header(_value: &[u8]) -> bool {
    false // Stub: task 13
}

/// Clears `out` first.
pub fn decode_entities(value: &[u8], out: &mut Vec<u8>) {
    value.clone_into(out); // Stub: task 13
}

/// Decodes `%XX`, and `+` if `plus` is set. Clears `out` first.
pub fn unquote(value: &[u8], _plus: bool, out: &mut Vec<u8>) {
    value.clone_into(out); // Stub: task 13
}

pub fn utf16_to_utf8(
    _value: &[u8],
    _endian: Endian,
    _budget: &mut Budget,
) -> Result<Vec<u8>, LimitKind> {
    Err(LimitKind::Work) // Stub: task 13
}
