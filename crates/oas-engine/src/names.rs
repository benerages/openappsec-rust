//! Names under which something is learned.

use oas_decode::Location;

/// Stands for a number or an identifier.
const NUMBER: &[u8] = b"_num";
/// So many hexadecimal digits are an identifier.
const IDENTIFIER_DIGITS: usize = 6;

/// Replaces the parts of a path that differ from request to request.
pub fn normalise_uri(uri: &[u8]) -> Vec<u8> {
    let path = uri.split(|byte| *byte == b'?').next().unwrap_or_default();
    let mut out = Vec::with_capacity(path.len());
    for (at, segment) in path.split(|byte| *byte == b'/').enumerate() {
        if at > 0 {
            out.push(b'/');
        }
        let is_number = is_number_segment(segment);
        out.extend_from_slice(if is_number { NUMBER } else { segment });
    }
    out
}

fn is_number_segment(segment: &[u8]) -> bool {
    let is_allowed = |byte: &u8| byte.is_ascii_hexdigit() || *byte == b'-';
    if !segment.iter().all(is_allowed) || !segment.iter().any(u8::is_ascii_digit) {
        return false;
    }
    let digits = segment.iter().filter(|byte| byte.is_ascii_hexdigit());
    segment.iter().all(u8::is_ascii_digit) || digits.count() >= IDENTIFIER_DIGITS
}

/// Replaces the parts of a name that differ from request to request.
pub fn normalise_param(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for run in
        name.chunk_by(|one, next| one.is_ascii_alphanumeric() && next.is_ascii_alphanumeric())
    {
        let is_identifier = run.len() >= IDENTIFIER_DIGITS && run.iter().all(u8::is_ascii_hexdigit);
        let is_number = is_identifier || run.iter().all(u8::is_ascii_digit);
        out.extend_from_slice(if is_number { NUMBER } else { run });
    }
    out
}

/// The key of a field for `Learned`.
pub fn filter_key(location: Location, name: &[u8], uri: &[u8], referer_path: &[u8]) -> Vec<u8> {
    let (location, name) = match location {
        Location::Header | Location::Cookie | Location::UrlParam => {
            (location, normalise_param(name))
        }
        Location::RefererParam => (Location::UrlParam, normalise_param(name)),
        Location::Body if name.is_empty() => (location, normalise_uri(uri)),
        Location::Body => (location, normalise_param(name)),
        Location::Url => (location, normalise_uri(uri)),
        Location::Referer => (Location::Url, normalise_uri(referer_path)),
    };
    [location.name().as_bytes(), &name].join(&b'#')
}
