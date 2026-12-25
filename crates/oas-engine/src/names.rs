//! Names under which something is learned.

use oas_decode::Location;

/// Replaces the parts of a path that differ from request to request.
pub fn normalise_uri(uri: &[u8]) -> Vec<u8> {
    uri.to_vec() // Stub: task 18
}

/// Replaces the parts of a name that differ from request to request.
pub fn normalise_param(name: &[u8]) -> Vec<u8> {
    name.to_vec() // Stub: task 18
}

/// The key of a field for `Learned`.
pub fn filter_key(_location: Location, name: &[u8], _uri: &[u8], _referer_path: &[u8]) -> Vec<u8> {
    name.to_vec() // Stub: task 18
}
