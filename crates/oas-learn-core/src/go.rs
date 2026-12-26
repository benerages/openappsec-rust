//! Functions that give the same results as those of Go's standard library.

// Stub: learnd 04
/// The natural logarithm with the bits that Go computes on amd64, for `x >= 1`.
#[must_use]
pub fn ln(_x: f64) -> f64 {
    f64::NAN
}

// Stub: learnd 04
/// `strings.TrimSpace`.
#[must_use]
pub fn trim_space(text: &str) -> &str {
    text
}

// Stub: learnd 04
/// `strings.EqualFold`.
#[must_use]
pub fn equal_fold(_a: &str, _b: &str) -> bool {
    false
}

// Stub: learnd 04
/// `path.Clean`, for any bytes.
#[must_use]
pub fn clean_path(_path: &[u8]) -> Vec<u8> {
    Vec::new()
}

// Stub: learnd 04
/// `strconv.Atoi`: a sign is allowed, an underscore is not.
#[must_use]
pub fn parse_int(_text: &str) -> Option<i64> {
    None
}
