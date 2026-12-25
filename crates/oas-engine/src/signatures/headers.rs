//! Headers that need no scan.

use std::sync::LazyLock;

use regex::bytes::Regex;

use crate::{CleanHeaders, Signatures};

/// A longer value is never clean. Entry `clean-header-length`.
const CLEAN_BYTES: usize = 200;

/// One product with its version, as in `surrogate-capability`.
macro_rules! product {
    () => {
        r"\w[\w.-]*/\d[\d.]*"
    };
}

/// One capability of `surrogate-capability`.
macro_rules! capability {
    () => {
        concat!(
            r#"[\w.-]+=(?:""#,
            product!(),
            "(?: ",
            product!(),
            r#")*"|"#,
            product!(),
            ")"
        )
    };
}

/// These take the place of the patterns of the model with `CleanHeaders::Strict`. They are compiled
/// once for the whole process.
static STRICT: LazyLock<[(&str, Option<Regex>); 3]> = LazyLock::new(|| {
    [
        (
            "forwarded",
            r#"(?-u)\A[\w-]+=(?:"[\w.:\[\]-]*"|[\w.:\[\]-]+)(?:\s*[;,]\s*[\w-]+=(?:"[\w.:\[\]-]*"|[\w.:\[\]-]+))*\z"#,
        ),
        (
            "surrogate-capability",
            concat!(
                r"(?-u)\A",
                capability!(),
                r"(?:\s*,\s*",
                capability!(),
                r")*\z"
            ),
        ),
        (
            "x-operamini-phone",
            r"(?-u)\A[\w?.+-]*(?: [\w?.+-]+)? ?# ?[\w?.+-]*(?: [\w?.+-]+)*\z",
        ),
    ]
    .map(|(name, pattern)| (name, Regex::new(pattern).ok()))
});

impl Signatures {
    /// Whether the value is one that the header usually has. `None`: there is no rule. The case of
    /// the name does not matter.
    pub fn header_is_clean(&self, name: &[u8], value: &[u8], rules: CleanHeaders) -> Option<bool> {
        let mut headers = self.singles.headers.iter();
        let (header, pattern) =
            headers.find(|(header, _)| header.as_bytes().eq_ignore_ascii_case(name))?;
        if rules == CleanHeaders::None || value.len() > CLEAN_BYTES {
            return Some(false);
        }
        if rules == CleanHeaders::Strict
            && let Some((_, strict)) = STRICT.iter().find(|(name, _)| name == header)
        {
            // Without a pattern nothing is clean.
            return Some(strict.as_ref().is_some_and(|strict| strict.is_match(value)));
        }
        Some(pattern.is_match(value))
    }

    /// Whether the name of a header needs no scan.
    pub fn name_is_harmless(&self, name: &[u8]) -> bool {
        self.singles.good_header_name.is_match(name)
    }
}
