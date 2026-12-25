//! Which headers are examined, and how.

use std::sync::LazyLock;

use oas_decode::{Budget, LimitKind, base64};
use regex::bytes::Regex;

use crate::{HeaderValues, Signatures, Switches};

const BEARER: &[u8] = b"bearer ";
const NEGOTIATE: &[u8] = b"negotiate ";

/// A token without a signature. The text is in lower case.
static UNSIGNED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?-u)"alg"\s*:\s*"none""#).ok());

/// The headers by their names in lower case, sorted by them.
pub(crate) struct Headers<'a>(Vec<(Vec<u8>, &'a [u8])>);

impl<'a> Headers<'a> {
    pub(crate) fn new(headers: &[(&'a [u8], &'a [u8])], which: HeaderValues) -> Self {
        let headers = headers.iter();
        let mut sorted: Vec<_> = headers
            .map(|(name, value)| (name.to_ascii_lowercase(), *value))
            .collect();
        // Equal names stay in their order.
        sorted.sort_by(|(one, _), (other, _)| one.cmp(other));
        if which == HeaderValues::Last {
            sorted.dedup_by(|(name, value), (kept_name, kept_value)| {
                let is_same = name == kept_name;
                if is_same {
                    *kept_value = *value;
                }
                is_same
            });
        }
        Self(sorted)
    }

    /// The last value of a header.
    pub(crate) fn last(&self, name: &[u8]) -> Option<&'a [u8]> {
        let mut headers = self.0.iter().rev();
        headers
            .find(|(other, _)| other == name)
            .map(|(_, value)| *value)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&[u8], &'a [u8])> {
        self.0.iter().map(|(name, value)| (&**name, *value))
    }
}

/// Whether a header needs no scan. `name` is in lower case.
pub(crate) fn is_clean(
    name: &[u8],
    value: &[u8],
    signatures: &Signatures,
    switches: Switches,
    budget: &mut Budget,
) -> Result<bool, LimitKind> {
    if matches!(name, b"x-newrelic-id" | b"x-newrelic-transaction") {
        return is_one_chunk_without_text(value, budget);
    }
    let clean = signatures.header_is_clean(name, value, switches.clean_headers);
    Ok(clean.unwrap_or(false))
}

/// Whether nothing but one run of Base64 for binary data is in the value.
fn is_one_chunk_without_text(value: &[u8], budget: &mut Budget) -> Result<bool, LimitKind> {
    let replaced = base64::replace(value, budget)?;
    let runs = replaced.decoded.saturating_add(replaced.deleted);
    Ok(replaced.text.is_empty() && runs == 1)
}

/// What the header `authorization` asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Token {
    /// Nothing is examined.
    Usual,
    /// The whole value is examined.
    Unusual,
    /// It has no signature. This is its decoded head in lower case.
    Unsigned(Vec<u8>),
}

impl Token {
    pub(crate) fn of(value: &[u8], budget: &mut Budget) -> Result<Self, LimitKind> {
        if let Some(rest) = after_prefix(value, BEARER) {
            let Some(end) = rest.iter().position(|byte| *byte == b'.') else {
                return Ok(Self::Usual);
            };
            let head = base64::align(rest.get(..end).unwrap_or_default());
            let text = base64::replace(&head, budget)?.text.to_ascii_lowercase();
            let is_unsigned = UNSIGNED.as_ref().is_none_or(|regex| regex.is_match(&text));
            return Ok(if text.is_empty() {
                Self::Unusual
            } else if is_unsigned {
                Self::Unsigned(text)
            } else {
                Self::Usual
            });
        }
        if let Some(rest) = after_prefix(value, NEGOTIATE)
            && !is_one_chunk_without_text(&base64::align(rest), budget)?
        {
            return Ok(Self::Unusual);
        }
        Ok(Self::Usual)
    }
}

/// `prefix` is in lower case. All of it is compared, entry `negotiate-prefix`.
fn after_prefix<'a>(value: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = value.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}
