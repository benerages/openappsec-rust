//! Which headers are examined, and how.

use std::sync::LazyLock;

use oas_decode::{Budget, LimitKind, base64};
use regex::bytes::Regex;

use crate::{CleanHeaders, HeaderValues, Signatures, Switches};

const BEARER: &[u8] = b"bearer ";
const NEGOTIATE: &[u8] = b"negotiate ";

/// A token without a signature. The text is in lower case.
static UNSIGNED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?-u)"alg"\s*:\s*"none""#).ok());

/// The headers by their names in lower case, sorted by them.
pub(crate) struct Headers<'a>(Vec<Header<'a>>);

struct Header<'a> {
    /// In lower case.
    name: Vec<u8>,
    value: &'a [u8],
    /// An earlier header has the same name and value. It is not examined again, but it can still be
    /// the last one of its name.
    is_repeat: bool,
}

impl<'a> Headers<'a> {
    pub(crate) fn new(headers: &[(&'a [u8], &'a [u8])], which: HeaderValues) -> Self {
        let headers = headers.iter();
        let mut sorted: Vec<_> = headers
            .map(|(name, value)| Header {
                name: name.to_ascii_lowercase(),
                value,
                is_repeat: false,
            })
            .collect();
        // Equal names stay in their order.
        sorted.sort_by(|one, other| one.name.cmp(&other.name));
        match which {
            HeaderValues::Last => sorted.dedup_by(|header, kept| {
                let is_same = header.name == kept.name;
                if is_same {
                    kept.value = header.value;
                }
                is_same
            }),
            HeaderValues::Every => mark_repeats(&mut sorted),
        }
        Self(sorted)
    }

    /// The last value of a header. The names are sorted, so few of them are compared.
    pub(crate) fn last(&self, name: &[u8]) -> Option<&'a [u8]> {
        let end = self.0.partition_point(|header| &*header.name <= name);
        let header = self.0.get(end.checked_sub(1)?)?;
        (header.name == name).then_some(header.value)
    }

    /// The headers to examine.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&[u8], &'a [u8])> {
        let headers = self.0.iter().filter(|header| !header.is_repeat);
        headers.map(|header| (&*header.name, header.value))
    }
}

/// Marks each header that has the name and the value of an earlier one. It sorts one reference for
/// each header of a repeated name, so it copies no value and does not compare each with each.
fn mark_repeats(sorted: &mut [Header<'_>]) {
    for of_one_name in sorted.chunk_by_mut(|one, other| one.name == other.name) {
        // Most names are there only once.
        if of_one_name.len() > 1 {
            let mut by_value: Vec<_> = of_one_name.iter_mut().collect();
            // Equal values stay in their order, so the first one is not marked.
            by_value.sort_by_key(|header| header.value);
            let mut before = None;
            for header in by_value {
                header.is_repeat = before == Some(header.value);
                before = Some(header.value);
            }
        }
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
    if switches.clean_headers == CleanHeaders::None {
        return Ok(false);
    }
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
