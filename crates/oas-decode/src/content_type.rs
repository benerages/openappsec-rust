//! The header `Content-Type`.

use crate::header_value::HeaderValue;
use crate::{Budget, LimitKind};

/// The kinds of content that matter for decoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContentType {
    #[default]
    Unknown,
    Xml,
    Json,
    GraphQl,
    Html,
    Multipart,
    UrlEncoded,
    Wbxml,
}

impl ContentType {
    /// `value` is the media type without parameters. It ends at the first NUL. The case does not
    /// matter, and the first rule that fits counts.
    pub fn detect(value: &[u8]) -> Self {
        let value = value.split(|byte| *byte == 0).next().unwrap_or_default();
        let after_last = |sign| {
            let at = value.iter().rposition(|byte| *byte == sign)?;
            value.get(at..)?.get(1..)
        };
        let starts_with = |start: &str| {
            value
                .get(..start.len())
                .is_some_and(|begin| begin.eq_ignore_ascii_case(start.as_bytes()))
        };
        if after_last(b'+').is_some_and(|suffix| suffix.eq_ignore_ascii_case(b"xml")) {
            return Self::Xml;
        }
        match after_last(b'/') {
            None => return Self::Unknown,
            Some(subtype) if subtype.eq_ignore_ascii_case(b"xml") => return Self::Xml,
            Some(subtype) if subtype.eq_ignore_ascii_case(b"json") => return Self::Json,
            Some(_) => {}
        }
        let kinds = [
            ("application/json", Self::Json),
            ("application/graphql", Self::GraphQl),
            ("text/html", Self::Html),
            ("multipart/form-data", Self::Multipart),
            ("application/x-www-form-urlencoded", Self::UrlEncoded),
            ("application/vnd.ms-sync.wbxml", Self::Wbxml),
        ];
        kinds
            .into_iter()
            .find(|(start, _)| starts_with(start))
            .map_or(Self::Unknown, |(_, kind)| kind)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentTypeHeader {
    pub kind: ContentType,
    /// The last parameter with this name, if it is not empty. It is also here if the kind is not
    /// multipart. Only multipart uses it.
    pub boundary: Option<Vec<u8>>,
}

impl ContentTypeHeader {
    /// Reads the whole header value. It counts only as work: it is no part of the body, and it
    /// gives no field.
    pub fn parse(value: &[u8], budget: &mut Budget) -> Result<Self, LimitKind> {
        budget.work(value.len())?;
        let mut kind = None;
        let mut boundary = None;
        let mut field = |name: &[u8], value: &[u8]| {
            if kind.is_none() {
                kind = Some(ContentType::detect(name));
            } else if name.eq_ignore_ascii_case(b"boundary") {
                boundary = (!value.is_empty()).then(|| value.to_vec());
            }
            Ok(())
        };
        let mut header = HeaderValue::keeping_plus();
        header.read(value, &mut field)?;
        header.field_ended(&mut field)?;
        Ok(Self {
            kind: kind.unwrap_or_default(),
            boundary,
        })
    }
}
