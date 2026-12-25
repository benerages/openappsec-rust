//! The header `Content-Type`.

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
    /// `value` is the media type without parameters.
    pub fn detect(_value: &[u8]) -> Self {
        Self::Unknown // Stub: task 06
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentTypeHeader {
    pub kind: ContentType,
    pub boundary: Option<Vec<u8>>,
}

impl ContentTypeHeader {
    /// Reads the whole header value.
    pub fn parse(_value: &[u8], _budget: &mut Budget) -> Result<Self, LimitKind> {
        Err(LimitKind::Work) // Stub: task 06
    }
}
