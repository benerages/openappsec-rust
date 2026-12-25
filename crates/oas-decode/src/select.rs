//! Chooses the decoder for a value.

use crate::{Budget, Context, FileType, LimitKind, Stats};

/// One entry for each decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    ScreenedJson,
    SensorData,
    Json,
    Html,
    Gzip,
    Php,
    GraphQl,
    Confluence,
    Percent,
    Xml,
    Multipart,
    Pdf,
    File(FileType),
    Binary,
    UrlEncoded {
        separator: u8,
        percent: bool,
        plus: bool,
    },
    Delimited {
        separator: u8,
        name: &'static [u8],
    },
    Pairs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub format: Format,
    /// So many bytes of the value are left out.
    pub offset: usize,
}

/// Where in the nesting a value stands.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    pub depth: u8,
    pub key_depth: u16,
    pub key: &'a [u8],
    pub name: &'a [u8],
    /// The value is not cut into parts.
    pub whole: bool,
    pub below_multipart: bool,
    pub in_binary: bool,
    /// What the Base64 test recognised.
    pub file: Option<FileType>,
}

/// `None`: the value is not decoded any further.
pub fn select(
    _value: &[u8],
    _stats: &Stats,
    _place: &Place<'_>,
    _context: &Context<'_>,
    _budget: &mut Budget,
) -> Result<Option<Choice>, LimitKind> {
    Err(LimitKind::Work) // Stub: task 20
}
