//! What the choice of a decoder needs to know besides the value.

use crate::ContentType;

/// The part of a request that a value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Location {
    Url,
    UrlParam,
    Referer,
    RefererParam,
    Header,
    Cookie,
    Body,
}

impl Location {
    pub fn name(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::UrlParam => "url_param",
            Self::Referer => "referer",
            Self::RefererParam => "referer_param",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Body => "body",
        }
    }
}

/// The separator at which a value was split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    Semicolon,
    Pipe,
}

/// What a value looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleType {
    HtmlInput,
    Urls,
    FreeText,
    FreeTextFrench,
    Pipes,
    LongRandomText,
    Base64,
    AdministrationConfig,
    LocalFilePath,
    SemicolonDelimiter,
    AsteriskDelimiter,
    CommaDelimiter,
    AmpersandDelimiter,
    BinaryInput,
}

impl SampleType {
    /// In the order of declaration.
    const ALL: [Self; 14] = [
        Self::HtmlInput,
        Self::Urls,
        Self::FreeText,
        Self::FreeTextFrench,
        Self::Pipes,
        Self::LongRandomText,
        Self::Base64,
        Self::AdministrationConfig,
        Self::LocalFilePath,
        Self::SemicolonDelimiter,
        Self::AsteriskDelimiter,
        Self::CommaDelimiter,
        Self::AmpersandDelimiter,
        Self::BinaryInput,
    ];

    /// The name in `waap.data`.
    pub fn name(self) -> &'static str {
        match self {
            Self::HtmlInput => "html_input",
            Self::Urls => "urls",
            Self::FreeText => "free_text",
            Self::FreeTextFrench => "free_text_french",
            Self::Pipes => "pipes",
            Self::LongRandomText => "long_random_text",
            Self::Base64 => "base64",
            Self::AdministrationConfig => "administration_config",
            Self::LocalFilePath => "local_file_path",
            Self::SemicolonDelimiter => "semicolon_delimiter",
            Self::AsteriskDelimiter => "asterisk_delimiter",
            Self::CommaDelimiter => "comma_delimiter",
            Self::AmpersandDelimiter => "ampersand_delimiter",
            Self::BinaryInput => "binary_input",
        }
    }

    fn bit(self) -> u16 {
        1 << (self as u16)
    }
}

/// A set of types. The empty set is what `waap.data` calls `unknown`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TypeSet(u16);

impl TypeSet {
    pub fn insert(&mut self, kind: SampleType) {
        self.0 |= kind.bit();
    }

    pub fn contains(self, kind: SampleType) -> bool {
        self.0 & kind.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `kind` is in the set and nothing else.
    pub fn is_only(self, kind: SampleType) -> bool {
        self.0 == kind.bit()
    }

    pub fn iter(self) -> impl Iterator<Item = SampleType> {
        let all = SampleType::ALL.into_iter();
        all.filter(move |kind| self.contains(*kind))
    }
}

/// Answers that need the patterns of the engine.
pub trait Samples {
    fn types(&self, value: &[u8]) -> TypeSet;
    fn is_binary(&self, value: &[u8]) -> bool;
}

/// Types that were learned for a parameter. The engine implements this for each request, because
/// the key can need the URI and the referer.
pub trait LearnedTypes {
    fn learned(&self, location: Location, name: &[u8]) -> TypeSet;
}

/// How values are divided that are too long to be scanned at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongValues {
    /// Parts next to each other.
    Parts,
    /// Each part begins with the last `bytes` of the one before.
    Overlapping { bytes: usize },
}

/// What becomes of the headers of the parts in a multipart body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartHeaders {
    /// They give only the name of the part.
    Ignored,
    /// File names and unusual headers are fields too.
    Examined,
}

/// What is known about a value before it is decoded.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub location: Location,
    pub content_type: ContentType,
    pub boundary: Option<&'a [u8]>,
    pub samples: &'a dyn Samples,
    pub learned: &'a dyn LearnedTypes,
    pub long_values: LongValues,
    pub part_headers: PartHeaders,
}
