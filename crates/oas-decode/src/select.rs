//! Chooses the decoder for a value.
//!
//! `docs/behaviour/select.md` has the table of the rows and the terms.

use std::cell::LazyCell;

use crate::detect::{
    file_type, has_bad_utf8, has_bare_utf8, has_pdf_header, is_confluence, is_php,
    is_screened_json, is_sensor_data, json_param, looks_like_json, prefixed_json, query_offset,
    starts_with_html_tag,
};
use crate::{
    Budget, ContentType, Context, Decoder, FileType, Json, LimitKind, Limits, Location, SampleType,
    Sink, Skipped, Stats, TypeSet, ValueKind,
};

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

/// `None`: the value is not decoded any further. The first row of the table that fits decides.
///
/// `stats` are those of the value with decoded HTML entities. The length of the value counts as
/// work, and once more if the JSON decoder has to read it.
pub fn select(
    value: &[u8],
    stats: &Stats,
    place: &Place<'_>,
    context: &Context<'_>,
    budget: &mut Budget,
) -> Result<Option<Choice>, LimitKind> {
    budget.work(value.len())?;
    let location = context.location;
    let from = |offset, format| Ok(Some(Choice { format, offset }));
    let all = |format| from(0, format);

    // Row 1
    if is_screened_json(value) {
        return all(Format::ScreenedJson);
    }
    // Row 2
    if place.depth == 1 && location == Location::Body && is_sensor_data(value) {
        return all(Format::SensorData);
    }
    // Row 3
    if place.depth == 2
        && location == Location::Cookie
        && let Some(offset) = prefixed_json(value)
    {
        return from(offset, Format::Json);
    }

    let learned = context.learned.learned(location, place.name);
    let types = LazyCell::new(|| context.samples.types(value));
    let is_learned = |kind| learned.contains(kind) && types.contains(kind);

    // Row 4
    if !matches!(location, Location::Referer | Location::Url) && is_learned(SampleType::HtmlInput) {
        return all(Format::Html);
    }
    // Row 5
    if location == Location::Body && value.starts_with(b"\x1f\x8b") {
        return all(Format::Gzip);
    }
    // Row 6
    if is_php(value) {
        return all(Format::Php);
    }
    // Row 7
    if is_graphql_place(place, context) && !value.is_empty() && is_malformed_json(value, budget)? {
        return all(Format::GraphQl);
    }
    if value.starts_with(b"[") || value.starts_with(b"{") {
        // Row 8
        if is_confluence(value) {
            return all(Format::Confluence);
        }
        if looks_like_json(value) {
            // Row 9
            if !stats.quote && has_encoded_quote(value) {
                return all(Format::Percent);
            }
            // Row 10
            return all(Format::Json);
        }
    }
    // Row 11
    if is_xml(value, location) {
        return all(Format::Xml);
    }
    // Row 12
    if place.depth == 1 && location == Location::Body && context.boundary.is_some() {
        return all(Format::Multipart);
    }
    if is_top_data(place)
        && (is_learned(SampleType::BinaryInput) || context.samples.is_binary(value))
    {
        // Row 13
        if has_pdf_header(value) {
            return all(Format::Pdf);
        }
        // Rows 14 and 15
        return all(file_type(value).map_or(Format::Binary, Format::File));
    }
    // Row 16
    if let Some(file) = place.file {
        return all(Format::File(file));
    }
    // Rows 17 to 22
    if let Some(delimiter) = Delimiter::first(learned)
        && types.contains(delimiter.kind)
    {
        let Delimiter {
            separator, name, ..
        } = delimiter;
        return all(if is_pair_text(value, separator) {
            Format::UrlEncoded {
                separator,
                percent: true,
                plus: true,
            }
        } else {
            Format::Delimited { separator, name }
        });
    }

    let ampersand = |percent| Format::UrlEncoded {
        separator: b'&',
        percent,
        plus: true,
    };
    // Reads the whole value, so only a row that needs it asks.
    let has_escapes = || stats.url_encoded && !has_bad_utf8(value);
    let is_group_a = is_group_a(stats);
    // Row 23
    if is_group_a && let Some(offset) = query_offset(value, stats) {
        return from(offset, ampersand(has_escapes()));
    }
    let is_pairs = is_ampersand_pairs(stats, place, location);
    if (is_pairs || stats.url_encoded) && !has_bare_utf8(value) {
        // Rows 24 and 26
        if is_pairs {
            let percent = if is_group_a {
                has_escapes()
            } else {
                stats.url_encoded
            };
            return all(ampersand(percent));
        }
        // Rows 25 and 27
        if has_escapes() {
            return all(Format::Percent);
        }
    }
    // Row 28
    if json_param(value).is_some() {
        return all(Format::Pairs);
    }
    // Row 29
    Ok(None)
}

fn is_top_data(place: &Place<'_>) -> bool {
    place.depth == 1 || place.depth == 2 && place.below_multipart
}

fn is_graphql_place(place: &Place<'_>, context: &Context<'_>) -> bool {
    let is_query = place.key == b"query";
    place.whole
        && match (place.depth, context.location) {
            (1, Location::UrlParam | Location::RefererParam) => is_query,
            (1, Location::Body) => context.content_type == ContentType::GraphQl,
            (2, Location::Body) => is_query && context.content_type == ContentType::Json,
            _ => false,
        }
}

/// Whether the JSON decoder reports an error. A value that stops early has none.
///
/// The fields are not used, so of `budget` this takes only work.
fn is_malformed_json(value: &[u8], budget: &mut Budget) -> Result<bool, LimitKind> {
    budget.work(value.len())?;
    let mut own = Budget::new(Limits {
        body_bytes: u64::MAX,
        depth: u16::MAX,
        fields: u32::MAX,
        layers: u8::MAX,
        output_bytes: u64::MAX,
        ratio: u32::MAX,
        work_bytes: u64::MAX,
    });
    let mut json = Json::new(b"");
    json.push(value, &mut own, &mut Ignore)?;
    Ok(json.is_malformed())
}

struct Ignore;

impl Sink for Ignore {
    fn field(&mut self, _path: &[u8], _value: &[u8], _kind: ValueKind) {}
    fn skipped(&mut self, _what: Skipped, _bytes: u64) {}
    fn external_entity(&mut self, _path: &[u8]) {}
}

fn has_encoded_quote(value: &[u8]) -> bool {
    value.windows(3).any(|part| part == b"%22")
}

fn is_xml(value: &[u8], location: Location) -> bool {
    let is_url = matches!(
        location,
        Location::Referer | Location::RefererParam | Location::Url | Location::UrlParam
    );
    !is_url
        && value.len() > 4
        && value
            .strip_prefix(b"<")
            .is_some_and(|text| !starts_with_html_tag(text))
}

/// A separator that can be learned.
#[derive(Clone, Copy)]
struct Delimiter {
    kind: SampleType,
    separator: u8,
    name: &'static [u8],
}

impl Delimiter {
    /// The first one that was learned counts, also if the value is not of its type.
    fn first(learned: TypeSet) -> Option<Self> {
        let all: [(SampleType, u8, &'static [u8]); 5] = [
            (SampleType::AmpersandDelimiter, b'&', b"amp"),
            (SampleType::Pipes, b'|', b"pipe"),
            (SampleType::SemicolonDelimiter, b';', b"sem"),
            (SampleType::AsteriskDelimiter, b'*', b"asterisk"),
            (SampleType::CommaDelimiter, b',', b"comma"),
        ];
        let mut all = all.into_iter();
        let (kind, separator, name) = all.find(|(kind, ..)| learned.contains(*kind))?;
        Some(Self {
            kind,
            separator,
            name,
        })
    }
}

/// Whether every piece has a `=`. The last piece can also be empty.
fn is_pair_text(value: &[u8], separator: u8) -> bool {
    if value.is_empty() {
        return true;
    }
    let pieces = value.strip_suffix(&[separator]).unwrap_or(value);
    let mut pieces = pieces.split(|byte| *byte == separator);
    pieces.all(|piece| piece.contains(&b'='))
}

fn is_ampersand_pairs(stats: &Stats, place: &Place<'_>, location: Location) -> bool {
    let is_cookie = location == Location::Cookie && place.key_depth == 2;
    stats.amp && stats.two_equal && !place.in_binary && (!stats.space || is_cookie)
}

fn is_group_a(stats: &Stats) -> bool {
    stats.slash && (stats.colon || stats.equal) && !stats.less
}
