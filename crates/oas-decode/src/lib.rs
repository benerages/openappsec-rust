//! Decoders for request data with fixed limits.

pub mod base64;
mod binary;
mod confluence;
mod content_type;
mod context;
mod decoder;
mod deep;
mod delimited;
pub mod detect;
mod graphql;
mod gzip;
mod header_value;
mod html;
mod json;
mod limits;
mod multipart;
mod pairs;
mod percent;
mod php;
mod screened;
mod select;
mod sink;
mod skipped;
mod stats;
mod urlencoded;
mod window;
mod xml;

pub use binary::BinaryText;
pub use confluence::Confluence;
pub use content_type::{ContentType, ContentTypeHeader};
pub use context::{
    Context, LearnedTypes, Location, LongValues, PartHeaders, SampleType, Samples, Split, TypeSet,
};
pub use decoder::Decoder;
pub use deep::{Deep, Leaf, LeafSink, Note};
pub use delimited::Delimited;
pub use graphql::GraphQl;
pub use gzip::Gzip;
pub use header_value::HeaderValue;
pub use html::Html;
pub use json::Json;
pub use limits::{Budget, LimitKind, Limits};
pub use multipart::Multipart;
pub use pairs::Pairs;
pub use percent::Percent;
pub use php::Php;
pub use screened::ScreenedJson;
pub use select::{Choice, Format, Place, select};
pub use sink::{FileType, Outcome, Sink, Skipped, ValueKind};
pub use skipped::{FileTail, PdfTail, SensorData};
pub use stats::{Endian, Stats};
pub use urlencoded::UrlEncoded;
pub use window::Window;
pub use xml::Xml;
