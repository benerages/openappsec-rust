//! Turns recorded requests into inputs for the C++ tool.
//!
//! The format is in `docs/behaviour/request.md`.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, BufRead, Write};
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::Location;
use oas_engine::ScanOf;
use serde::Serialize;
use serde::de::{Deserialize, Deserializer, Error as _};
use sha2::{Digest, Sha256};

use crate::corpus::{Case, read_cases};
use crate::oracle::{Kind, SplitAt, bytes, bytes_list, read_answers};

/// The body of a request comes in parts of this size.
const PART_BYTES: usize = 65_536;
const MAX_URI_BYTES: usize = 32_768;
/// For all names and values together.
const MAX_HEADERS_BYTES: usize = 102_400;

const DEFAULT_SOURCE: &str = "192.0.2.1";

/// Names and values.
type Headers = Vec<(Vec<u8>, Vec<u8>)>;

/// One request for both sides.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestCase {
    pub id: u64,
    #[serde(deserialize_with = "bytes")]
    pub method: Vec<u8>,
    #[serde(deserialize_with = "bytes")]
    pub uri: Vec<u8>,
    /// Names as sent, in order.
    #[serde(deserialize_with = "headers")]
    pub headers: Headers,
    #[serde(deserialize_with = "chunks")]
    pub chunks: Vec<Vec<u8>>,
    /// The address of the client.
    #[serde(default = "default_source", deserialize_with = "address")]
    pub source: String,
    /// Takes the place of the address.
    #[serde(default)]
    pub source_identifier: Option<String>,
}

fn default_source() -> String {
    DEFAULT_SOURCE.to_owned()
}

fn address<'de, D: Deserializer<'de>>(from: D) -> Result<String, D::Error> {
    let text = String::deserialize(from)?;
    match text.parse::<IpAddr>() {
        Ok(_) => Ok(text),
        Err(error) => Err(D::Error::custom(format!("source: {error}"))),
    }
}

fn headers<'de, D: Deserializer<'de>>(from: D) -> Result<Headers, D::Error> {
    #[derive(serde::Deserialize)]
    struct Header(
        #[serde(deserialize_with = "bytes")] Vec<u8>,
        #[serde(deserialize_with = "bytes")] Vec<u8>,
    );
    let headers = Vec::<Header>::deserialize(from)?;
    Ok(headers
        .into_iter()
        .map(|Header(name, value)| (name, value))
        .collect())
}

fn chunks<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Vec<u8>>, D::Error> {
    let chunks = bytes_list(from)?;
    if chunks.iter().any(Vec::is_empty) {
        return Err(D::Error::custom("a part of the body is empty"));
    }
    Ok(chunks)
}

impl RequestCase {
    pub fn body(&self) -> Vec<u8> {
        self.chunks.concat()
    }

    /// Who sent the request, as the reputation sees it.
    pub fn client(&self) -> &[u8] {
        let identifier = self.source_identifier.as_ref();
        identifier.unwrap_or(&self.source).as_bytes()
    }

    /// The last value of a header. `name` is in lower case.
    pub(crate) fn header(&self, name: &str) -> Option<&[u8]> {
        let headers = self.headers.iter().map(|(name, value)| (&**name, &**value));
        last_header(headers, name)
    }
}

pub(crate) fn last_header<'a>(
    headers: impl DoubleEndedIterator<Item = (&'a [u8], &'a [u8])>,
    name: &str,
) -> Option<&'a [u8]> {
    let mut headers = headers.rev();
    let found = headers.find(|(other, _)| other.eq_ignore_ascii_case(name.as_bytes()));
    found.map(|(_, value)| value)
}

/// What `request_cases` did with the cases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prepared {
    pub written: u64,
    pub held_out: u64,
    pub repeated: u64,
    /// The URI is longer than allowed.
    pub long_uri: u64,
    /// Names and values of the headers are longer than allowed.
    pub long_headers: u64,
}

impl Prepared {
    pub fn cases(&self) -> u64 {
        [
            self.written,
            self.held_out,
            self.repeated,
            self.long_uri,
            self.long_headers,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

#[derive(Serialize)]
struct Line {
    id: u64,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    chunks: Vec<String>,
}

/// Writes every case once in the format of the C++ tool. The ids stay.
///
/// With `held_out`, a tenth of the cases goes there and is left out of `out`.
pub fn request_cases(
    cases: impl BufRead,
    mut out: impl Write,
    mut held_out: Option<&mut dyn Write>,
) -> io::Result<Prepared> {
    let mut prepared = Prepared::default();
    let mut seen = HashSet::new();
    for case in read_cases(cases) {
        let case = case.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let length = |all: usize, part: &Vec<u8>| all.saturating_add(part.len());
        let parts = case.headers.iter().flat_map(|(name, value)| [name, value]);
        if case.uri.len() > MAX_URI_BYTES {
            increase(&mut prepared.long_uri);
        } else if parts.fold(0, length) > MAX_HEADERS_BYTES {
            increase(&mut prepared.long_headers);
        } else if !seen.insert(fingerprint(&(
            &case.method,
            &case.uri,
            &case.headers,
            &case.body,
        ))) {
            increase(&mut prepared.repeated);
        } else {
            match &mut held_out {
                Some(held_out) if is_held_out(&case.site, case.id) => {
                    write_request(held_out, &case)?;
                    increase(&mut prepared.held_out);
                }
                _ => {
                    write_request(&mut out, &case)?;
                    increase(&mut prepared.written);
                }
            }
        }
    }
    Ok(prepared)
}

fn write_request(mut out: impl Write, case: &Case) -> io::Result<()> {
    let line = Line {
        id: case.id,
        method: STANDARD.encode(&case.method),
        uri: STANDARD.encode(&case.uri),
        headers: case
            .headers
            .iter()
            .map(|(name, value)| (STANDARD.encode(name), STANDARD.encode(value)))
            .collect(),
        chunks: case
            .body
            .chunks(PART_BYTES)
            .map(|part| STANDARD.encode(part))
            .collect(),
    };
    serde_json::to_writer(&mut out, &line)?;
    out.write_all(b"\n")
}

/// Whether a request belongs to the tenth that nobody looks at while something is improved.
///
/// It depends only on the SHA-256 of the site, a NUL byte and the id in decimal digits, read as a
/// number with the highest byte first. The rest of a division by 10 has to be 0.
pub fn is_held_out(site: &str, id: u64) -> bool {
    let hash = Sha256::digest(format!("{site}\0{id}"));
    let rest = hash.iter().fold(0_u32, |rest, byte| {
        rest.wrapping_mul(256)
            .wrapping_add(u32::from(*byte))
            .rem_euclid(10)
    });
    rest == 0
}

#[derive(Serialize)]
struct ApplyLine<'a> {
    id: u64,
    value: String,
    stage: &'a str,
    binary: bool,
    split: Option<SplitAt>,
}

/// Writes the distinct inputs of all scans in the answers, and returns how many there are.
///
/// Only a value has the flags of its record. A name is scanned without them.
pub fn apply_cases(answers: impl BufRead, mut out: impl Write) -> io::Result<u64> {
    let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    let mut answers = read_answers(answers).map_err(invalid)?;
    let mut seen = HashSet::new();
    let mut written = 0;
    while let Some(answer) = answers.next().map_err(invalid)? {
        for record in &answer.values {
            // The others have a result without a scan.
            if record.kind != Kind::Scanned {
                continue;
            }
            // C++ can report a text that is no location. It is scanned like a body.
            let stage = location(&record.location).unwrap_or(Location::Body).name();
            for scan in &record.scans {
                let (binary, split) = match scan.of {
                    ScanOf::Name => (false, None),
                    ScanOf::Value => (record.binary, record.split),
                };
                if !seen.insert(fingerprint(&(&scan.input, stage, binary, split))) {
                    continue;
                }
                increase(&mut written);
                let line = ApplyLine {
                    id: written,
                    value: STANDARD.encode(&scan.input),
                    stage,
                    binary,
                    split,
                };
                serde_json::to_writer(&mut out, &line)?;
                out.write_all(b"\n")?;
            }
        }
    }
    Ok(written)
}

pub(crate) fn location(name: &str) -> Option<Location> {
    let all = [
        Location::Url,
        Location::UrlParam,
        Location::Referer,
        Location::RefererParam,
        Location::Header,
        Location::Cookie,
        Location::Body,
    ];
    all.into_iter().find(|location| location.name() == name)
}

pub(crate) fn increase(count: &mut u64) {
    *count = count.saturating_add(1);
}

/// 128 bits, so that a large corpus need not stay in memory and two inputs never share a value
/// in practice.
fn fingerprint(input: &impl Hash) -> (u64, u64) {
    let half = |number: u8| {
        let mut hasher = DefaultHasher::new();
        number.hash(&mut hasher);
        input.hash(&mut hasher);
        hasher.finish()
    };
    (half(0), half(1))
}
