//! Requests to replay, one JSON object per line.
//!
//! `uri`, `body` and both parts of a header are a string, or `{"b64": "..."}` for bytes that are
//! not UTF-8.

use std::fmt;
use std::io::{self, BufRead, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

/// One request. Headers keep their order and repetition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub id: u64,
    pub class: String,
    pub site: String,
    pub method: String,
    pub uri: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct CorpusError {
    /// Counted from 1.
    pub line: u64,
    source: io::Error,
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.source)
    }
}

impl std::error::Error for CorpusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    untagged,
    expecting = "expected a string or an object with valid base64 in \"b64\""
)]
enum Bytes {
    Text(String),
    Base64(Base64),
}

/// A struct of its own because serde checks for unknown fields only there.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Base64 {
    b64: String,
}

impl Bytes {
    fn encode(bytes: &[u8]) -> Self {
        match str::from_utf8(bytes) {
            Ok(text) => Self::Text(text.to_owned()),
            Err(_) => Self::Base64(Base64 {
                b64: STANDARD.encode(bytes),
            }),
        }
    }

    fn decode(self) -> io::Result<Vec<u8>> {
        match self {
            Self::Text(text) => Ok(text.into_bytes()),
            Self::Base64(Base64 { b64 }) => STANDARD
                .decode(b64)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    id: u64,
    class: String,
    site: String,
    method: String,
    uri: Bytes,
    headers: Vec<(Bytes, Bytes)>,
    body: Bytes,
}

fn parse(line: &[u8]) -> io::Result<Case> {
    let line: Line = serde_json::from_slice(line)?;
    Ok(Case {
        id: line.id,
        class: line.class,
        site: line.site,
        method: line.method,
        uri: line.uri.decode()?,
        headers: line
            .headers
            .into_iter()
            .map(|(name, value)| Ok((name.decode()?, value.decode()?)))
            .collect::<io::Result<_>>()?,
        body: line.body.decode()?,
    })
}

struct Cases<R> {
    reader: R,
    line: u64,
    failed: bool,
}

impl<R: BufRead> Iterator for Cases<R> {
    type Item = Result<Case, CorpusError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        self.line = self.line.saturating_add(1);
        let mut text = Vec::new();
        let case = match self.reader.read_until(b'\n', &mut text) {
            Ok(0) => return None,
            Ok(_) => parse(&text),
            Err(error) => Err(error),
        };
        self.failed = case.is_err();
        Some(case.map_err(|source| CorpusError {
            line: self.line,
            source,
        }))
    }
}

/// Reads one case per line. The first error is the last item.
pub fn read_cases(r: impl BufRead) -> impl Iterator<Item = Result<Case, CorpusError>> {
    Cases {
        reader: r,
        line: 0,
        failed: false,
    }
}

/// Writes a case as one line that `read_cases` reads.
pub fn write_case(mut out: impl Write, case: &Case) -> io::Result<()> {
    let line = Line {
        id: case.id,
        class: case.class.clone(),
        site: case.site.clone(),
        method: case.method.clone(),
        uri: Bytes::encode(&case.uri),
        headers: case
            .headers
            .iter()
            .map(|(name, value)| (Bytes::encode(name), Bytes::encode(value)))
            .collect(),
        body: Bytes::encode(&case.body),
    };
    serde_json::to_writer(&mut out, &line)?;
    out.write_all(b"\n")
}
