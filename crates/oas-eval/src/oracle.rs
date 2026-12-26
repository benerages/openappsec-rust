//! The answers of the C++ tool for whole requests.
//!
//! The format is in `docs/behaviour/request.md`. Unknown fields, missing fields and wrong types are
//! an error.

use std::collections::BTreeMap;
use std::io::{self, BufRead};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::Split;
use oas_engine::{ScanOf, Threat};
use serde::de::{Deserialize, DeserializeOwned, Deserializer, Error as _};
use serde_json::Value;

/// The first line. It describes the run.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleHeader {
    pub tool: String,
    pub format: u32,
    pub agent: String,
    pub arch: String,
    pub pcre2: String,
    /// The SHA-256 of the model.
    pub waap_data: String,
    pub state: String,
    /// The SHA-256 of the exceptions, if there are any.
    #[serde(default)]
    pub policy: Option<String>,
    /// `sequence`: the state goes on from one request to the next.
    pub isolate: String,
    pub char_signed: bool,
}

impl OracleHeader {
    /// Whether the answers can be compared with a run that uses the model and the exceptions with
    /// these SHA-256, and whose state goes on or not.
    pub fn check(
        &self,
        waap_data: &str,
        policy: Option<&str>,
        is_sequence: bool,
    ) -> Result<(), String> {
        if self.tool != "request_oracle" || self.format != 1 {
            return Err(format!(
                "the answers come from {} with the format {}, not from request_oracle with the format 1",
                self.tool, self.format
            ));
        }
        if self.state != "fresh" {
            return Err(format!(
                "the answers have the state {}, only fresh can be compared",
                self.state
            ));
        }
        if !self.waap_data.eq_ignore_ascii_case(waap_data) {
            return Err(format!(
                "the answers belong to the waap.data with the SHA-256 {}, the model has {waap_data}",
                self.waap_data
            ));
        }
        if self.policy.as_deref() != policy {
            let name = |hash: Option<&str>| hash.unwrap_or("none").to_owned();
            return Err(format!(
                "the answers have the exceptions {}, --policy has {}",
                name(self.policy.as_deref()),
                name(policy)
            ));
        }
        if (self.isolate == "sequence") != is_sequence {
            return Err(
                "--sequence has to be given for both sides or for none: the state goes on or not"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// The answer for one request.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleRequest {
    pub id: u64,
    /// In the order of the scans.
    pub values: Vec<Record>,
    pub best: BestPair,
    pub stage2: Stage2Pair,
    pub limits: UserLimits,
    pub verdict: Verdicts,
    pub blocked_at: BlockedAt,
    /// For people. They are not compared.
    #[serde(deserialize_with = "bytes_list")]
    pub notes: Vec<Vec<u8>>,
    /// Pattern searches that ended with an error.
    pub regex_errors: u64,
    /// Errors in the patterns that say whether a header is clean.
    #[serde(default)]
    pub header_errors: u64,
    /// Why there is no complete answer.
    #[serde(deserialize_with = "nullable")]
    pub error: Option<String>,
}

impl OracleRequest {
    /// Whether the answer says nothing about the request.
    pub fn is_unusable(&self) -> bool {
        self.error.is_some() || self.regex_errors > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    Head,
    Body,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Scanned,
    CookieSkipped,
    /// It has a fixed finding.
    Fixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SplitAt {
    Sem,
    Pipe,
}

impl From<SplitAt> for Split {
    fn from(split: SplitAt) -> Self {
        match split {
            SplitAt::Sem => Self::Semicolon,
            SplitAt::Pipe => Self::Pipe,
        }
    }
}

/// One value, or a part of a long one.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub stage: Place,
    pub rescan: bool,
    pub kind: Kind,
    /// C++ can report other texts than the names of `Location`.
    pub location: String,
    #[serde(deserialize_with = "bytes")]
    pub name: Vec<u8>,
    pub depth: u32,
    pub binary: bool,
    #[serde(deserialize_with = "nullable")]
    pub split: Option<SplitAt>,
    /// Always null.
    pub flags: (),
    #[serde(deserialize_with = "bytes")]
    pub value: Vec<u8>,
    pub skipped: bool,
    pub scans: Vec<ScanRecord>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRecord {
    #[serde(deserialize_with = "scan_of")]
    pub of: ScanOf,
    /// The text that was scanned.
    #[serde(deserialize_with = "bytes")]
    pub input: Vec<u8>,
    pub suspicious: bool,
    #[serde(deserialize_with = "bytes_list")]
    pub keywords: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub regexes: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_map")]
    pub patterns: BTreeMap<String, Vec<Vec<u8>>>,
    #[serde(deserialize_with = "bytes")]
    pub unescaped: Vec<u8>,
    #[serde(deserialize_with = "nullable")]
    pub scored: Option<Scored>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scored {
    #[serde(deserialize_with = "bytes_list")]
    pub keywords: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub filtered: Vec<Vec<u8>>,
    /// The keywords that the score was computed from.
    #[serde(deserialize_with = "bytes_list")]
    pub after_filter: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub pairs: Vec<Vec<u8>>,
    pub parts: Vec<f64>,
    pub coefs: Vec<f64>,
    pub score: f64,
    pub score_unfiltered: f64,
    pub ignored: bool,
    pub reported: bool,
    #[serde(deserialize_with = "nullable")]
    pub accepted: Option<bool>,
}

/// The best finding after the headers and at the end.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BestPair {
    #[serde(deserialize_with = "nullable")]
    pub head: Option<Best>,
    #[serde(deserialize_with = "nullable")]
    pub body: Option<Best>,
}

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Best {
    pub location: String,
    #[serde(deserialize_with = "bytes")]
    pub param: Vec<u8>,
    #[serde(deserialize_with = "bytes")]
    pub sample: Vec<u8>,
    pub score: f64,
    #[serde(deserialize_with = "bytes_list")]
    pub keywords: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub filtered: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub after_filter: Vec<Vec<u8>>,
    #[serde(deserialize_with = "bytes_list")]
    pub pairs: Vec<Vec<u8>>,
    pub parts: Vec<f64>,
    pub attack_types: Vec<String>,
    pub origin: Origin,
}

/// Where the best finding comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum Origin {
    /// The index of the record.
    Record(usize),
    Fixed(FixedOrigin),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixedOrigin {
    Jwt,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage2Pair {
    /// Null if a user limit or an exception decided.
    #[serde(deserialize_with = "nullable")]
    pub head: Option<Stage2>,
    #[serde(deserialize_with = "nullable")]
    pub end: Option<Stage2>,
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage2 {
    #[serde(deserialize_with = "threat")]
    pub threat: Threat,
    #[serde(rename = "final")]
    pub final_score: f64,
    pub reputation: f64,
    pub fp_factor: f64,
    pub mean: f64,
    pub variance: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitAction {
    Drop,
    Inspect,
    Accept,
}

/// What the policy with the user limits did.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserLimits {
    #[serde(deserialize_with = "nullable")]
    pub head: Option<LimitAction>,
    #[serde(deserialize_with = "nullable")]
    pub body: Option<LimitAction>,
    #[serde(deserialize_with = "nullable")]
    pub which: Option<String>,
}

/// Whether a request is blocked, for each confidence.
///
/// The answers of a sequence have only `critical`. Then the others are `false`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdicts {
    #[serde(deserialize_with = "is_block")]
    pub critical: bool,
    #[serde(default, deserialize_with = "is_block")]
    pub high: bool,
    #[serde(default, deserialize_with = "is_block")]
    pub medium: bool,
}

impl Verdicts {
    /// The same for all.
    pub fn all(block: bool) -> Self {
        Self {
            critical: block,
            high: block,
            medium: block,
        }
    }

    pub fn as_array(self) -> [bool; 3] {
        [self.critical, self.high, self.medium]
    }
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedAt {
    #[serde(deserialize_with = "nullable")]
    pub critical: Option<BlockPlace>,
    #[serde(default, deserialize_with = "nullable")]
    pub high: Option<BlockPlace>,
    #[serde(default, deserialize_with = "nullable")]
    pub medium: Option<BlockPlace>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockPlace {
    Head,
    Body,
    End,
}

/// With a function of its own, a field that can be null must still be there.
pub(crate) fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    from: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(from)
}

pub(crate) fn bytes<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
    STANDARD
        .decode(String::deserialize(from)?)
        .map_err(D::Error::custom)
}

/// Bytes in a place where serde takes no function.
#[derive(serde::Deserialize)]
struct Bytes(#[serde(deserialize_with = "bytes")] Vec<u8>);

pub(crate) fn bytes_list<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Vec<u8>>, D::Error> {
    let list = Vec::<Bytes>::deserialize(from)?;
    Ok(list.into_iter().map(|Bytes(bytes)| bytes).collect())
}

fn bytes_map<'de, D: Deserializer<'de>>(
    from: D,
) -> Result<BTreeMap<String, Vec<Vec<u8>>>, D::Error> {
    let map = BTreeMap::<String, Vec<Bytes>>::deserialize(from)?;
    let lists = map.into_iter().map(|(name, list)| {
        let list = list.into_iter().map(|Bytes(bytes)| bytes).collect();
        (name, list)
    });
    Ok(lists.collect())
}

fn scan_of<'de, D: Deserializer<'de>>(from: D) -> Result<ScanOf, D::Error> {
    match String::deserialize(from)?.as_str() {
        "name" => Ok(ScanOf::Name),
        "value" => Ok(ScanOf::Value),
        other => Err(D::Error::unknown_variant(other, &["name", "value"])),
    }
}

fn threat<'de, D: Deserializer<'de>>(from: D) -> Result<Threat, D::Error> {
    match u8::deserialize(from)? {
        0 => Ok(Threat::None),
        1 => Ok(Threat::Info),
        2 => Ok(Threat::Low),
        3 => Ok(Threat::Medium),
        4 => Ok(Threat::High),
        other => Err(D::Error::custom(format!("{other} is not a threat"))),
    }
}

fn is_block<'de, D: Deserializer<'de>>(from: D) -> Result<bool, D::Error> {
    match String::deserialize(from)?.as_str() {
        "block" => Ok(true),
        "pass" => Ok(false),
        other => Err(D::Error::unknown_variant(other, &["pass", "block"])),
    }
}

/// Reads one JSON value per line and names the line of an error.
pub(crate) struct JsonLines<R> {
    name: &'static str,
    reader: R,
    line: u64,
    text: Vec<u8>,
}

impl<R: BufRead> JsonLines<R> {
    pub(crate) fn new(name: &'static str, reader: R) -> Self {
        Self {
            name,
            reader,
            line: 0,
            text: Vec::new(),
        }
    }

    /// Reads the next line. `false` at the end.
    fn advance(&mut self) -> Result<bool, String> {
        self.line = self.line.saturating_add(1);
        self.text.clear();
        let read = self.reader.read_until(b'\n', &mut self.text);
        read.map(|bytes| bytes > 0)
            .map_err(|error| self.error(&error))
    }

    fn parse<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.text).map_err(|error| self.error(&error.into()))
    }

    fn error(&self, error: &io::Error) -> String {
        format!("{}: line {}: {error}", self.name, self.line)
    }

    pub(crate) fn next<T: DeserializeOwned>(&mut self) -> Result<Option<T>, String> {
        Ok(if self.advance()? {
            Some(self.parse()?)
        } else {
            None
        })
    }
}

/// The answers of one run.
pub struct Answers<R> {
    header: Option<OracleHeader>,
    /// The first line, if it is an answer.
    first: Option<OracleRequest>,
    lines: JsonLines<R>,
}

/// Reads answers with or without the line that describes the run.
pub fn read_answers<R: BufRead>(reader: R) -> Result<Answers<R>, String> {
    let mut lines = JsonLines::new("answers", reader);
    let (mut header, mut first) = (None, None);
    if lines.advance()? {
        if lines.parse::<Value>()?.get("tool").is_some() {
            header = Some(lines.parse()?);
        } else {
            first = Some(lines.parse()?);
        }
    }
    Ok(Answers {
        header,
        first,
        lines,
    })
}

impl<R: BufRead> Answers<R> {
    pub fn header(&self) -> Option<&OracleHeader> {
        self.header.as_ref()
    }

    /// The next answer, `None` at the end.
    #[allow(clippy::should_implement_trait)] // An error ends the file, so this is no iterator.
    pub fn next(&mut self) -> Result<Option<OracleRequest>, String> {
        match self.first.take() {
            Some(first) => Ok(Some(first)),
            None => self.lines.next(),
        }
    }
}
