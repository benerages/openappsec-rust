//! Compares the decoders with what the parsers of the C++ agent found in the same input.
//!
//! Both files have one JSON object per line, in the same order. A case is
//! `{"id":1,"parser":"json","chunks":["<base64>"]}`, for some parsers also with `args`. An answer
//! is `{"id":1,"fields":[["<base64 path>","<base64 value>"]],"error":false}`.

mod args;
mod fields;
mod rules;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::{
    BinaryText, Budget, Confluence, ContentType, ContentTypeHeader, Decoder, Delimited, FileTail,
    GraphQl, Gzip, HeaderValue, Html, Json, LimitKind, Limits, Multipart, Outcome, Pairs, PdfTail,
    Percent, Php, ScreenedJson, SensorData, Sink, Skipped, UrlEncoded, ValueKind, Xml,
};
use serde::{Deserialize, Serialize};

use crate::request_rules;

pub(crate) use args::Args;
pub(crate) use rules::confluence::without_trailing_byte;
pub(crate) use rules::json::{without_control_byte, without_open_end};

/// So many differences without an explanation are kept, the others are only counted.
const KEPT: usize = 20;
/// So many fields of a difference are printed.
const PRINTED_FIELDS: usize = 3;
/// So many bytes of a path or value are printed.
const PRINTED_BYTES: usize = 80;

/// The value that C++ reports for an external entity.
const CPP_EXTERNAL_ENTITY: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";

/// Path and value.
pub(crate) type Field = (Vec<u8>, Vec<u8>);

/// The names of the tool of the C++ agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Parser {
    Json,
    Urlencoded,
    Pairs,
    Percent,
    Delimiter,
    Multipart,
    Xml,
    Html,
    Confluence,
    Pdf,
    File,
    Sensor,
    Binary,
    Gzip,
    ScreenedJson,
    Php,
    Graphql,
    HeaderValue,
    /// The answer has the field `type` with the media type, and `boundary` if there is one.
    ContentType,
}

impl fmt::Display for Parser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseLine {
    id: u64,
    parser: Parser,
    #[serde(default)]
    args: Args,
    #[serde(deserialize_with = "base64_list")]
    chunks: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(try_from = "CaseLine")]
struct Case {
    id: u64,
    parser: Parser,
    args: Args,
    chunks: Vec<Vec<u8>>,
}

impl TryFrom<CaseLine> for Case {
    type Error = String;

    fn try_from(line: CaseLine) -> Result<Self, String> {
        line.args.check(line.parser)?;
        Ok(Self {
            id: line.id,
            parser: line.parser,
            args: line.args,
            chunks: line.chunks,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: u64,
    #[serde(deserialize_with = "base64_pairs")]
    fields: Vec<Field>,
    error: bool,
}

fn from_base64<E: serde::de::Error>(text: &str) -> Result<Vec<u8>, E> {
    STANDARD.decode(text).map_err(E::custom)
}

fn base64_list<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<Vec<u8>>, D::Error> {
    let texts = Vec::<String>::deserialize(from)?;
    texts.iter().map(|text| from_base64(text)).collect()
}

fn base64_pairs<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<Field>, D::Error> {
    let texts = Vec::<(String, String)>::deserialize(from)?;
    texts
        .iter()
        .map(|(path, value)| Ok((from_base64(path)?, from_base64(value)?)))
        .collect()
}

/// An input with a difference, for the rules.
pub(crate) struct Compared<'a> {
    pub parser: Parser,
    pub input: &'a [u8],
    /// The pieces of the input. What C++ keeps can depend on them.
    pub chunks: &'a [Vec<u8>],
    pub args: &'a Args,
    pub cpp: &'a [Field],
    pub cpp_error: bool,
    pub ours: &'a Decoded,
}

/// Whether `fields` are the `expected` ones up to the last, and of that at least the beginning.
fn is_cut(fields: &[Field], expected: &[Field]) -> bool {
    let Some(((path, value), before)) = fields.split_last() else {
        return false;
    };
    expected
        .split_last()
        .is_some_and(|((whole_path, whole_value), same)| {
            before == same
                && whole_path.starts_with(path)
                && whole_value.starts_with(value)
                && (whole_path == path || value.is_empty())
        })
}

/// The differences that are listed in documents.
///
/// An entry begins with a heading `## id` and has a line that starts with `Reason:` and one that
/// starts with `Example:`. A line that starts with `Consent:` says `open`, or who agreed and when:
/// `name, 2026-12-31`.
#[derive(Debug, Default)]
pub struct Allowed(BTreeMap<&'static str, Consent>);

/// Whether someone has to agree to a difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Consent {
    NotNeeded,
    Open,
    Given,
}

impl Allowed {
    /// Reads every file `*.md` in a folder.
    pub fn read(folder: &Path) -> Result<Self, String> {
        let read = || -> io::Result<Vec<_>> {
            let mut files = Vec::new();
            for entry in folder.read_dir()? {
                let path = entry?.path();
                if path.extension().is_some_and(|extension| extension == "md") {
                    files.push(path);
                }
            }
            files.sort();
            Ok(files)
        };
        let files = read().map_err(|error| format!("cannot read {}: {error}", folder.display()))?;
        let mut allowed = Self::default();
        for file in files {
            std::fs::read_to_string(&file)
                .map_err(|error| error.to_string())
                .and_then(|document| allowed.add(&document))
                .map_err(|error| format!("{}: {error}", file.display()))?;
        }
        Ok(allowed)
    }

    /// Adds the entries of a document.
    fn add(&mut self, document: &str) -> Result<(), String> {
        for entry in format!("\n{document}").split("\n## ").skip(1) {
            let heading = entry.lines().next().unwrap_or_default().trim();
            let mut ids = rules::ids().chain(request_rules::ids());
            let Some(id) = ids.find(|id| *id == heading) else {
                return Err(format!("{heading}: no difference has this id"));
            };
            for label in ["Reason:", "Example:"] {
                if !texts(entry, label).any(|text| !text.is_empty()) {
                    return Err(format!("{heading}: a line with \"{label}\" is missing"));
                }
            }
            let consent: Vec<_> = texts(entry, "Consent:").collect();
            let consent = match *consent {
                [] => Consent::NotNeeded,
                ["open"] => Consent::Open,
                [text] if is_name_and_date(text) => Consent::Given,
                _ => {
                    return Err(format!(
                        "{heading}: one line \"Consent: open\" or \"Consent: name, 2026-12-31\" is allowed"
                    ));
                }
            };
            if self.0.insert(id, consent).is_some() {
                return Err(format!("{heading} is listed twice"));
            }
        }
        Ok(())
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }

    fn is_open(&self, id: &str) -> bool {
        self.0.get(id) == Some(&Consent::Open)
    }
}

/// What follows the label in each line that starts with it.
fn texts<'a>(entry: &'a str, label: &str) -> impl Iterator<Item = &'a str> {
    entry
        .lines()
        .filter_map(move |line| Some(line.strip_prefix(label)?.trim()))
}

fn is_name_and_date(text: &str) -> bool {
    let Some((name, date)) = text.rsplit_once(',') else {
        return false;
    };
    let number = |text: &str, len| {
        let is_number = text.len() == len && text.bytes().all(|byte| byte.is_ascii_digit());
        is_number.then(|| text.parse::<u16>().ok()).flatten()
    };
    let parts: Vec<_> = date.trim().split('-').collect();
    let [year, month, day] = *parts else {
        return false;
    };
    !name.trim().is_empty()
        && name.trim() != "open"
        && number(year, 4).is_some()
        && number(month, 2).is_some_and(|month| (1..=12).contains(&month))
        && number(day, 2).is_some_and(|day| (1..=31).contains(&day))
}

/// The result for one input that nothing explains.
#[derive(Debug)]
struct Difference {
    id: u64,
    parser: Parser,
    /// Fields that only C++ finds.
    missing: Vec<Field>,
    /// Fields that only the decoder finds.
    extra: Vec<Field>,
    /// The limit that stopped the decoder.
    limit: Option<LimitKind>,
    /// Who reports an error alone. The fields can be equal.
    only_error_of: Option<&'static str>,
}

/// The result for all inputs.
#[derive(Debug, Default)]
pub struct Comparison {
    /// Inputs that were compared.
    pub inputs: u64,
    /// Fields that C++ found in them.
    pub fields: u64,
    /// How many inputs without a limit each listed difference explains. An input can show several.
    pub explained: BTreeMap<&'static str, u64>,
    /// Inputs with an explained difference that nobody has agreed to yet.
    pub consent_open: u64,
    /// Inputs with the same result as C++.
    pub equal: u64,
    /// Inputs that hit a limit, with the same fields as C++ up to there.
    pub over_a_limit: u64,
    /// Inputs with a difference that is not listed.
    pub unexplained: u64,
    /// Why the comparison ended before the last input.
    pub stopped: Option<String>,
    differences: Vec<Difference>,
}

impl Comparison {
    /// Every input has an answer and was compared.
    pub fn is_complete(&self) -> bool {
        self.stopped.is_none()
    }
}

/// Compares until the end of both files or the first line that does not fit.
pub fn compare(cases: impl BufRead, oracle: impl BufRead, allowed: &Allowed) -> Comparison {
    let mut result = Comparison::default();
    result.stopped = run(cases, oracle, allowed, &mut result).err();
    result
}

fn run(
    cases: impl BufRead,
    oracle: impl BufRead,
    allowed: &Allowed,
    result: &mut Comparison,
) -> Result<(), String> {
    let mut cases = Lines::new("cases", cases);
    let mut oracle = Lines::new("oracle", oracle);
    while let Some(case) = cases.next::<Case>()? {
        let Some(answer) = oracle.next::<Answer>()? else {
            return Err(format!("the oracle has no line for id {}", case.id));
        };
        if answer.id != case.id {
            return Err(format!(
                "the oracle has id {} where the cases have id {}",
                answer.id, case.id
            ));
        }
        compare_one(&case, &answer, allowed, result);
    }
    if let Some(answer) = oracle.next::<Answer>()? {
        return Err(format!("the cases have no line for id {}", answer.id));
    }
    if result.inputs == 0 {
        return Err("there are no cases".to_owned());
    }
    Ok(())
}

fn compare_one(case: &Case, answer: &Answer, allowed: &Allowed, result: &mut Comparison) {
    result.inputs = result.inputs.saturating_add(1);
    let fields = u64::try_from(answer.fields.len()).unwrap_or(u64::MAX);
    result.fields = result.fields.saturating_add(fields);

    let chunks: Vec<_> = case.chunks.iter().map(Vec::as_slice).collect();
    let decoded = decode(case.parser, &case.args, &chunks);
    let found = &decoded.fields;
    let cpp = &comparable(case.parser, &answer.fields);
    let limit = match decoded.outcome {
        Outcome::Incomplete(kind) => Some(kind),
        Outcome::Complete | Outcome::Malformed { .. } => None,
    };
    // An error tells the caller to examine the source too. No listed difference excuses that it
    // is missing. One that only the decoder reports needs an entry.
    let only_error_of = match decoded.outcome {
        Outcome::Complete if answer.error => Some("C++"),
        Outcome::Malformed { .. } if !answer.error => Some("the decoder"),
        _ => None,
    };
    if limit.is_some() {
        // Never equal, and no listed difference applies: nobody compared the rest.
        if decoded.is_beginning_of(cpp) {
            result.over_a_limit = result.over_a_limit.saturating_add(1);
            return;
        }
    } else if only_error_of != Some("C++") {
        if found == cpp && only_error_of.is_none() {
            result.equal = result.equal.saturating_add(1);
            return;
        }
        let compared = Compared {
            parser: case.parser,
            input: &case.chunks.concat(),
            chunks: &case.chunks,
            args: &case.args,
            cpp,
            cpp_error: answer.error,
            ours: &decoded,
        };
        let rules = rules::explain(&compared, allowed);
        for id in &rules {
            let count = result.explained.entry(id).or_default();
            *count = count.saturating_add(1);
        }
        if rules.iter().any(|id| allowed.is_open(id)) {
            result.consent_open = result.consent_open.saturating_add(1);
        }
        if !rules.is_empty() {
            return;
        }
    }
    result.unexplained = result.unexplained.saturating_add(1);
    if result.differences.len() < KEPT {
        result.differences.push(Difference {
            id: case.id,
            parser: case.parser,
            missing: without(cpp, found),
            extra: without(found, cpp),
            limit,
            only_error_of,
        });
    }
}

/// The fields of an answer in the form in which the decoder reports them.
fn comparable(parser: Parser, fields: &[Field]) -> Vec<Field> {
    let mut fields = fields.to_vec();
    if parser == Parser::ContentType {
        // The decoder keeps only the kind.
        for (_, value) in fields.iter_mut().filter(|(path, _)| path == b"type") {
            *value = kind_name(ContentType::detect(value));
        }
    }
    fields
}

fn kind_name(kind: ContentType) -> Vec<u8> {
    format!("{kind:?}").into_bytes()
}

/// The fields of `all` that are not in `others`. Every occurrence counts.
fn without(all: &[Field], others: &[Field]) -> Vec<Field> {
    let mut left = BTreeMap::<&Field, u64>::new();
    for field in others {
        let count = left.entry(field).or_default();
        *count = count.saturating_add(1);
    }
    all.iter()
        .filter(|field| match left.get_mut(field) {
            Some(count) if *count > 0 => {
                *count = count.saturating_sub(1);
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

#[derive(Default)]
struct Collect(Vec<Field>);

impl Sink for Collect {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.0.push((path.to_vec(), value.to_vec()));
    }

    /// C++ reports an empty field with a name for it.
    fn skipped(&mut self, what: Skipped, _bytes: u64) {
        let name = match what {
            Skipped::Pdf => "PDF",
            Skipped::File(_) => "BinaryFileSkip",
            Skipped::SensorData => "SENSOR_DATA",
        };
        self.0.push((name.into(), Vec::new()));
    }

    fn external_entity(&mut self, path: &[u8]) {
        self.0.push((path.to_vec(), CPP_EXTERNAL_ENTITY.to_vec()));
    }
}

/// What a decoder reported.
pub(crate) struct Decoded {
    pub fields: Vec<Field>,
    /// How many of them were reported before the end of the input.
    before_end: usize,
    pub outcome: Outcome,
    /// The decoder stopped at a byte that does not fit, before any limit.
    is_malformed: bool,
}

impl Decoded {
    /// Whether C++ found the same fields up to the limit that was hit. If the limit cut a field,
    /// the decoder reports the beginning of it at the end. If the decoder stopped before the
    /// limit, the limit is no reason for a missing field.
    fn is_beginning_of(&self, all: &[Field]) -> bool {
        if self.is_malformed {
            return self.fields == all;
        }
        let Some(expected) = all.get(..self.fields.len()) else {
            return false;
        };
        self.fields == expected
            || (self.before_end < self.fields.len() && is_cut(&self.fields, expected))
    }
}

/// Decodes with the decoder that belongs to the parser. The arguments were checked before.
pub(crate) fn decode(parser: Parser, args: &Args, chunks: &[&[u8]]) -> Decoded {
    match parser {
        // C++ reports the path without its root.
        Parser::Json => run_decoder(Json::new(b""), chunks),
        Parser::Urlencoded => {
            let (separator, percent, plus) = args.url_encoded();
            run_decoder(UrlEncoded::with_decoding(separator, percent, plus), chunks)
        }
        Parser::Pairs => run_decoder(Pairs::new(), chunks),
        Parser::Percent => run_decoder(Percent::new(), chunks),
        Parser::Delimiter => {
            let (separator, name) = args.delimiter();
            run_decoder(Delimited::new(separator, name), chunks)
        }
        Parser::Multipart => run_decoder(Multipart::new(args.boundary()), chunks),
        Parser::Xml => run_decoder(Xml::new(), chunks),
        Parser::Html => run_decoder(Html::new(), chunks),
        Parser::Confluence => run_decoder(Confluence::new(), chunks),
        Parser::Pdf => run_decoder(PdfTail::new(), chunks),
        Parser::File => run_decoder(FileTail::new(args.file_type()), chunks),
        Parser::Sensor => run_decoder(SensorData::new(), chunks),
        Parser::Binary => run_decoder(BinaryText::new(), chunks),
        Parser::Gzip => run_decoder(Gzip::new(), chunks),
        Parser::ScreenedJson => run_decoder(ScreenedJson::new(), chunks),
        Parser::Php => run_decoder(Php::new(), chunks),
        Parser::Graphql => run_decoder(GraphQl::new(), chunks),
        Parser::HeaderValue => run_decoder(HeaderValue::new(), chunks),
        Parser::ContentType => content_type(&chunks.concat()),
    }
}

fn run_decoder(mut decoder: impl Decoder, chunks: &[&[u8]]) -> Decoded {
    let mut budget = Budget::new(Limits::default());
    let mut sink = Collect::default();
    for chunk in chunks {
        // `finish` names the limit again if `push` hits one.
        let _ = decoder.push(chunk, &mut budget, &mut sink);
    }
    let before_end = sink.0.len();
    let is_malformed = decoder.stopped_at().is_some();
    let outcome = decoder.finish(&mut budget, &mut sink);
    Decoded {
        fields: sink.0,
        before_end,
        outcome,
        is_malformed,
    }
}

fn content_type(value: &[u8]) -> Decoded {
    let header = ContentTypeHeader::parse(value, &mut Budget::new(Limits::default()));
    let (fields, outcome) = match header {
        Ok(header) => {
            let boundary = header.boundary.filter(|boundary| !boundary.is_empty());
            let boundary = boundary.map(|boundary| (b"boundary".to_vec(), boundary));
            let kind = (b"type".to_vec(), kind_name(header.kind));
            (
                [kind].into_iter().chain(boundary).collect(),
                Outcome::Complete,
            )
        }
        Err(kind) => (Vec::new(), Outcome::Incomplete(kind)),
    };
    Decoded {
        before_end: fields.len(),
        fields,
        outcome,
        is_malformed: false,
    }
}

/// Reads one JSON value per line and names the line of an error.
struct Lines<R> {
    name: &'static str,
    reader: R,
    line: u64,
    text: Vec<u8>,
}

impl<R: BufRead> Lines<R> {
    fn new(name: &'static str, reader: R) -> Self {
        Self {
            name,
            reader,
            line: 0,
            text: Vec::new(),
        }
    }

    fn next<T: for<'de> Deserialize<'de>>(&mut self) -> Result<Option<T>, String> {
        self.line = self.line.saturating_add(1);
        self.text.clear();
        let mut read = || match self.reader.read_until(b'\n', &mut self.text)? {
            0 => Ok(None),
            _ => Ok(Some(serde_json::from_slice(&self.text)?)),
        };
        read().map_err(|error: io::Error| format!("{}: line {}: {error}", self.name, self.line))
    }
}

/// Prints bytes as text, cut after `PRINTED_BYTES`.
struct Short<'a>(&'a [u8]);

impl fmt::Display for Short<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.split_at_checked(PRINTED_BYTES) {
            Some((start, rest)) if !rest.is_empty() => {
                write!(f, "\"{}\" and {} bytes", start.escape_ascii(), rest.len())
            }
            _ => write!(f, "\"{}\"", self.0.escape_ascii()),
        }
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let start = format!("id {} {}:", self.id, self.parser);
        if let Some(kind) = self.limit {
            writeln!(f, "{start} the decoder stopped at a limit: {kind:?}")?;
        }
        if let Some(side) = self.only_error_of {
            writeln!(f, "{start} only {side} reports an error")?;
        } else if self.missing.is_empty() && self.extra.is_empty() {
            return writeln!(f, "{start} same fields in another order");
        }
        for (name, fields) in [("missing", &self.missing), ("extra", &self.extra)] {
            for (path, value) in fields.iter().take(PRINTED_FIELDS) {
                writeln!(f, "{start} {name} {} = {}", Short(path), Short(value))?;
            }
            let more = fields.len().saturating_sub(PRINTED_FIELDS);
            if more > 0 {
                writeln!(f, "{start} {name} {more} more")?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.is_complete() {
            "complete"
        } else {
            "incomplete"
        };
        writeln!(f, "The run is {state}.")?;
        writeln!(
            f,
            "{} inputs compared, C++ found {} fields in them",
            self.inputs, self.fields
        )?;
        writeln!(f, "equal: {}", self.equal)?;
        for (id, count) in &self.explained {
            writeln!(f, "{id}: {count}")?;
        }
        writeln!(f, "consent open: {}", self.consent_open)?;
        writeln!(f, "over a limit: {}", self.over_a_limit)?;
        writeln!(f, "unexplained: {}", self.unexplained)?;
        for difference in &self.differences {
            write!(f, "{difference}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// Inputs in pieces, and what C++ finds in them.
    type Known<'a> = (Parser, &'a [&'a [u8]], &'a [(&'a [u8], &'a [u8])], bool);

    const KNOWN: &[Known] = &[
        (
            Parser::Urlencoded,
            &[b"a=%&b=2&c=3", b"&d=4\n&e=5"],
            &[(b"a", b"%&b=2"), (b"c", b"3"), (b"d", b"")],
            true,
        ),
        (
            Parser::Urlencoded,
            &[b"a=1& b=2&c=3%4"],
            &[(b"a", b"1"), (b"b", b"2"), (b"c", b"3")],
            false,
        ),
        (
            Parser::Urlencoded,
            &[b"k", &[b'a'; 64 * 1024], b"=1&b=2"],
            &[(b"k", b"1"), (b"b", b"2")],
            false,
        ),
        (
            Parser::Json,
            &[b"[1,\"\\ud8", b"00x\",2,\"x\ny\",3,4]"],
            &[(b"", b"1"), (b"", b"?"), (b"", b"2")],
            true,
        ),
        (
            Parser::Json,
            &[br#"{"":{"a":1,"\udc00":2},"b":"x\ud800"}"#],
            &[(b".a", b"1"), (b".\xed\xb0\x80", b"2"), (b"b", b"x?")],
            false,
        ),
        // The fault can be in a field that only the decoder finds.
        (Parser::Json, &[b"[1,\"x\ny\",2,3]"], &[(b"", b"1")], true),
        (
            Parser::Json,
            &[b"{\"a\":{\"b\":1},\"k\":\"x\ny\",\"c\":{\"d\":2},\"e\":3}"],
            &[(b"a.b", b"1")],
            true,
        ),
        (Parser::Json, &[b"3"], &[], true),
        // The fields are equal, and only the decoder reports an error.
        (Parser::Json, &[b"[1]/* x"], &[(b"", b"1")], false),
        (
            Parser::Json,
            &[b"[1] 2 \"x"],
            &[(b"", b"1"), (b"", b"2")],
            false,
        ),
        // Percent, pairs and screened.
        (Parser::Percent, &[b"a%41", b"%4"], &[(b"", b"a")], false),
        (Parser::Percent, &[b"a\nb"], &[(b"", b"")], true),
        (Parser::Pairs, &[b"a b=1"], &[(b"b", b"1")], false),
        (Parser::Pairs, &[b"a=x\x01y", b"&b=2"], &[(b"a", b"")], true),
        (
            Parser::ScreenedJson,
            &[b"\"", &[b'a'; 4095], b"\""],
            &[(b"json_unscreenedjson_unscreened", &[b'a'; 4095])],
            false,
        ),
        // Header value and content type.
        (
            Parser::HeaderValue,
            &[b"form-data; name=\"a\"; filename=\"b.txt\""],
            &[
                (b"form-data", b""),
                (b"name", b"a"),
                (b"filename", b"b.txt"),
                (b"", b""),
            ],
            false,
        ),
        (
            Parser::HeaderValue,
            &[b"a=\"b;c\""],
            &[(b"a", b"b"), (b"c\"", b"")],
            false,
        ),
        (
            Parser::HeaderValue,
            &[b"ab%zcd=1"],
            &[(b"ab%zab%zcd", b"1")],
            false,
        ),
        (
            Parser::ContentType,
            &[b"multipart/form-data; boundary=+%41b"],
            &[(b"type", b"Multipart"), (b"boundary", b" Ab")],
            false,
        ),
        // XML.
        (
            Parser::Xml,
            &[b"<a k=\"x&amp;y&lt;\">t</a>"],
            &[(b"a.k", b"x&#38;y<"), (b"a", b"t")],
            false,
        ),
        (Parser::Xml, &[b"<a>]]></a>"], &[(b"a", b"]>")], true),
        (
            Parser::Xml,
            &[b"<?xml version=\"1.0\" encoding=\"utf-16\"?><a>x</a>"],
            &[],
            true,
        ),
        (
            Parser::Xml,
            &[b"<n:a k=\"1\" k=\"1\">&foo;</n:a>"],
            &[(b"a.k", b"1"), (b"a.k", b"1"), (b"a", b"")],
            false,
        ),
        (
            Parser::Xml,
            &[b"<a>x &foo; &lt;b&gt; y</a>"],
            &[(b"a", b"xby")],
            false,
        ),
        (Parser::Xml, &[b"<a>x<b</a>"], &[(b"a.b", b"")], true),
        (
            Parser::Xml,
            &[b"<a>\xc3\xa4", &[b'x'; 298], b" y</a>"],
            {
                const TEXT: [u8; 301] = {
                    let mut text = [b'x'; 301];
                    text[0] = 0xc3;
                    text[1] = 0xa4;
                    text[300] = b'y';
                    text
                };
                &[(b"a", &TEXT)]
            },
            false,
        ),
        (
            Parser::Xml,
            &[
                b"<r><p.q><",
                &[b'A'; 500],
                b"><",
                &[b'B'; 600],
                b"><m>1</m></",
                &[b'B'; 600],
                b"><n>2</n></",
                &[b'A'; 500],
                b"><o>3</o></p.q><s>4</s></r>",
            ],
            {
                /// `r.p.q.`, the letters A, a dot, all letters B that fit, a dot and `last`.
                const fn path<const LEN: usize>(last: u8) -> [u8; LEN] {
                    let mut path = [b'B'; LEN];
                    let mut at = 0;
                    while at < 506 {
                        path[at] = if at < 6 { b"r.p.q."[at] } else { b'A' };
                        at += 1;
                    }
                    path[506] = b'.';
                    path[LEN - 2] = b'.';
                    path[LEN - 1] = last;
                    path
                }
                &[
                    (&path::<1109>(b'm'), b"1"),
                    (&path::<508>(b'n'), b"2"),
                    (b"r.p.q.o", b"3"),
                    (b"r.p.s", b"4"),
                ]
            },
            false,
        ),
        // Confluence.
        (Parser::Confluence, &[b"{a:b}x"], &[(b"a.b", b"")], false),
        (Parser::Gzip, &[HELLO, HELLO], &[(b"gzip", b"hello")], false),
        // The checksum has a wrong last byte, because one is missing.
        (
            Parser::Gzip,
            &[b"\x1f\x8b\x08\0\0\0\0\0\0\xff\xcbH\xcd\xc9\xc9\x07\0\x86\xa6\x10\x05\0\0\0"],
            &[(b"gzip", b"")],
            true,
        ),
        // GraphQL.
        (
            Parser::Graphql,
            &[br#"{a(x:"\u0041\u0127\n")}"#],
            &[(b"a", b""), (b"x", b"A'\n")],
            false,
        ),
        (Parser::Graphql, &[b"{a}\0junk"], &[(b"a", b"")], false),
        // PHP.
        (
            Parser::Php,
            &[b"a:1:{i:0;s:1:\"x\";i:1;i:2;}"],
            &[(b"0", b"x")],
            true,
        ),
        (
            Parser::Php,
            &[b"a:1:{i:0;i:1;}a:1:{i:2;i:3;}"],
            &[(b"0", b"1")],
            true,
        ),
        (
            Parser::Php,
            &[b"C:3:\"Foo\":5:{i:1;}}"],
            &[(b"Foo", b""), (b"Integer", b"1")],
            true,
        ),
        (
            Parser::Php,
            &[b"C:3:\"Foo\":0:{}xi:1;"],
            &[(b"Foo", b""), (b"Integer", b"1")],
            false,
        ),
        // HTML.
        (Parser::Html, &[b"<p>x</p></p>"], &[(b"html", b"x")], true),
    ];

    /// `hello` as a gzip member.
    const HELLO: &[u8] =
        b"\x1f\x8b\x08\0\0\0\0\0\0\xff\xcbH\xcd\xc9\xc9\x07\0\x86\xa6\x106\x05\0\0\0";

    fn owned(fields: &[(&[u8], &[u8])]) -> Vec<Field> {
        fields
            .iter()
            .map(|(path, value)| (path.to_vec(), value.to_vec()))
            .collect()
    }

    #[test]
    fn a_fault_of_the_decoder_is_not_explained() {
        let allowed = Allowed(rules::ids().map(|id| (id, Consent::NotNeeded)).collect());
        let args = Args::default();
        let mut explained = BTreeSet::new();
        for (parser, chunks, fields, error) in KNOWN {
            let input = chunks.concat();
            let chunks: Vec<_> = chunks.iter().map(|chunk| chunk.to_vec()).collect();
            let cpp = owned(fields);
            let explain = |ours: &Decoded, cpp_error| {
                let compared = Compared {
                    parser: *parser,
                    input: &input,
                    chunks: &chunks,
                    args: &args,
                    cpp: &cpp,
                    cpp_error,
                    ours,
                };
                rules::explain(&compared, &allowed)
            };
            let pieces: Vec<_> = chunks.iter().map(Vec::as_slice).collect();
            let decoded = || decode(*parser, &args, &pieces);
            let rules = explain(&decoded(), *error);
            assert!(!rules.is_empty(), "{fields:?}");
            explained.extend(rules);
            // `html-structure` stands for errors of either side.
            let is_explained = !explain(&decoded(), !*error).is_empty();
            assert_eq!(is_explained, *parser == Parser::Html, "{fields:?}: error");
            let count = decoded().fields.len();
            for at in 0..count {
                let faults: [fn(&mut Vec<Field>, usize); 4] = [
                    |fields, at| drop(fields.remove(at)),
                    |fields, at| fields.insert(at, (b"z".to_vec(), b"9".to_vec())),
                    |fields, at| fields[at].0.push(b'z'),
                    |fields, at| fields[at].1.push(b'z'),
                ];
                for (fault, change) in faults.iter().enumerate() {
                    let mut decoded = decoded();
                    change(&mut decoded.fields, at);
                    let rules = explain(&decoded, *error);
                    assert!(rules.is_empty(), "{fields:?}: fault {fault} at {at}");
                }
            }
            let mut decoded = decoded();
            let wrong = match decoded.outcome {
                Outcome::Complete => Outcome::Malformed { offset: 0 },
                _ => Outcome::Complete,
            };
            for outcome in [wrong, Outcome::Incomplete(LimitKind::Work)] {
                decoded.outcome = outcome;
                assert!(
                    explain(&decoded, *error).is_empty(),
                    "{fields:?}: {outcome:?}"
                );
            }
        }
        let without_input: Vec<_> = rules::ids().filter(|id| !explained.contains(id)).collect();
        assert!(without_input.is_empty(), "not in KNOWN: {without_input:?}");
    }

    /// Reports the first byte. Stops at the second one if it is not `a`.
    #[derive(Default)]
    struct FirstByte {
        offset: u64,
        stopped: Option<u64>,
        hit: Option<LimitKind>,
    }

    impl Decoder for FirstByte {
        fn push(
            &mut self,
            data: &[u8],
            budget: &mut Budget,
            sink: &mut dyn Sink,
        ) -> Result<(), LimitKind> {
            for byte in data {
                match self.offset {
                    0 => sink.field(b"", &[*byte], ValueKind::Text),
                    1 if *byte != b'a' => self.stopped = Some(1),
                    _ => {}
                }
                self.offset = self.offset.saturating_add(1);
            }
            let result = budget.input(data.len());
            self.hit = result.err();
            result
        }

        fn stopped_at(&self) -> Option<u64> {
            self.stopped
        }

        fn finish(self, _budget: &mut Budget, _sink: &mut dyn Sink) -> Outcome {
            self.hit.map_or(Outcome::Complete, Outcome::Incomplete)
        }
    }

    #[test]
    fn a_limit_hides_no_missing_field_if_any_decoder_stopped_before() {
        let long = vec![b'a'; 2 * 1024 * 1024];
        let cpp = owned(&[(b"", b"1"), (b"", b"2")]);
        for (start, is_beginning) in [(&b"1a"[..], true), (b"1x", false)] {
            let decoded = run_decoder(FirstByte::default(), &[start, &long]);
            assert_eq!(decoded.outcome, Outcome::Incomplete(LimitKind::Body));
            assert_eq!(decoded.is_beginning_of(&cpp), is_beginning);
            assert!(decoded.is_beginning_of(&cpp[..1]));
        }
    }
}
