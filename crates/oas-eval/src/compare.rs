//! Compares the decoders with what the parsers of the C++ agent found in the same input.
//!
//! Both files have one JSON object per line, in the same order. A case is
//! `{"id":1,"parser":"json","chunks":["<base64>"]}`, the parser is `json` or `urlencoded`. An
//! answer is `{"id":1,"fields":[["<base64 path>","<base64 value>"]],"error":false}`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::{Budget, Json, LimitKind, Limits, Outcome, Sink, UrlEncoded, ValueKind};
use serde::Deserialize;

/// So many differences without an explanation are kept, the others are only counted.
const KEPT: usize = 20;
/// So many fields of a difference are printed.
const PRINTED_FIELDS: usize = 3;
/// So many bytes of a path or value are printed.
const PRINTED_BYTES: usize = 80;

type Field = (Vec<u8>, Vec<u8>);

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Parser {
    Json,
    Urlencoded,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: u64,
    parser: Parser,
    #[serde(deserialize_with = "base64_list")]
    chunks: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: u64,
    #[serde(deserialize_with = "base64_pairs")]
    fields: Vec<Field>,
    error: bool,
}

fn decode<E: serde::de::Error>(text: &str) -> Result<Vec<u8>, E> {
    STANDARD.decode(text).map_err(E::custom)
}

fn base64_list<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<Vec<u8>>, D::Error> {
    let texts = Vec::<String>::deserialize(from)?;
    texts.iter().map(|text| decode(text)).collect()
}

fn base64_pairs<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<Field>, D::Error> {
    let texts = Vec::<(String, String)>::deserialize(from)?;
    texts
        .iter()
        .map(|(path, value)| Ok((decode(path)?, decode(value)?)))
        .collect()
}

/// A known way in which the results differ. Each looks at the whole result, so a field that is
/// missing for another reason is never explained.
struct Rule {
    id: &'static str,
    explains: fn(&Case, &Answer, &[Field]) -> bool,
}

const RULES: &[Rule] = &[Rule {
    id: "url-raw-byte",
    explains: url_raw_byte,
}];

/// C++ stops at a byte that is not printable ASCII and reports the beginning of the field there.
fn url_raw_byte(case: &Case, answer: &Answer, found: &[Field]) -> bool {
    let is_raw = |byte: &u8| !(b' '..=b'~').contains(byte);
    let Some(((path, value), before)) = answer.fields.split_last() else {
        return false;
    };
    let Some((same, [(whole_path, whole_value), ..])) = found.split_at_checked(before.len()) else {
        return false;
    };
    matches!(case.parser, Parser::Urlencoded)
        && answer.error
        && case.chunks.iter().flatten().any(is_raw)
        && same == before
        && whole_path.starts_with(path)
        && whole_value.starts_with(value)
        && (whole_path == path || value.is_empty())
}

/// The ids of the differences that are listed in a document.
///
/// An entry begins with a heading `## id` and has a line that starts with `Reason:` and one that
/// starts with `Example:`.
#[derive(Debug, Default)]
pub struct Allowed(Vec<&'static str>);

impl Allowed {
    pub fn parse(document: &str) -> Result<Self, String> {
        let mut ids = Vec::new();
        for entry in format!("\n{document}").split("\n## ").skip(1) {
            let heading = entry.lines().next().unwrap_or_default().trim();
            let Some(rule) = RULES.iter().find(|rule| rule.id == heading) else {
                return Err(format!("{heading}: no difference has this id"));
            };
            for label in ["Reason:", "Example:"] {
                let mut lines = entry.lines().filter_map(|line| line.strip_prefix(label));
                if !lines.any(|text| !text.trim().is_empty()) {
                    return Err(format!("{heading}: a line with \"{label}\" is missing"));
                }
            }
            if ids.contains(&rule.id) {
                return Err(format!("{heading} is listed twice"));
            }
            ids.push(rule.id);
        }
        Ok(Self(ids))
    }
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
}

/// The result for all inputs.
#[derive(Debug, Default)]
pub struct Comparison {
    /// Inputs that were compared.
    pub inputs: u64,
    /// Fields that C++ found in them.
    pub fields: u64,
    /// How many inputs each listed difference explains.
    pub explained: BTreeMap<&'static str, u64>,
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

    let (found, outcome) = decode_case(case);
    if found == answer.fields {
        return;
    }
    let rule = RULES
        .iter()
        .find(|rule| allowed.0.contains(&rule.id) && (rule.explains)(case, answer, &found));
    if let Some(rule) = rule {
        let count = result.explained.entry(rule.id).or_default();
        *count = count.saturating_add(1);
        return;
    }
    result.unexplained = result.unexplained.saturating_add(1);
    if result.differences.len() < KEPT {
        result.differences.push(Difference {
            id: case.id,
            parser: case.parser,
            missing: without(&answer.fields, &found),
            extra: without(&found, &answer.fields),
            limit: match outcome {
                Outcome::Incomplete(kind) => Some(kind),
                Outcome::Complete | Outcome::Malformed { .. } => None,
            },
        });
    }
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
}

fn decode_case(case: &Case) -> (Vec<Field>, Outcome) {
    let mut budget = Budget::new(Limits::default());
    let mut sink = Collect::default();
    // `finish` names the limit again if `push` hits one.
    let outcome = match case.parser {
        Parser::Json => {
            let mut decoder = Json::new(b"json");
            for chunk in &case.chunks {
                let _ = decoder.push(chunk, &mut budget, &mut sink);
            }
            decoder.finish(&mut budget, &mut sink)
        }
        Parser::Urlencoded => {
            let mut decoder = UrlEncoded::new(b'&');
            for chunk in &case.chunks {
                let _ = decoder.push(chunk, &mut budget, &mut sink);
            }
            decoder.finish(&mut budget, &mut sink)
        }
    };
    (sink.0, outcome)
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
        let parser = match self.parser {
            Parser::Json => "json",
            Parser::Urlencoded => "urlencoded",
        };
        let start = format!("id {} {parser}:", self.id);
        if let Some(kind) = self.limit {
            writeln!(f, "{start} the decoder stopped at a limit: {kind:?}")?;
        }
        if self.missing.is_empty() && self.extra.is_empty() {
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
        for (id, count) in &self.explained {
            writeln!(f, "{id}: {count}")?;
        }
        writeln!(f, "unexplained: {}", self.unexplained)?;
        for difference in &self.differences {
            write!(f, "{difference}")?;
        }
        Ok(())
    }
}
