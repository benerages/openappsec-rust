//! Compares the decoders with what the parsers of the C++ agent found in the same input.
//!
//! Both files have one JSON object per line, in the same order. A case is
//! `{"id":1,"parser":"json","chunks":["<base64>"]}`, the parser is `json` or `urlencoded`. An
//! answer is `{"id":1,"fields":[["<base64 path>","<base64 value>"]],"error":false}`.

mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::{Budget, Json, LimitKind, Limits, Outcome, Sink, UrlEncoded, ValueKind};
use serde::{Deserialize, Serialize};

use rules::Match;

/// So many differences without an explanation are kept, the others are only counted.
const KEPT: usize = 20;
/// So many fields of a difference are printed.
const PRINTED_FIELDS: usize = 3;
/// So many bytes of a path or value are printed.
const PRINTED_BYTES: usize = 80;

type Field = (Vec<u8>, Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Parser {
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

/// Names the listed rules that explain the result, or none.
fn explain(case: &Case, answer: &Answer, allowed: &Allowed) -> BTreeSet<&'static str> {
    let input = case.chunks.concat();
    let rewritten = match case.parser {
        Parser::Json => rules::json(&input, answer.error, &allowed.0),
        Parser::Urlencoded => rules::urlencoded(&input, &allowed.0),
    };
    let mut used = rewritten.used;
    let expected = decode_chunks(case.parser, &[&rewritten.input]).fields;
    let mut fields = answer.fields.clone();
    if matches!(case.parser, Parser::Json) && allowed.0.contains(&rules::JSON_EMPTY_NAME) {
        for ((path, _), (expected, _)) in fields.iter_mut().zip(&expected) {
            if path.strip_prefix(b".") == Some(expected) {
                path.remove(0);
                used.insert(rules::JSON_EMPTY_NAME);
            }
        }
    }
    if matches!(case.parser, Parser::Urlencoded) && allowed.0.contains(&rules::URL_LONG_NAME) {
        for ((name, _), (expected, _)) in fields.iter_mut().zip(&expected) {
            if rules::is_kept_of_long_name(name, expected) {
                name.clone_from(expected);
                used.insert(rules::URL_LONG_NAME);
            }
        }
    }
    let explained = match rewritten.matches {
        Match::Equal => fields == expected,
        Match::LastIsCut => is_cut(&fields, &expected),
    };
    if explained { used } else { BTreeSet::new() }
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
            let Some(id) = rules::IDS.iter().find(|id| **id == heading) else {
                return Err(format!("{heading}: no difference has this id"));
            };
            for label in ["Reason:", "Example:"] {
                let mut lines = entry.lines().filter_map(|line| line.strip_prefix(label));
                if !lines.any(|text| !text.trim().is_empty()) {
                    return Err(format!("{heading}: a line with \"{label}\" is missing"));
                }
            }
            if ids.contains(id) {
                return Err(format!("{heading} is listed twice"));
            }
            ids.push(*id);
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
    /// The fields are equal, but C++ reports an error and the decoder does not.
    same_fields: bool,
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
    let decoded = decode_chunks(case.parser, &chunks);
    let found = &decoded.fields;
    let limit = match decoded.outcome {
        Outcome::Incomplete(kind) => Some(kind),
        Outcome::Complete | Outcome::Malformed { .. } => None,
    };
    if limit.is_some() {
        // Never equal, and no listed difference applies: nobody compared the rest.
        if decoded.is_beginning_of(&answer.fields) {
            result.over_a_limit = result.over_a_limit.saturating_add(1);
            return;
        }
    } else {
        let only_cpp_error = answer.error && decoded.outcome == Outcome::Complete;
        if *found == answer.fields && !only_cpp_error {
            result.equal = result.equal.saturating_add(1);
            return;
        }
        let rules = explain(case, answer, allowed);
        for id in &rules {
            let count = result.explained.entry(id).or_default();
            *count = count.saturating_add(1);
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
            missing: without(&answer.fields, found),
            extra: without(found, &answer.fields),
            limit,
            same_fields: *found == answer.fields,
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

/// What a decoder reported.
struct Decoded {
    fields: Vec<Field>,
    /// How many of them were reported before the end of the input.
    before_end: usize,
    outcome: Outcome,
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

fn decode_chunks(parser: Parser, chunks: &[&[u8]]) -> Decoded {
    let mut budget = Budget::new(Limits::default());
    let mut sink = Collect::default();
    // `finish` names the limit again if `push` hits one.
    let (before_end, is_malformed, outcome) = match parser {
        Parser::Json => {
            // C++ reports the path without its root.
            let mut decoder = Json::new(b"");
            for chunk in chunks {
                let _ = decoder.push(chunk, &mut budget, &mut sink);
            }
            let is_malformed = decoder.stopped_at().is_some();
            let before_end = sink.0.len();
            let outcome = decoder.finish(&mut budget, &mut sink);
            (before_end, is_malformed, outcome)
        }
        Parser::Urlencoded => {
            let mut decoder = UrlEncoded::new(b'&');
            for chunk in chunks {
                let _ = decoder.push(chunk, &mut budget, &mut sink);
            }
            let before_end = sink.0.len();
            (before_end, false, decoder.finish(&mut budget, &mut sink))
        }
    };
    Decoded {
        fields: sink.0,
        before_end,
        outcome,
        is_malformed,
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
        let parser = match self.parser {
            Parser::Json => "json",
            Parser::Urlencoded => "urlencoded",
        };
        let start = format!("id {} {parser}:", self.id);
        if let Some(kind) = self.limit {
            writeln!(f, "{start} the decoder stopped at a limit: {kind:?}")?;
        }
        if self.same_fields {
            return writeln!(f, "{start} only C++ reports an error");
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
        writeln!(f, "equal: {}", self.equal)?;
        for (id, count) in &self.explained {
            writeln!(f, "{id}: {count}")?;
        }
        writeln!(f, "over a limit: {}", self.over_a_limit)?;
        writeln!(f, "unexplained: {}", self.unexplained)?;
        for difference in &self.differences {
            write!(f, "{difference}")?;
        }
        Ok(())
    }
}
