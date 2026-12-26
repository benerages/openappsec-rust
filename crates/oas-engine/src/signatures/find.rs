//! Runs the patterns.

use std::borrow::Cow;
use std::fmt::Write;
use std::ops::Range;
use std::sync::LazyLock;

use oas_decode::{Budget, LimitKind, Outcome};

use crate::signatures::load::{Compiled, Search};
use crate::signatures::translate::find_named;
use crate::signatures::{Gate, List, PatternId};
use crate::{Findings, Signatures};

/// The most matches of one pattern in a value.
const MATCHES: usize = 5;

static GENERAL: LazyLock<[String; 1]> = LazyLock::new(|| ["General".to_owned()]);

#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    pub id: PatternId,
    pub name: &'a str,
    /// The text that was found, or the lower case word of a literal pattern.
    pub value: &'a [u8],
}

pub trait MatchSink {
    fn matched(&mut self, m: &Match<'_>);
}

/// Runs a list in its order. The outcome is `Complete` or `Incomplete`, never `Malformed`.
///
/// Without a gate every pattern runs, and the length of the value counts as work. A literal pattern
/// matches if its word is active, so a request list then fills a gate of its own. With a gate only
/// its patterns run, and nothing more is counted. The lists for responses have no gate and ignore
/// one.
pub fn find(
    sigs: &Signatures,
    list: List,
    gate: Option<&Gate>,
    value: &[u8],
    budget: &mut Budget,
    sink: &mut dyn MatchSink,
) -> Outcome {
    match search(sigs, list, gate, value, budget, sink) {
        Ok(()) => Outcome::Complete,
        Err(limit) => Outcome::Incomplete(limit),
    }
}

fn search(
    sigs: &Signatures,
    list: List,
    gate: Option<&Gate>,
    value: &[u8],
    budget: &mut Budget,
    sink: &mut dyn MatchSink,
) -> Result<(), LimitKind> {
    let patterns = match list {
        List::Specific => &sigs.lists.specific,
        List::Words => &sigs.lists.words,
        List::Pattern => &sigs.lists.pattern,
        List::ResponseWords | List::ResponsePattern => {
            budget.work(value.len())?;
            let patterns = if list == List::ResponseWords {
                &sigs.lists.response_words
            } else {
                &sigs.lists.response_pattern
            };
            for pattern in patterns {
                run(pattern, value, sink);
            }
            return Ok(());
        }
    };
    if let Some(gate) = gate {
        // This counts nothing, but a limit that was hit before stays hit.
        budget.work(0)?;
        for id in gate.patterns(list)? {
            if let Some(pattern) = patterns.get(usize::from(id.index)) {
                run(pattern, value, sink);
            }
        }
        return Ok(());
    }
    let mut gate = Gate::default();
    gate.fill(sigs, value, budget)?;
    let active = gate.patterns(list)?;
    for pattern in patterns {
        let is_literal = matches!(pattern.search, Search::Literal(_));
        if !is_literal || active.binary_search(&pattern.id).is_ok() {
            run(pattern, value, sink);
        }
    }
    Ok(())
}

/// Reports the matches of a pattern. The word of a literal is active.
fn run(pattern: &Compiled, value: &[u8], sink: &mut dyn MatchSink) {
    let mut report = |value: &[u8]| {
        sink.matched(&Match {
            id: pattern.id,
            name: &pattern.name,
            value,
        });
    };
    let in_value = |range| value.get(range).unwrap_or_default();
    match &pattern.search {
        Search::Literal(word) => report(word),
        Search::Whole(regex) => each_match(
            |start| regex.find_at(value, start).map(|found| found.range()),
            |range| report(in_value(range)),
        ),
        Search::Named(regex) => each_match(
            |start| find_named(regex, value, start),
            |range| report(in_value(range)),
        ),
    }
}

/// Each search starts at the end of the match before and sees the whole value.
fn each_match(
    mut next: impl FnMut(usize) -> Option<Range<usize>>,
    mut report: impl FnMut(Range<usize>),
) {
    let mut start = 0;
    for _ in 0..MATCHES {
        let Some(range) = next(start) else {
            return;
        };
        start = range.end;
        report(range);
    }
}

/// A list of texts in the findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TextList<'a> {
    Keywords,
    Regexes,
    /// The texts of the pattern with this name.
    Pattern(&'a str),
}

/// Adds a match to the findings. `long` and `binary` tell what the value is.
pub fn record(m: &Match<'_>, long: bool, binary: bool, sigs: &Signatures, out: &mut Findings) {
    record_with(m, long, binary, sigs, out, |_, texts, text| {
        if !texts.iter().any(|other| other == text) {
            texts.push(text.to_vec());
        }
    });
}

/// `record`, but `add` appends the texts to the lists.
pub(crate) fn record_with(
    m: &Match<'_>,
    long: bool,
    binary: bool,
    sigs: &Signatures,
    out: &mut Findings,
    mut add: impl FnMut(TextList<'_>, &mut Vec<Vec<u8>>, &[u8]),
) {
    let mut name = m.name;
    let mut word = Cow::Borrowed(m.value);
    if binary && word.len() <= 2 {
        return;
    }
    if name.contains("fast_reg") {
        if name.contains("evasion") {
            let bytes = distinct_bytes(m.value);
            word = Cow::Owned(if bytes.is_empty() {
                b"character_encoding".to_vec()
            } else {
                format!("encoded_{bytes}").into_bytes()
            });
            if long {
                name = "longtext";
            }
        } else {
            word = Cow::Borrowed(name.as_bytes());
        }
    }
    let is_encoding =
        *word == *b"character_encoding" || word.starts_with(b"\\") || word.starts_with(b"encoded_");
    if !((long || binary) && is_encoding) {
        let is_short_tag = word.len() <= 4 && word.starts_with(b"<") && word.ends_with(b">");
        let is_common = || sigs.singles.binary_keywords.is_match(name.as_bytes());
        if binary && (word.len() <= 2 || is_short_tag || is_common()) {
            return;
        }
        if m.id.list == List::Pattern {
            add(TextList::Regexes, &mut out.regexes, &word);
        } else {
            add(TextList::Keywords, &mut out.keywords, &word);
        }
    }
    if !out.patterns.contains_key(name) {
        out.patterns.insert(name.to_owned(), Vec::new());
    }
    if let Some(texts) = out.patterns.get_mut(name) {
        add(TextList::Pattern(name), texts, m.value);
    }
}

/// Each ASCII byte that is no letter or digit once, in the order of the first occurrences. The
/// text calls it `repr_uniq`.
fn distinct_bytes(value: &[u8]) -> String {
    let mut out = String::new();
    let mut seen = [false; 128];
    for byte in value {
        let Some(seen) = seen.get_mut(usize::from(*byte)) else {
            continue;
        };
        if byte.is_ascii_alphanumeric() || std::mem::replace(seen, true) {
            continue;
        }
        match byte {
            7 => out.push_str("\\a"),
            8 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            11 => out.push_str("\\v"),
            12 => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            b'\\' | b'\'' | b'"' | b'?' => {
                out.push('\\');
                out.push(char::from(*byte));
            }
            0..32 => {
                let _ = write!(out, "\\x{byte:02X}");
            }
            _ => out.push(char::from(*byte)),
        }
    }
    out
}

impl Signatures {
    /// The kinds of attack that a pattern name stands for. An unknown name has the type `General`.
    pub fn attack_types(&self, pattern_name: &str) -> &[String] {
        let types = self.singles.attack_types.get(pattern_name);
        types.map_or(GENERAL.as_slice(), Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The starts of the searches in a value of so many bytes, where each byte is a match, and the
    /// number of reported matches.
    fn searches(bytes: usize) -> (Vec<usize>, usize) {
        let (mut starts, mut reported) = (Vec::new(), Vec::new());
        let next = |start: usize| {
            starts.push(start);
            (start < bytes).then(|| start..start.saturating_add(1))
        };
        each_match(next, |range| reported.push(range));
        (starts, reported.len())
    }

    #[test]
    fn a_pattern_has_at_most_five_searches() {
        assert_eq!(searches(0), (vec![0], 0));
        assert_eq!(searches(1), (vec![0, 1], 1));
        assert_eq!(searches(4), (vec![0, 1, 2, 3, 4], 4));
        assert_eq!(searches(5), (vec![0, 1, 2, 3, 4], 5));
        assert_eq!(searches(1000), (vec![0, 1, 2, 3, 4], 5));
    }
}
