//! Searches one value for signs of an attack.
//!
//! The rules and the numbers of the steps are in `docs/behaviour/scan.md`. Each step undoes one kind
//! of disguise and searches the text again.

use std::borrow::Cow;
use std::collections::BTreeMap;

use oas_decode::{Budget, LimitKind, Location, Outcome, Split, detect};
use regex::bytes::Regex;

use crate::normalise::{
    contains_invalid_hex, find_broken_utf8, fix_broken_utf8, fix_invalid_hex, has_percent_encoding,
    is_binary_text, replace_all, sub, unescape, unescape_unicode,
};
use crate::signatures::Ignored;
use crate::{Gate, List, Match, MatchSink, Signatures, ValueWork, find, record};

const PROBING: &str = "probing";
const REPETITION: &str = "repetition";
const SEPARATOR: &str = "os_cmd_sep_medium_acuracy";
const EVASION: &str = "evasion";
/// More bytes than this that repeat one of the two before them give the keyword `repetition`.
const REPEATED_BYTES: usize = 100;
/// A header without these keywords is the usual one. Every part of the text counts.
const USUAL_IN_HEADERS: &[u8] = br"\(/);$=";
/// So many bytes stay of a matched text that is not kept. They are enough for the keywords and the
/// score, because all words of the model are shorter.
const SHORT_BYTES: usize = 64;
/// Keywords with one of these say nothing after a hexadecimal number was decoded.
const HEX_NOISE: [&str; 6] = [
    "os_cmd_high_acuracy_fast_reg",
    "regex_code_execution",
    "quotes_ev_fast_reg",
    "encoded_",
    "medium_acuracy",
    "high_acuracy_fast_reg_xss",
];

/// The place of a value, as far as the search depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Url,
    Referer,
    Header,
    Cookie,
    Other,
}

impl From<Location> for Stage {
    fn from(location: Location) -> Self {
        match location {
            Location::Url => Self::Url,
            Location::Referer => Self::Referer,
            Location::Header => Self::Header,
            Location::Cookie => Self::Cookie,
            Location::UrlParam | Location::RefererParam | Location::Body => Self::Other,
        }
    }
}

/// A value and what is known about it.
#[derive(Clone, Copy, Debug)]
pub struct Sample<'a> {
    pub value: &'a [u8],
    pub stage: Stage,
    pub binary: bool,
    pub split: Option<Split>,
}

/// What was found in a value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub keywords: Vec<Vec<u8>>,
    pub regexes: Vec<Vec<u8>>,
    /// The matched texts for each pattern name.
    pub patterns: BTreeMap<String, Vec<Vec<u8>>>,
    /// The value without its escapes.
    pub unescaped: Vec<u8>,
}

#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// `Some` if the value is suspicious, also without a keyword.
    pub findings: Option<Findings>,
    /// `Complete` or `Incomplete`, never `Malformed`.
    pub outcome: Outcome,
}

/// Memory that is used again for each value.
#[derive(Debug, Default)]
pub struct Scratch {
    steps: Vec<&'static str>,
    texts: Texts,
    /// The words of the value without its escapes.
    first: Gate,
    /// The words of the text of a later step.
    later: Gate,
    searched: Vec<Searched>,
}

impl Scratch {
    /// The steps of the last value whose condition held, in order. They have the names of the
    /// tables in `docs/behaviour/scan.md`.
    pub fn steps(&self) -> &[&'static str] {
        &self.steps
    }
}

#[derive(Debug, Default)]
struct Texts {
    unquoted: Vec<u8>,
    /// The value without its escapes. The steps never change it.
    plain: Vec<u8>,
    /// The text that a step searches.
    made: Vec<u8>,
    /// What comes before `made`.
    half: Vec<u8>,
    tmp: Vec<u8>,
}

impl Texts {
    /// Makes `made` from `half`.
    fn unescape_half(&mut self, budget: &mut Budget) -> Result<(), LimitKind> {
        unescape(&self.half, &mut self.made, &mut self.tmp, budget)
    }
}

/// A text that was searched for the value. All that was found in it is still in the findings.
#[derive(Debug)]
struct Searched {
    text: Vec<u8>,
    long: bool,
    /// `List::Pattern` was searched too, and not only the other two lists.
    with_patterns: bool,
}

impl Searched {
    fn is(&self, text: &[u8], long: bool) -> bool {
        self.long == long && self.text == text
    }
}

/// The most that one scan may use, and what it has used.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Usage {
    pub(crate) work: u64,
    /// The bytes that the findings keep of what the patterns matched.
    pub(crate) texts: u64,
}

pub fn scan(
    sample: &Sample<'_>,
    sigs: &Signatures,
    work: ValueWork,
    scratch: &mut Scratch,
    budget: &mut Budget,
) -> Scan {
    let bytes = sample.value.len();
    let most = work.limits().map(|limits| Usage {
        work: limits.scan_work(bytes),
        texts: limits.scan_texts(bytes),
    });
    scan_within(sample, sigs, most, scratch, budget).0
}

/// A scan with these limits of its own, and what it used of them. `None`: as `Unbounded`.
pub(crate) fn scan_within(
    sample: &Sample<'_>,
    sigs: &Signatures,
    most: Option<Usage>,
    scratch: &mut Scratch,
    budget: &mut Budget,
) -> (Scan, Usage) {
    let mut kept = most.map(|most| Kept {
        left: most.texts,
        used: 0,
        is_full: false,
    });
    if let Some(most) = most {
        budget.begin_share(most.work);
    }
    let result = scan_value(sample, sigs, kept.as_mut(), scratch, budget);
    // These can be as long as all passes together.
    scratch.searched.clear();
    let used = Usage {
        work: budget.end_share(),
        texts: kept.map_or(0, |kept| kept.used),
    };
    (result, used)
}

fn scan_value(
    sample: &Sample<'_>,
    sigs: &Signatures,
    kept: Option<&mut Kept>,
    scratch: &mut Scratch,
    budget: &mut Budget,
) -> Scan {
    let Scratch {
        steps,
        texts,
        first,
        later,
        searched,
    } = scratch;
    steps.clear();
    let ignored = match sample.stage {
        Stage::Url | Stage::Referer => &sigs.singles.ignored_in_url,
        Stage::Header | Stage::Cookie => &sigs.singles.ignored_in_headers,
        Stage::Other => &sigs.singles.ignored,
    };
    // Step 2
    let harmless = ignored.harmless.as_ref();
    if harmless.is_some_and(|harmless| harmless.is_match(sample.value)) {
        return Scan {
            findings: None,
            outcome: Outcome::Complete,
        };
    }
    // Steps 3 and 4
    detect::unquote(sample.value, true, &mut texts.unquoted);
    let binary = sample.binary || is_binary_text(&texts.unquoted) || is_binary_text(sample.value);
    let mut run = Run {
        sample,
        sigs,
        ignored,
        budget,
        steps,
        first,
        gate: later,
        searched,
        kept,
        found: Findings::default(),
        dropped: Vec::new(),
        words: 0,
        binary,
        long: false,
        no_spaces: false,
        decoded: false,
        repetition: false,
        probing: false,
    };
    let passes = run.all_passes(texts);
    // Step 23 and the decision also follow after a limit.
    run.remove_dropped();
    let (suspicious, last) = run.decide(&texts.plain);
    let outcome = match passes.and(last) {
        // After a limit for work nothing more is found, so this one was hit before it.
        _ if run.kept.is_some_and(|kept| kept.is_full) => Outcome::Incomplete(LimitKind::Output),
        Ok(()) => Outcome::Complete,
        Err(limit) => Outcome::Incomplete(limit),
    };
    let mut findings = run.found;
    let findings = suspicious.then(|| {
        findings.unescaped.clone_from(&texts.plain);
        findings
    });
    Scan { findings, outcome }
}

/// Searches a part of a response.
pub fn scan_response(value: &[u8], sigs: &Signatures, budget: &mut Budget) -> Scan {
    let mut found = Findings::default();
    let mut outcome = Outcome::Complete;
    for list in [List::ResponseWords, List::ResponsePattern] {
        let mut recorder = Recorder {
            sigs,
            long: false,
            binary: false,
            kept: None,
            found: &mut found,
        };
        outcome = find(sigs, list, None, value, budget, &mut recorder);
        if outcome != Outcome::Complete {
            break;
        }
    }
    Scan {
        findings: (!found.keywords.is_empty()).then_some(found),
        outcome,
    }
}

struct Recorder<'a> {
    sigs: &'a Signatures,
    long: bool,
    binary: bool,
    /// `None`: every text is kept.
    kept: Option<&'a mut Kept>,
    found: &'a mut Findings,
}

impl MatchSink for Recorder<'_> {
    fn matched(&mut self, m: &Match<'_>) {
        let Some(kept) = &mut self.kept else {
            record(m, self.long, self.binary, self.sigs, self.found);
            return;
        };
        let mut new = Findings::default();
        record(m, self.long, self.binary, self.sigs, &mut new);
        kept.add(&mut self.found.keywords, new.keywords);
        kept.add(&mut self.found.regexes, new.regexes);
        for (name, texts) in new.patterns {
            kept.add(self.found.patterns.entry(name).or_default(), texts);
        }
    }
}

/// Counts the texts in the findings.
#[derive(Debug)]
struct Kept {
    left: u64,
    used: u64,
    /// A text did not fit. No other one is kept after it.
    is_full: bool,
}

impl Kept {
    /// Appends the texts that are not there. Of those that do not fit, a short form is appended.
    fn add(&mut self, texts: &mut Vec<Vec<u8>>, new: Vec<Vec<u8>>) {
        for mut text in new {
            if texts.contains(&text) {
                continue;
            }
            let bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
            let left = self.left.checked_sub(bytes).filter(|_| !self.is_full);
            if let Some(left) = left {
                self.left = left;
                self.used = self.used.saturating_add(bytes);
            } else {
                self.is_full = true;
                if text.len() > SHORT_BYTES {
                    text = short_form(&text);
                    if texts.contains(&text) {
                        continue;
                    }
                }
            }
            texts.push(text);
        }
    }
}

/// The start of a text without its white space. The score leaves out white space too.
fn short_form(text: &[u8]) -> Vec<u8> {
    let bytes = text.iter().copied();
    let bytes = bytes.filter(|byte| !matches!(byte, b' ' | b'\t'..=b'\r'));
    bytes.take(SHORT_BYTES).collect()
}

/// What a step does if it found a new keyword and the value is not binary. Then it counts again.
#[derive(Clone, Copy)]
enum Then {
    Count,
    /// The text was decoded, so step 22 is left out.
    Decoded,
    DropHexNoise,
    AddTab,
}

/// The search of one value.
struct Run<'a> {
    sample: &'a Sample<'a>,
    sigs: &'a Signatures,
    ignored: &'a Ignored,
    budget: &'a mut Budget,
    steps: &'a mut Vec<&'static str>,
    /// The words of the value without its escapes.
    first: &'a mut Gate,
    /// The words of the text of a later step.
    gate: &'a mut Gate,
    /// Stays empty without limits for one value.
    searched: &'a mut Vec<Searched>,
    /// `None` without limits for one value.
    kept: Option<&'a mut Kept>,
    found: Findings,
    /// The names that step 23 removes.
    dropped: Vec<Cow<'static, [u8]>>,
    words: usize,
    binary: bool,
    long: bool,
    /// The value without its escapes is long and has no white space.
    no_spaces: bool,
    decoded: bool,
    repetition: bool,
    probing: bool,
}

impl Run<'_> {
    /// Steps 5 to 22. A limit leaves out the rest.
    fn all_passes(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        self.first_pass(texts)?;
        self.split(texts)?;
        self.os_cmd_ev(texts)?;
        self.quotes(texts)?;
        self.invalid_hex(texts)?;
        self.broken_utf8(texts)?;
        self.comment(texts)?;
        self.path(texts)?;
        self.tab(texts)?;
        self.quotes_and_space(texts)?;
        self.bare_utf8(texts)?;
        self.comma(texts)?;
        self.hex(texts)?;
        self.bad_hex(texts)?;
        self.dot(texts)?;
        self.caret(texts)?;
        self.evasion_and_shell(texts)?;
        self.second_decoding(texts)
    }

    /// Steps 5 to 7.
    fn first_pass(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts { plain, tmp, .. } = texts;
        unescape(self.sample.value, plain, tmp, self.budget)?;
        self.long = self.sigs.singles.long_text.is_match(plain);
        self.first.fill(self.sigs, plain, self.budget)?;
        self.search_first(&[List::Specific, List::Words], plain)?;
        self.remember(plain, self.long, false);
        self.no_spaces = self.sigs.singles.no_spaces.is_match(plain);
        self.filter_long();
        if !self.binary {
            self.words = self.count(plain);
        }
        Ok(())
    }

    /// Step 8: a later part of a split value, with the separator before it.
    fn split(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts { plain, made, .. } = texts;
        let separator = match self.sample.split {
            Some(Split::Semicolon) => ";",
            Some(Split::Pipe) => "|",
            None => return Ok(()),
        };
        if self.sample.stage == Stage::Cookie || plain.iter().all(u8::is_ascii_digit) {
            return Ok(());
        }
        self.steps.push("8 split");
        made.clear();
        made.extend_from_slice(separator.as_bytes());
        made.extend_from_slice(plain);
        self.pass(made, self.long)?;
        self.filter_long();
        let usual = [PROBING, SEPARATOR, separator];
        let is_usual = |word: &Vec<u8>| usual.iter().any(|usual| usual.as_bytes() == word);
        if self.found.keywords.iter().all(is_usual) {
            for name in usual {
                self.drop_name(name);
            }
        }
        if !self.binary {
            self.recount(made);
        }
        Ok(())
    }

    /// Step 9: `[cc]` becomes `c`.
    fn os_cmd_ev(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts { plain, made, .. } = texts;
        if !self.has_pattern("os_cmd_ev") {
            return Ok(());
        }
        self.steps.push("9 os_cmd_ev");
        made.clear();
        let mut rest = plain.as_slice();
        while let Some((&byte, after)) = rest.split_first() {
            let (byte, after) = match after {
                [a, b, b']', after @ ..] if byte == b'[' && a == b => (*a, after),
                _ => (byte, after),
            };
            made.push(byte);
            rest = after;
        }
        self.step(made, plain, Some("os_cmd_ev"), Then::Count)
    }

    /// Step 10: without quotes and stars.
    fn quotes(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        if !self.has_pattern("quotes_ev") {
            return Ok(());
        }
        self.steps.push("10 quotes");
        self.without(&self.sigs.singles.quotes, texts, "quotes_ev")
    }

    /// Step 11: repairs escapes with letters that are no digits.
    fn invalid_hex(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        if !contains_invalid_hex(self.sample.value) {
            return Ok(());
        }
        self.steps.push("11 invalid hex");
        fix_invalid_hex(self.sample.value, &mut texts.half);
        texts.unescape_half(self.budget)?;
        self.step(&texts.made, &texts.plain, None, Then::Decoded)
    }

    /// Step 12: joins escapes that are cut in two.
    fn broken_utf8(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Some(broken) = find_broken_utf8(self.sample.value, &texts.unquoted) else {
            return Ok(());
        };
        self.steps.push("12 broken UTF-8");
        fix_broken_utf8(broken, &mut texts.half);
        texts.unescape_half(self.budget)?;
        self.step(&texts.made, &texts.plain, None, Then::Decoded)
    }

    /// Step 13: without comments up to the end of their line.
    fn comment(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        if !self.has_pattern("comment_ev") {
            return Ok(());
        }
        self.steps.push("13 comment");
        self.without(&self.sigs.singles.comment, texts, "comment_ev")
    }

    /// Step 14: an escaped `/` that lost its `%`.
    fn path(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts { plain, made, .. } = texts;
        if !self.has_pattern("path_traversal") || !contains(plain, b"2f") {
            return Ok(());
        }
        self.steps.push("14 path");
        replace_all(self.sample.value, b"2f", b"/", made);
        self.step(made, plain, Some("path_traversal"), Then::Count)
    }

    /// Step 15: without tabs.
    fn tab(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts { plain, made, .. } = texts;
        if !plain.contains(&b'\t') {
            return Ok(());
        }
        self.steps.push("15 tab");
        made.clear();
        made.extend(plain.iter().filter(|byte| **byte != b'\t'));
        self.step(made, plain, None, Then::AddTab)
    }

    /// Step 16: without pairs of quotes that have nothing between them.
    fn quotes_and_space(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        if !self.has_pattern("quotes_space_ev_fast_reg") {
            return Ok(());
        }
        self.steps.push("16 quotes and space");
        let pattern = &self.sigs.singles.quotes_space;
        self.without(pattern, texts, "quotes_space_evasion")
    }

    /// Step 17: the `%` that is missing after `%c0`.
    fn bare_utf8(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        if !detect::has_bare_utf8(self.sample.value) {
            return Ok(());
        }
        self.steps.push("17 %c0");
        replace_all(self.sample.value, b"%c0", b"%c0%", &mut texts.made);
        replace_all(&texts.made, b"%C0", b"%C0%", &mut texts.half);
        texts.unescape_half(self.budget)?;
        self.step(&texts.made, &texts.plain, None, Then::Decoded)
    }

    /// Step 18: joins texts in quotes with a comma between them.
    fn comma(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let pattern = &self.sigs.singles.quoted_comma;
        let mut parts = texts.plain.split(|byte| *byte == 0);
        if !parts.next().is_some_and(|start| pattern.is_match(start)) {
            return Ok(());
        }
        self.steps.push("18 comma");
        sub(pattern, &texts.plain, b"", &mut texts.half);
        texts.unescape_half(self.budget)?;
        if texts.made != texts.plain {
            self.pass(&texts.made, self.long)?;
        }
        // Whatever was found, and also for binary data.
        self.decoded = true;
        self.recount(&texts.made);
        Ok(())
    }

    /// Steps 19 a and b: `0x41` in a path becomes `A`.
    fn hex(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts {
            plain, made, half, ..
        } = texts;
        let value = self.sample.value;
        for (name, text, is_repeat) in [
            ("19 a hex", plain.as_slice(), false),
            ("19 b hex raw", value, value == plain.as_slice()),
        ] {
            // The pattern needs a `0x`, so there is no other test for it.
            if !self.sigs.singles.hex_near_path.is_match(text) {
                continue;
            }
            self.steps.push(name);
            if is_repeat {
                // Step 19 a did the same, so there is nothing new.
                continue;
            }
            replace_all(text, b"0x", br"\x", half);
            unescape_unicode(half, made);
            self.step_with(made, text, false, None, Then::DropHexNoise)?;
        }
        Ok(())
    }

    /// Steps 19 c and d: wrong escapes that stand for `/`.
    fn bad_hex(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let singles = &self.sigs.singles;
        let names = ["19 c bad hex", "19 d bad hex raw"];
        let near_path = |text: &[u8]| singles.bad_hex_near_path.is_match(text);
        self.wrong_escapes(names, texts, near_path, &singles.bad_hex, b"/")
    }

    /// Steps 19 e and f: wrong escapes that stand for `.`.
    fn dot(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let singles = &self.sigs.singles;
        let names = ["19 e dot", "19 f dot raw"];
        let near_path = |text: &[u8]| singles.dot_near_path.is_match(text);
        self.wrong_escapes(names, texts, near_path, &singles.dot, b".")
    }

    /// Replaces wrong escapes, first in the value without its escapes and then in the value.
    fn wrong_escapes(
        &mut self,
        names: [&'static str; 2],
        texts: &mut Texts,
        near_path: impl Fn(&[u8]) -> bool,
        escapes: &Regex,
        with: &[u8],
    ) -> Result<(), LimitKind> {
        let Texts {
            plain,
            made,
            half,
            tmp,
            ..
        } = texts;
        for (name, text) in names.into_iter().zip([plain.as_slice(), self.sample.value]) {
            // The pattern needs a `%`, so there is no other test for it.
            if !near_path(text) {
                continue;
            }
            self.steps.push(name);
            sub(escapes, text, with, half);
            unescape(half, made, tmp, self.budget)?;
            self.step(made, text, None, Then::Decoded)?;
        }
        Ok(())
    }

    /// Step 20: without `^`. What it finds counts only if it looks like a command.
    fn caret(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let value = self.sample.value;
        if !value.contains(&b'^') || value.iter().all(|byte| *byte == b'^') {
            return Ok(());
        }
        self.steps.push("20 caret");
        let made = &mut texts.made;
        made.clear();
        made.extend(value.iter().filter(|byte| **byte != b'^'));
        // A pass only appends, so the lengths are enough to undo it.
        let Findings {
            keywords,
            regexes,
            patterns,
            ..
        } = &self.found;
        let (words, matches) = (keywords.len(), regexes.len());
        let searched = self.searched.len();
        let kept = self.kept.as_ref().map(|kept| (kept.left, kept.used));
        let texts = patterns.iter().map(|(name, texts)| (name, texts.len()));
        let texts: BTreeMap<_, _> = texts.map(|(name, len)| (name.clone(), len)).collect();
        self.pass(made, self.long)?;
        let is_command = |word: &Vec<u8>| {
            let parts = ["cmd", "command", "os_", "exec"];
            word.len() < 2 || parts.iter().any(|part| contains(word, part.as_bytes()))
        };
        if self.found.keywords.len() != words
            && (self.has_pattern("os_commands") || self.found.keywords.iter().any(is_command))
        {
            // Also for binary data.
            self.recount(made);
        } else {
            self.found.keywords.truncate(words);
            self.found.regexes.truncate(matches);
            self.found.patterns.retain(|name, found| {
                let before = texts.get(name);
                found.truncate(before.copied().unwrap_or_default());
                before.is_some()
            });
            self.searched.truncate(searched);
            if let Some((now, (left, used))) = self.kept.as_mut().zip(kept) {
                (now.left, now.used) = (left, used);
            }
        }
        Ok(())
    }

    /// Steps 21 a and b.
    fn evasion_and_shell(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts {
            plain,
            made,
            half,
            tmp,
            ..
        } = texts;
        let mut evades = self.has_pattern(EVASION);
        if evades {
            self.steps.push("21 a evasion");
            replace_all(plain, b"0x", br"\x", made);
            replace_all(made, b"%u", br"\u", half);
            half.retain(|byte| *byte != 0);
            unescape_unicode(half, tmp);
            let pattern = &self.sigs.singles.un_escape;
            sub(pattern, tmp, b"", made);
            made.push(b' ');
            sub(pattern, tmp, b" ", half);
            made.extend_from_slice(half);
            let before = self.found.keywords.len();
            self.step(made, plain, Some(EVASION), Then::Decoded)?;
            evades = self.found.keywords.len() != before;
        }
        let is_special = |byte: &u8| matches!(byte, 7..=13 | b'\\');
        if !evades && !plain.iter().any(is_special) && !contains(plain, b"//") {
            return Ok(());
        }
        self.steps.push("21 b shell");
        made.clear();
        let mut before = 0;
        for &byte in plain.iter() {
            match byte {
                7..=13 => made.extend(b"abtnvfr".get(usize::from(byte.wrapping_sub(7)))),
                b'\\' => {}
                b'/' if before == b'/' => {}
                _ => made.push(byte),
            }
            before = byte;
        }
        self.step(made, plain, Some(EVASION), Then::Decoded)
    }

    /// Step 22: escapes that are still there.
    fn second_decoding(&mut self, texts: &mut Texts) -> Result<(), LimitKind> {
        let Texts {
            plain, made, tmp, ..
        } = texts;
        if self.decoded || self.binary || self.long || !has_percent_encoding(plain) {
            return Ok(());
        }
        self.steps.push("22 second decoding");
        unescape(plain, made, tmp, self.budget)?;
        self.step(made, plain, Some(EVASION), Then::Decoded)
    }

    /// Steps 10, 13 and 16: deletes the matches of a pattern.
    fn without(
        &mut self,
        pattern: &Regex,
        texts: &mut Texts,
        name: &'static str,
    ) -> Result<(), LimitKind> {
        sub(pattern, &texts.plain, b"", &mut texts.made);
        self.step(&texts.made, &texts.plain, Some(name), Then::Count)
    }

    /// The common form of a step.
    fn step(
        &mut self,
        made: &[u8],
        compare: &[u8],
        drop: Option<&'static str>,
        then: Then,
    ) -> Result<(), LimitKind> {
        self.step_with(made, compare, self.long, drop, then)
    }

    /// Searches `made` if it differs from `compare`. Without a new keyword it drops a name.
    fn step_with(
        &mut self,
        made: &[u8],
        compare: &[u8],
        long: bool,
        drop: Option<&'static str>,
        then: Then,
    ) -> Result<(), LimitKind> {
        let before = self.found.keywords.len();
        if made != compare {
            self.pass(made, long)?;
        }
        if self.found.keywords.len() == before {
            if let Some(name) = drop {
                self.drop_name(name);
            }
        } else if !self.binary {
            match then {
                Then::Count => {}
                Then::Decoded => self.decoded = true,
                Then::DropHexNoise => self.drop_hex_noise(),
                Then::AddTab => self.found.keywords.push(b"tab_character_evasion".to_vec()),
            }
            self.recount(made);
        }
        Ok(())
    }

    /// Searches a text with all three lists, unless that was done before.
    fn pass(&mut self, text: &[u8], long: bool) -> Result<(), LimitKind> {
        let known = self.searched.iter();
        let known = known.filter(|known| known.is(text, long));
        match known.map(|known| known.with_patterns).max() {
            Some(true) => return Ok(()),
            // Only the first pass leaves out a list, so this is its text.
            Some(false) => self.search_first(&[List::Pattern], text)?,
            None => {
                self.gate.fill(self.sigs, text, self.budget)?;
                let mut recorder = Recorder {
                    sigs: self.sigs,
                    long,
                    binary: self.binary,
                    kept: self.kept.as_deref_mut(),
                    found: &mut self.found,
                };
                for list in [List::Specific, List::Words, List::Pattern] {
                    search(self.sigs, list, self.gate, text, self.budget, &mut recorder)?;
                }
            }
        }
        self.remember(text, long, true);
        Ok(())
    }

    /// Searches the value without its escapes. The gate of the first pass is filled.
    fn search_first(&mut self, lists: &[List], plain: &[u8]) -> Result<(), LimitKind> {
        let mut recorder = Recorder {
            sigs: self.sigs,
            long: self.long,
            binary: self.binary,
            kept: self.kept.as_deref_mut(),
            found: &mut self.found,
        };
        for list in lists {
            search(
                self.sigs,
                *list,
                self.first,
                plain,
                self.budget,
                &mut recorder,
            )?;
        }
        Ok(())
    }

    /// A second search of this text would find nothing new. Whoever removes something from the
    /// findings has to change `searched` too.
    fn remember(&mut self, text: &[u8], long: bool, with_patterns: bool) {
        if self.kept.is_some() {
            self.searched.push(Searched {
                text: text.to_vec(),
                long,
                with_patterns,
            });
        }
    }

    fn has_pattern(&self, part: &str) -> bool {
        self.found.patterns.keys().any(|name| name.contains(part))
    }

    fn drop_name(&mut self, name: &'static str) {
        self.dropped.push(Cow::Borrowed(name.as_bytes()));
    }

    fn drop_hex_noise(&mut self) {
        let words = self.found.keywords.iter();
        let noise = words.filter(|word| {
            word.len() < 2
                || word.as_slice() == SEPARATOR.as_bytes()
                || word.as_slice() == b"character_encoding"
                || HEX_NOISE.iter().any(|part| contains(word, part.as_bytes()))
        });
        self.dropped
            .extend(noise.map(|word| Cow::Owned(word.clone())));
    }

    fn filter_long(&mut self) {
        if self.no_spaces {
            let ignored = &self.sigs.singles.ignored_without_spaces;
            let before = self.found.keywords.len();
            self.found.keywords.retain(|word| !is_in(ignored, word));
            if self.found.keywords.len() != before {
                self.searched.clear();
            }
        }
    }

    /// The number of words can only become smaller.
    fn recount(&mut self, text: &[u8]) {
        self.words = self.words.min(self.count(text));
    }

    /// Counts the words of a text. Adds a keyword if many bytes repeat, and one if there are few
    /// words for so many keywords.
    fn count(&mut self, text: &[u8]) -> usize {
        let (mut repeated, mut words) = (0_usize, 0_usize);
        let (mut last, mut before_last) = (None, None);
        for &byte in text {
            if last == Some(byte) || before_last == Some(byte) {
                repeated = repeated.saturating_add(1);
            }
            let follows = last.is_some_and(|last| last.is_ascii_alphabetic());
            if byte.is_ascii_alphabetic() && !follows {
                words = words.saturating_add(1);
            }
            (last, before_last) = (Some(byte), last);
        }
        if !self.repetition && repeated > REPEATED_BYTES {
            self.repetition = true;
            self.found.keywords.push(REPETITION.into());
        }
        let keywords = self.keywords();
        if !self.probing && keywords != 0 && keywords.saturating_add(2) > words {
            self.add_probing();
        }
        words
    }

    fn add_probing(&mut self) {
        self.probing = true;
        self.found.keywords.push(PROBING.into());
    }

    /// How many keywords are not ignored.
    fn keywords(&self) -> usize {
        let words = self.found.keywords.iter();
        words
            .filter(|word| !is_in(&self.ignored.keys, word))
            .count()
    }

    /// The same for the regexes.
    fn regexes(&self) -> usize {
        let texts = self.found.regexes.iter();
        let texts = texts.filter(|text| !is_in(&self.ignored.patterns, text));
        texts.count()
    }

    /// Step 23.
    fn remove_dropped(&mut self) {
        let dropped = &self.dropped;
        let Findings {
            keywords, patterns, ..
        } = &mut self.found;
        let before = patterns.len();
        keywords.retain(|word| !dropped.iter().any(|name| word.starts_with(name)));
        patterns.retain(|key, _| !dropped.iter().any(|name| contains(key.as_bytes(), name)));
        // From here on only a list that adds no keywords is searched.
        if patterns.len() != before {
            self.searched.clear();
        }
    }

    /// Whether the value is suspicious. The numbers are those of the decision in the text. Gets a
    /// limit that left out the last search.
    fn decide(&mut self, plain: &[u8]) -> (bool, Result<(), LimitKind>) {
        // 1
        if matches!(self.sample.stage, Stage::Header | Stage::Cookie) {
            let Findings {
                keywords, patterns, ..
            } = &mut self.found;
            keywords.retain(|word| !contains(USUAL_IN_HEADERS, word));
            let before = patterns.len();
            patterns.retain(|name, _| !self.ignored.patterns.contains(name));
            if patterns.len() != before {
                self.searched.clear();
            }
        }
        // 2 and 3
        let found = self.keywords().saturating_add(self.regexes());
        let is_url = matches!(self.sample.stage, Stage::Url | Stage::Referer);
        let force = is_url && self.has_pattern("url");
        // 4
        let flags = self.repetition || self.probing;
        if !(found > 2 || self.has_pattern("acur") || force || flags) {
            return (false, Ok(()));
        }
        // 5
        let mut known = self.searched.iter();
        let last = if known.any(|known| known.is(plain, self.long) && known.with_patterns) {
            Ok(())
        } else {
            self.search_first(&[List::Pattern], plain)
        };
        // 6
        let Findings {
            keywords, regexes, ..
        } = &self.found;
        let all = keywords.len().saturating_add(regexes.len());
        if !self.binary
            && !regexes.is_empty()
            && !self.probing
            && all.saturating_add(2) > self.words
        {
            self.add_probing();
        }
        // 7
        let accurate = if !self.has_pattern("acur") {
            0
        } else if self.has_pattern("high") || self.has_pattern("hi_acur") {
            2
        } else {
            1
        };
        // 8
        let sum = self.regexes().saturating_mul(2);
        let sum = sum.saturating_add(self.keywords()).saturating_add(accurate);
        let flags = self.repetition || self.probing;
        let suspicious = sum > 2 || force || flags || self.has_pattern("fast_reg");
        (suspicious, last)
    }
}

/// `find` with a gate that is filled.
fn search(
    sigs: &Signatures,
    list: List,
    gate: &Gate,
    text: &[u8],
    budget: &mut Budget,
    sink: &mut dyn MatchSink,
) -> Result<(), LimitKind> {
    match find(sigs, list, Some(gate), text, budget, sink) {
        Outcome::Incomplete(limit) => Err(limit),
        // `find` is never `Malformed`.
        _ => Ok(()),
    }
}

fn is_in(list: &[String], text: &[u8]) -> bool {
    list.iter().any(|other| other.as_bytes() == text)
}

/// `part` is a short text and not empty.
fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len().max(1)).any(|window| window == part)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::Path;

    use flate2::read::GzDecoder;
    use oas_decode::Limits;

    use super::*;

    #[test]
    fn texts_that_are_discarded_do_not_count() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
        let model = GzDecoder::new(File::open(path).unwrap());
        let sigs = Signatures::from_json(&serde_json::from_reader(model).unwrap()).unwrap();
        let most = Usage {
            work: u64::MAX,
            texts: u64::MAX,
        };
        let texts = |value: &[u8]| {
            let sample = Sample {
                value,
                stage: Stage::Other,
                binary: false,
                split: None,
            };
            let mut budget = Budget::new(Limits::default());
            let mut scratch = Scratch::default();
            let (_, used) = scan_within(&sample, &sigs, Some(most), &mut scratch, &mut budget);
            used.texts
        };
        // Step 20 finds `select` in the first value and discards it. In the last one it counts, as
        // a keyword and as the text of its pattern.
        let without = texts(b"-- sele^ct");
        assert_eq!(without, texts(b"-- selebct"));
        assert_eq!(without, 2 * 2);
        assert!(texts(b"= sele^ct") >= 2 + 2 * 6);
    }
}
