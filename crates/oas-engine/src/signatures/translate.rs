//! Translates patterns from PCRE2 to the syntax of `regex`.
//!
//! No pattern is passed on unchanged. The translator reads a pattern once from left to right and
//! refuses everything that the table in `docs/behaviour/signatures.md` does not have, so a new
//! construct cannot pass unnoticed. The patterns are those of PCRE2 without options: they work on
//! bytes, `.` does not match LF, and `$` also matches before a LF at the end.

use std::fmt::Write;
use std::ops::Range;

use regex::bytes::{Regex, RegexBuilder};

use crate::LoadError;
use crate::signatures::special::{AHEAD, FOLLOWS, Hand, by_hand};

pub use crate::signatures::special::Function;

/// Enough for each pattern of the model, with room for longer ones.
const PROGRAM_BYTES: usize = 1 << 20;
/// For each pattern and thread. The default of 2 MiB is too much for 2000 patterns.
const CACHE_BYTES: usize = 64 << 10;
/// There are few patterns for the types of a sample, and one of them needs more states.
const TYPE_CACHE_BYTES: usize = 256 << 10;
const TYPES: &str = "format_types_regex_list";

/// The capture with the keyword in [`Translated::Named`]. Capture 1 is around it.
const NAMED_GROUP: usize = 2;

const LISTS: [&str; 5] = [
    "specific_acuracy_keywords_regex_list",
    "words_regex_list",
    "pattern_regex_list",
    "resp_body_words_regex_list",
    "resp_body_pattern_regex_list",
];

/// Single patterns whose range or captures count.
const RANGES: [&str; 7] = [
    "un_escape_pattern",
    "quotes_ev_pattern",
    "comment_ev_pattern",
    "quotes_space_ev_fast_reg",
    "pipe_split_re",
    "semicolon_split_re",
    "uri_parser_regex",
];

const NO_GROUP: &str = "there is no named group around it";

/// `$` outside of a list.
const END: &str = r"(?:\n?\z)";

/// What replaces a pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Translated {
    /// The match of the regex is the match of the pattern.
    Whole(String),
    /// The regex goes on after the named group. The match is the group, and the next search
    /// starts at its end.
    Named(String),
    Function(Function),
}

impl Translated {
    /// `None` for a function.
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Whole(text) | Self::Named(text) => Some(text),
            Self::Function(_) => None,
        }
    }
}

/// What a pattern is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Finds keywords. One named group is around the pattern.
    List,
    /// The range counts.
    Range,
    /// Only yes or no counts.
    Test,
}

/// Translates a pattern. `list` is its list in the model or its name. A pattern that is neither in
/// a list nor known for its ranges only says yes or no: its range can include a LF at the end.
/// A pattern of a list is refused if its named group can match without a byte.
pub fn translate(list: &str, pcre2: &str) -> Result<Translated, String> {
    let purpose = if LISTS.contains(&list) {
        Purpose::List
    } else if RANGES.contains(&list) {
        Purpose::Range
    } else {
        Purpose::Test
    };
    if purpose == Purpose::List && group_name(pcre2).is_none() {
        return Err(NO_GROUP.to_owned());
    }
    match by_hand(pcre2) {
        Some(Hand::Text(text)) => Ok(Translated::Whole(text.to_owned())),
        Some(Hand::Function(function)) => Ok(Translated::Function(function)),
        Some(Hand::EndOfText) => Translator::new(purpose, r"\z").run(pcre2),
        Some(Hand::EndInside) => Translator::new(purpose, END).run(pcre2),
        Some(Hand::Follows) => {
            let mut translator = Translator::new(purpose, END);
            translator.after = Some(FOLLOWS);
            translator.run(&pcre2.replace(AHEAD, ""))
        }
        None => {
            let mut translator = Translator::new(purpose, END);
            translator.place = match purpose {
                Purpose::Test => EndPlace::LastOfBranch,
                Purpose::List | Purpose::Range => EndPlace::LastOfList,
            };
            translator.run(pcre2)
        }
    }
}

/// What a quantifier would apply to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Nothing,
    Item,
    Quantifier,
}

/// The member of a class before a `-`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Member {
    Byte,
    /// Nothing, a set such as `\w`, or a range: no range can start here.
    Other,
}

/// Where a pattern may have a `$`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EndPlace {
    /// Somebody looked at the pattern.
    Any,
    /// Nothing can follow it, also after the groups around it. What it becomes takes the LF.
    LastOfBranch,
    /// Only as the last item of a list pattern. It then moves behind the named group.
    LastOfList,
}

#[derive(Default)]
struct Open {
    /// Whether the group has a `|`.
    branches: bool,
    /// Whether a branch before the last `|` ends with `$`.
    ended: bool,
    /// Whether the branch so far always takes a byte.
    takes: bool,
    /// Whether a branch before the last `|` can match without a byte.
    empty: bool,
}

struct Translator {
    purpose: Purpose,
    out: String,
    open: Vec<Open>,
    last: Last,
    /// What `$` becomes.
    end: &'static str,
    place: EndPlace,
    /// Whether the last item is a `$` or a group that can end with it.
    ended: bool,
    /// What stands after the named group.
    after: Option<&'static str>,
    /// Whether the branch took a byte before the last item.
    took: bool,
    /// Whether the last group that ended can match without a byte.
    empty: bool,
}

impl Translator {
    fn new(purpose: Purpose, end: &'static str) -> Self {
        Self {
            purpose,
            out: String::new(),
            open: Vec::new(),
            last: Last::Nothing,
            end,
            place: EndPlace::Any,
            ended: false,
            after: None,
            took: false,
            empty: false,
        }
    }

    fn run(mut self, pcre2: &str) -> Result<Translated, String> {
        if !pcre2.is_ascii() {
            return Err("it has a character that is not ASCII".to_owned());
        }
        let mut rest = pcre2;
        if self.purpose == Purpose::List {
            let name = group_name(pcre2).ok_or(NO_GROUP)?;
            rest = pcre2.strip_prefix("(?P<").unwrap_or(pcre2);
            rest = rest.strip_prefix(name).unwrap_or(rest);
            rest = rest.strip_prefix('>').unwrap_or(rest);
            let _ = write!(self.out, "(?P<{name}>");
            self.open.push(Open::default());
        }
        while !rest.is_empty() {
            rest = self.step(rest)?;
            if self.purpose == Purpose::List && self.open.is_empty() && !rest.is_empty() {
                return Err("there is something after the named group".to_owned());
            }
        }
        if !self.open.is_empty() {
            return Err("a group has no end".to_owned());
        }
        // The last group that ended is the named one.
        if self.purpose == Purpose::List && self.empty {
            return Err("it can match an empty text".to_owned());
        }
        let text = self.out;
        Ok(match (self.after, self.purpose) {
            (Some(after), _) => Translated::Named(format!("(?-u)({text}){after}")),
            (None, Purpose::Test) => Translated::Whole(format!("(?-u)(?:{text})")),
            (None, _) => Translated::Whole(format!("(?-u){text}")),
        })
    }

    /// Translates the next item and gets the rest.
    fn step<'a>(&mut self, rest: &'a str) -> Result<&'a str, String> {
        if self.ended && self.place == EndPlace::LastOfBranch && !rest.starts_with([')', '|']) {
            return Err("something follows a \"$\"".to_owned());
        }
        for (pcre2, rust, last) in [
            (r"(?<!\w)", r"\b{start-half}", Last::Nothing),
            (r"(?!\w)", r"\b{end-half}", Last::Nothing),
            (r"(?>\b)", r"\b", Last::Nothing),
            (r"(?>.|[\r\n])", "(?s:.)", Last::Item),
        ] {
            if let Some(rest) = rest.strip_prefix(pcre2) {
                return Ok(self.item(rust, last, rest));
            }
        }
        for open in ["(?:", "("] {
            if let Some(after) = rest.strip_prefix(open) {
                if after.starts_with('?') {
                    break;
                }
                self.open.push(Open::default());
                return Ok(self.item(open, Last::Nothing, after));
            }
        }
        let mut chars = rest.chars();
        let first = chars.next();
        let after = chars.as_str();
        match first {
            Some(')') => {
                let group = self.open.pop().ok_or("a group has no start")?;
                self.ended |= group.ended;
                let rest = self.item(")", Last::Item, after);
                self.empty = group.empty || !group.takes;
                if self.empty {
                    self.last_is_optional();
                }
                Ok(rest)
            }
            Some('|') => {
                if let Some(group) = self.open.last_mut() {
                    group.branches = true;
                    group.ended |= self.ended;
                    group.empty |= !group.takes;
                    group.takes = false;
                }
                self.ended = false;
                Ok(self.item("|", Last::Nothing, after))
            }
            Some('*' | '+' | '?') => self.quantifier(rest, 1),
            Some('{') => match braces(after)? {
                Some(length) => self.quantifier(rest, length),
                None => Ok(self.item(r"\x7B", Last::Item, after)),
            },
            Some('.') => Ok(self.item(r"[^\n]", Last::Item, after)),
            Some('^') => Ok(self.item(r"\A", Last::Nothing, after)),
            Some('$') => self.end(after),
            Some('[') => self.class(after),
            Some('\\') => {
                if let Some(rest) = after.strip_prefix(['b', 'B']) {
                    let boundary = if after.starts_with('b') { r"\b" } else { r"\B" };
                    return Ok(self.item(boundary, Last::Nothing, rest));
                }
                let (_, rest) = self.escape(after)?;
                Ok(self.item("", Last::Item, rest))
            }
            Some(char) if char != '(' => {
                self.literal(char);
                Ok(self.item("", Last::Item, after))
            }
            _ => Err(unknown(rest)),
        }
    }

    fn item<'a>(&mut self, text: &str, last: Last, rest: &'a str) -> &'a str {
        self.out.push_str(text);
        self.last = last;
        if let Some(group) = self.open.last_mut().filter(|_| last == Last::Item) {
            self.took = group.takes;
            group.takes = true;
        }
        rest
    }

    /// The last item can match without a byte.
    fn last_is_optional(&mut self) {
        if let Some(group) = self.open.last_mut() {
            group.takes = self.took;
        }
    }

    /// A quantifier of `length` bytes and what makes it lazy.
    fn quantifier<'a>(&mut self, rest: &'a str, length: usize) -> Result<&'a str, String> {
        let (quantifier, after) = rest.split_at_checked(length).unwrap_or((rest, ""));
        match self.last {
            Last::Item => {
                let digits = quantifier.trim_start_matches(['{', '0']);
                if matches!(quantifier, "*" | "?")
                    || (digits != quantifier && digits.starts_with([',', '}']))
                {
                    self.last_is_optional();
                }
                Ok(self.item(quantifier, Last::Quantifier, after))
            }
            Last::Quantifier if quantifier == "?" => Ok(self.item("?", Last::Nothing, after)),
            // Possessive. Nothing follows that could take a part back, so the answer is the same.
            // In Rust it repeats the item once more, so the range is another one.
            Last::Quantifier
                if quantifier == "+"
                    && after.is_empty()
                    && self.open.is_empty()
                    && self.purpose == Purpose::Test =>
            {
                Ok(self.item("+", Last::Nothing, after))
            }
            _ => Err(format!(
                "{quantifier:?} does not follow something to repeat"
            )),
        }
    }

    fn end<'a>(&mut self, after: &'a str) -> Result<&'a str, String> {
        if self.place != EndPlace::LastOfList {
            self.ended = true;
            return Ok(self.item(self.end, Last::Nothing, after));
        }
        let is_last =
            after.bytes().all(|byte| byte == b')') && !self.open.iter().any(|group| group.branches);
        if self.purpose != Purpose::List || !is_last {
            return Err("\"$\" is not the last item of a list pattern".to_owned());
        }
        self.after = Some(self.end);
        self.last = Last::Nothing;
        Ok(after)
    }

    /// The rest of a class after its `[`.
    fn class<'a>(&mut self, rest: &'a str) -> Result<&'a str, String> {
        self.out.push('[');
        let mut rest = rest;
        if let Some(after) = rest.strip_prefix('^') {
            self.out.push('^');
            rest = after;
        }
        if rest.starts_with(']') {
            return Err("a class starts with \"]\"".to_owned());
        }
        let mut before = Member::Other;
        loop {
            if let Some(after) = rest.strip_prefix(']') {
                return Ok(self.item("]", Last::Item, after));
            }
            match rest.strip_prefix('-') {
                Some(after) if before == Member::Byte && !after.starts_with(']') => {
                    self.out.push('-');
                    let (end, after) = self.member(after)?;
                    if end != Member::Byte {
                        return Err("a range in a class has no end".to_owned());
                    }
                    before = Member::Other;
                    rest = after;
                }
                _ => (before, rest) = self.member(rest)?,
            }
        }
    }

    /// One byte or set of a class.
    fn member<'a>(&mut self, rest: &'a str) -> Result<(Member, &'a str), String> {
        if ["[:", "[.", "[="].iter().any(|name| rest.starts_with(name)) {
            return Err(unknown(rest));
        }
        let mut chars = rest.chars();
        match chars.next() {
            Some('\\') => self.escape(chars.as_str()),
            Some(char) => {
                self.literal(char);
                Ok((Member::Byte, chars.as_str()))
            }
            None => Err("a class has no end".to_owned()),
        }
    }

    /// The rest of an escape after its `\`, inside or outside of a class.
    fn escape<'a>(&mut self, rest: &'a str) -> Result<(Member, &'a str), String> {
        let mut chars = rest.chars();
        let first = chars
            .next()
            .ok_or("there is nothing after the last \"\\\"")?;
        let after = chars.as_str();
        match first {
            'w' | 'W' | 'd' | 'D' | 's' | 'S' | 'r' | 'n' | 't' => {
                self.out.push('\\');
                self.out.push(first);
                let is_byte = matches!(first, 'r' | 'n' | 't');
                let member = if is_byte { Member::Byte } else { Member::Other };
                Ok((member, after))
            }
            'x' => match after.split_at_checked(2) {
                Some((digits, after)) if digits.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                    let _ = write!(self.out, r"\x{digits}");
                    Ok((Member::Byte, after))
                }
                _ => Err("\"\\x\" needs two digits".to_owned()),
            },
            char if char.is_ascii_alphanumeric() => Err(format!("\"\\{char}\" is not known")),
            char => {
                self.literal(char);
                Ok((Member::Byte, after))
            }
        }
    }

    fn literal(&mut self, char: char) {
        if char.is_ascii_alphanumeric() || char == '_' {
            self.out.push(char);
        } else {
            let _ = write!(self.out, r"\x{:02X}", u32::from(char));
        }
    }
}

/// An error with the start of the unknown construct.
fn unknown(rest: &str) -> String {
    let start: String = rest.chars().take(4).collect();
    format!("{start:?} is not known")
}

/// The length of the quantifier that starts with the `{` before `rest`, `None` for a literal `{`.
/// Newer versions of PCRE2 know more forms than older ones, and those are refused.
fn braces(rest: &str) -> Result<Option<usize>, String> {
    let inside = |byte: &u8| byte.is_ascii_digit() || matches!(byte, b',' | b' ' | b'\t');
    let length = rest.bytes().take_while(|byte| inside(byte)).count();
    let (text, after) = rest.split_at_checked(length).unwrap_or((rest, ""));
    if !after.starts_with('}') || !text.bytes().any(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    let (least, most) = text.split_once(',').unwrap_or((text, ""));
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    if least.is_empty() || !digits(least) || !digits(most) {
        return Err(format!("{:?} is not known", format!("{{{text}}}")));
    }
    Ok(length.checked_add(2))
}

/// The name of the group at the start.
pub(super) fn group_name(pcre2: &str) -> Option<&str> {
    let (name, _) = pcre2.strip_prefix("(?P<")?.split_once('>')?;
    let mut bytes = name.bytes();
    let first = bytes.next()?;
    let is_name = (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    is_name.then_some(name)
}

/// Both limits are on purpose: a pattern that needs more is an error, and the memory for searching
/// stays small. `list` is that of [`translate`].
pub(super) fn compile(list: &str, text: &str) -> Result<Regex, String> {
    let cache = if list.starts_with(TYPES) {
        TYPE_CACHE_BYTES
    } else {
        CACHE_BYTES
    };
    RegexBuilder::new(text)
        .size_limit(PROGRAM_BYTES)
        .dfa_size_limit(cache)
        .build()
        .map_err(|error| error.to_string())
}

/// The next match of a regex that goes on after the named group.
pub(super) fn find_named(regex: &Regex, value: &[u8], start: usize) -> Option<Range<usize>> {
    if start > value.len() {
        return None;
    }
    let captures = regex.captures_at(value, start)?;
    captures.get(NAMED_GROUP).map(|group| group.range())
}

/// One pattern, ready to search.
#[derive(Clone, Debug)]
pub struct Pattern(Compiled);

#[derive(Clone, Debug)]
enum Compiled {
    Whole(Regex),
    Named(Regex),
    Function(Function),
}

impl Pattern {
    /// `list` and `pcre2` are those of [`translate`]. The name is for the error.
    pub fn new(list: &str, name: &str, pcre2: &str) -> Result<Self, LoadError> {
        let compiled = translate(list, pcre2).and_then(|translated| {
            Ok(match translated {
                Translated::Whole(text) => Compiled::Whole(compile(list, &text)?),
                Translated::Named(text) => Compiled::Named(compile(list, &text)?),
                Translated::Function(function) => Compiled::Function(function),
            })
        });
        let error = |reason| LoadError::Pattern {
            list: list.to_owned(),
            index: 0,
            name: name.to_owned(),
            reason,
        };
        compiled.map(Self).map_err(error)
    }

    pub fn is_match(&self, value: &[u8]) -> bool {
        match &self.0 {
            Compiled::Whole(regex) | Compiled::Named(regex) => regex.is_match(value),
            Compiled::Function(function) => function.is_match(value),
        }
    }

    /// The first matches, at most `most`. A search starts at the end of the match before, and an
    /// empty match is the last one. `None` for a function, which only says yes or no.
    pub fn ranges(&self, value: &[u8], most: usize) -> Option<Vec<Range<usize>>> {
        let mut ranges: Vec<Range<usize>> = Vec::new();
        let mut start = 0;
        while ranges.len() < most {
            let found = match &self.0 {
                Compiled::Whole(regex) => regex.find_at(value, start).map(|found| found.range()),
                Compiled::Named(regex) => find_named(regex, value, start),
                Compiled::Function(_) => return None,
            };
            let Some(range) = found else {
                break;
            };
            let is_empty = range.is_empty();
            start = range.end;
            ranges.push(range);
            if is_empty {
                break;
            }
        }
        Some(ranges)
    }
}
