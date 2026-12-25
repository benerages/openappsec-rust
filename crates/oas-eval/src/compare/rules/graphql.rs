//! Differences in GraphQL.
//!
//! `find` splits the whole document into tokens and then replaces the parts of the grammar by what
//! they consist of, one after the other.

use std::collections::BTreeSet;

use super::{Rewritten, json};
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field, fields};

const UNICODE: &str = "graphql-unicode";
const NUL: &str = "graphql-nul";

pub(crate) const IDS: &[&str] = &[UNICODE, NUL];

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let rewritten = rewrite(c.input, allowed);
    let Some(expected) = fields::find(c.parser, c.args, &rewritten.input) else {
        return BTreeSet::new();
    };
    // C++ reports an error for a syntax error and for nothing else.
    if c.cpp_error == expected.is_complete {
        return BTreeSet::new();
    }
    rewritten.explains(c, &expected.fields)
}

/// Rewrites the input by the listed rules.
fn rewrite(input: &[u8], allowed: &Allowed) -> Rewritten {
    let mut out = Rewritten::with_capacity(input.len());
    let nul = input.iter().position(|byte| *byte == 0);
    let mut rest = match nul.and_then(|at| input.get(..at)) {
        // C++ gets the document as a text that ends at a NUL.
        Some(before) if out.uses(NUL, allowed) => before,
        _ => input,
    };
    while let Some((token, after)) = next_token(rest) {
        let len = rest.len().saturating_sub(after.len());
        let source = rest.get(..len).unwrap_or_default();
        if token.kind == Kind::Text && !source.starts_with(BLOCK) {
            rewrite_string(source, &mut out, allowed);
        } else {
            out.input.extend_from_slice(source);
        }
        rest = after;
    }
    // What is no token stays as it is.
    out.input.extend_from_slice(rest);
    out
}

/// Rewrites a string with its quotes. All its escapes are valid.
fn rewrite_string(mut rest: &[u8], out: &mut Rewritten, allowed: &Allowed) {
    while let Some((&byte, after)) = rest.split_first() {
        let Some((code, after_escape)) = escaped_code(rest) else {
            out.input.push(byte);
            rest = after;
            // The byte after a backslash begins no escape of its own.
            if let (b'\\', Some((&name, after))) = (byte, after.split_first()) {
                out.input.push(name);
                rest = after;
            }
            continue;
        };
        let [_, low] = code.to_be_bytes();
        let rule = match code {
            0 => Some(NUL),
            1..0x80 => None,
            _ => Some(UNICODE),
        };
        if rule.is_some_and(|id| out.uses(id, allowed)) {
            match low {
                // The value of C++ ends here. The space keeps the quotes apart from those of a
                // string that follows at once: three of them would begin a block string.
                0 => {
                    out.input.extend_from_slice(b"\" ");
                    return;
                }
                1..0x80 => out.input.extend(format!("\\u{low:04x}").bytes()),
                _ => out.input.push(low),
            }
        } else {
            let escape = rest.len().saturating_sub(after_escape.len());
            out.input.extend(rest.iter().take(escape));
        }
        rest = after_escape;
    }
}

/// The code of `\uXXXX` and what follows it.
fn escaped_code(data: &[u8]) -> Option<(u16, &[u8])> {
    let (digits, after) = data.strip_prefix(b"\\u")?.split_at_checked(4)?;
    let digits = str::from_utf8(digits).ok()?;
    Some((u16::from_str_radix(digits, 16).ok()?, after))
}

const BLOCK: &[u8] = b"\"\"\"";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Ignored,
    Sign,
    Name,
    Variable,
    Number,
    /// A string, also a block string.
    Text,
}

/// The text of a string is decoded. The one of a variable is without the `$`.
#[derive(Debug)]
struct Token {
    kind: Kind,
    text: Vec<u8>,
}

impl Token {
    /// Whether this is the sign or the keyword.
    fn is(&self, text: &str) -> bool {
        matches!(self.kind, Kind::Sign | Kind::Name) && self.text == text.as_bytes()
    }
}

/// `None` at the end and if no token begins here.
fn next_token(rest: &[u8]) -> Option<(Token, &[u8])> {
    let name_len = |data: &[u8]| {
        let bytes = data.iter();
        let name = bytes.take_while(|byte| **byte == b'_' || byte.is_ascii_alphanumeric());
        name.count()
    };
    let (kind, len) = match rest {
        [b'"', b'"', b'"', after @ ..] => {
            let (text, after) = block_string(after)?;
            let kind = Kind::Text;
            return Some((Token { kind, text }, after));
        }
        [b'"', ..] => {
            let (token, after) = json::next_token(rest)?;
            let text = json::string_text(token)?;
            if text.iter().any(|byte| *byte < b' ') {
                return None;
            }
            let (kind, text) = (Kind::Text, json::text(text)?);
            return Some((Token { kind, text }, after));
        }
        [b'$', after @ ..] => {
            let (name, after) = after.split_at_checked(name_len(after))?;
            let (kind, text) = (Kind::Variable, name.to_vec());
            return (!name.is_empty()).then_some((Token { kind, text }, after));
        }
        [b' ' | b'\t' | b',' | b'\r' | b'\n', ..] => (Kind::Ignored, 1),
        [0xef, 0xbb, 0xbf, ..] => (Kind::Ignored, 3),
        [b'#', ..] => {
            let bytes = rest.iter();
            let line = bytes.take_while(|byte| !matches!(byte, b'\n' | b'\r' | 0));
            (Kind::Ignored, line.count())
        }
        [b'.', b'.', b'.', ..] => (Kind::Sign, 3),
        [byte, ..] if b"!():=@[]{|}".contains(byte) => (Kind::Sign, 1),
        [b'-' | b'0'..=b'9', ..] => (Kind::Number, number_len(rest)?),
        _ => (Kind::Name, name_len(rest)),
    };
    let (text, after) = rest.split_at_checked(len)?;
    let text = text.to_vec();
    (len > 0).then_some((Token { kind, text }, after))
}

/// Length of the longest number at the start.
fn number_len(data: &[u8]) -> Option<usize> {
    let from = |at: usize| data.get(at..).unwrap_or_default();
    let digits = |at: usize| {
        let bytes = from(at).iter();
        let count = bytes.take_while(|byte| byte.is_ascii_digit()).count();
        (count > 0).then(|| at.saturating_add(count))
    };
    let start = usize::from(data.starts_with(b"-"));
    let mut len = digits(start)?;
    if from(start).starts_with(b"0") {
        len = start.saturating_add(1);
    }
    if from(len).starts_with(b".") {
        len = digits(len.saturating_add(1)).unwrap_or(len);
    }
    let sign = match from(len) {
        [b'e' | b'E', b'+' | b'-', ..] => 2,
        [b'e' | b'E', ..] => 1,
        _ => return Some(len),
    };
    Some(digits(len.saturating_add(sign)).unwrap_or(len))
}

/// The text of a block string and what follows it. `rest` begins after its first quotes.
fn block_string(mut rest: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    // Every line break as LF.
    let mut text = Vec::new();
    loop {
        rest = match rest {
            [b'\\', b'"', b'"', b'"', after @ ..] => {
                text.extend_from_slice(BLOCK);
                after
            }
            [b'"', b'"', b'"', after @ ..] => return Some((dedented(&text), after)),
            [b'\r', b'\n', after @ ..] | [b'\r' | b'\n', after @ ..] => {
                text.push(b'\n');
                after
            }
            [byte, after @ ..] if *byte >= b' ' || *byte == b'\t' => {
                text.push(*byte);
                after
            }
            _ => return None,
        };
    }
}

fn dedented(text: &[u8]) -> Vec<u8> {
    let indentation = |line: &[u8]| {
        let bytes = line.iter();
        bytes.take_while(|byte| b" \t".contains(byte)).count()
    };
    let is_blank = |line: &[u8]| indentation(line) == line.len();
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let mut lines: Vec<_> = text.split(|byte| *byte == b'\n').collect();
    let others = lines.iter().skip(1).filter(|line| !is_blank(line));
    let common = others.map(|line| indentation(line)).min().unwrap_or(0);
    for line in lines.iter_mut().skip(1) {
        *line = line.get(common..).unwrap_or_default();
    }
    let start = lines.iter().take_while(|line| is_blank(line)).count();
    let lines = lines.get(start..).unwrap_or_default();
    let end = lines.iter().rev().take_while(|line| is_blank(line)).count();
    let lines = lines.get(..lines.len().saturating_sub(end));
    lines.unwrap_or_default().join(&b'\n')
}

/// A part of the grammar. `Opt` can be missing, `More` is any number of them.
#[derive(Clone, Copy, Debug)]
enum Part {
    /// This sign or keyword.
    Is(&'static str),
    /// A token that was looked at before.
    Any,
    Name,
    FragmentName,
    Variable,
    /// A number, string or name as a value.
    Plain,
    Definition,
    MoreDefinitions,
    OptName,
    OptVariables,
    VariableDefinition,
    MoreVariables,
    Type,
    OptBang,
    OptDefault,
    MoreDirectives,
    Selections,
    OptSelections,
    Selection,
    MoreSelections,
    OptAlias,
    Spread,
    OptArguments,
    Argument,
    MoreArguments,
    /// `true` if variables are allowed in it.
    Value(bool),
    MoreItems(bool),
    MoreKeys(bool),
}

/// What the part consists of if this token comes next. `None` if it is a single token.
fn parts(part: Part, next: Option<&Token>) -> Option<&'static [Part]> {
    use Part::*;
    let is = |text| next.is_some_and(|token| token.is(text));
    let kind = next.map(|token| token.kind);
    Some(match part {
        Is(_) | Any | Name | FragmentName | Variable | Plain => return None,
        Definition if is("fragment") => &[
            Any,
            FragmentName,
            Is("on"),
            Name,
            MoreDirectives,
            Selections,
        ],
        Definition if is("query") || is("mutation") || is("subscription") => {
            &[Any, OptName, OptVariables, MoreDirectives, Selections]
        }
        Definition => &[Selections],
        MoreDefinitions if next.is_some() => &[Definition, MoreDefinitions],
        OptName if kind == Some(Kind::Name) => &[Name],
        OptVariables if is("(") => &[Any, VariableDefinition, MoreVariables],
        VariableDefinition => &[Variable, Is(":"), Type, OptDefault],
        MoreVariables if is(")") => &[Any],
        MoreVariables => &[VariableDefinition, MoreVariables],
        Type if is("[") => &[Any, Type, Is("]"), OptBang],
        Type => &[Name, OptBang],
        OptBang if is("!") => &[Any],
        OptDefault if is("=") => &[Any, Value(false)],
        MoreDirectives if is("@") => &[Any, Name, OptArguments, MoreDirectives],
        OptSelections if is("{") => &[Selections],
        Selections => &[Is("{"), Selection, MoreSelections],
        Selection if is("...") => &[Any, Spread],
        Selection => &[Name, OptAlias, OptArguments, MoreDirectives, OptSelections],
        MoreSelections if is("}") => &[Any],
        MoreSelections => &[Selection, MoreSelections],
        OptAlias if is(":") => &[Any, Name],
        Spread if is("on") => &[Any, Name, MoreDirectives, Selections],
        Spread if kind == Some(Kind::Name) => &[Name, MoreDirectives],
        Spread => &[MoreDirectives, Selections],
        OptArguments if is("(") => &[Any, Argument, MoreArguments],
        Argument => &[Name, Is(":"), Value(true)],
        MoreArguments if is(")") => &[Any],
        MoreArguments => &[Argument, MoreArguments],
        Value(true) if is("[") => &[Any, MoreItems(true)],
        Value(false) if is("[") => &[Any, MoreItems(false)],
        Value(true) if is("{") => &[Any, MoreKeys(true)],
        Value(false) if is("{") => &[Any, MoreKeys(false)],
        Value(true) if kind == Some(Kind::Variable) => &[Variable],
        Value(_) => &[Plain],
        MoreItems(_) if is("]") => &[Any],
        MoreItems(true) => &[Value(true), MoreItems(true)],
        MoreItems(false) => &[Value(false), MoreItems(false)],
        MoreKeys(_) if is("}") => &[Any],
        MoreKeys(true) => &[Name, Is(":"), Value(true), MoreKeys(true)],
        MoreKeys(false) => &[Name, Is(":"), Value(false), MoreKeys(false)],
        // Something optional that is missing.
        MoreDefinitions | OptName | OptVariables | OptBang | OptDefault | MoreDirectives
        | OptSelections | OptAlias | OptArguments => &[],
    })
}

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let fields = document(input);
    Some(Found {
        is_complete: fields.is_some(),
        fields: fields.unwrap_or_default(),
    })
}

/// The fields of a document, `None` if it has a syntax error.
fn document(mut rest: &[u8]) -> Option<Vec<Field>> {
    let mut tokens = Vec::new();
    while !rest.is_empty() {
        let (token, after) = next_token(rest)?;
        rest = after;
        if token.kind != Kind::Ignored {
            tokens.push(token);
        }
    }
    let mut tokens = tokens.into_iter().peekable();
    // Every name with its values.
    let mut names = Vec::<(Vec<u8>, Vec<Vec<u8>>)>::new();
    // What is still to come, the next part last.
    let mut open = vec![Part::MoreDefinitions, Part::Definition];
    while let Some(part) = open.pop() {
        if let Some(parts) = parts(part, tokens.peek()) {
            open.extend(parts.iter().rev());
            continue;
        }
        let token = tokens.next()?;
        let fits = match part {
            Part::Is(text) => token.is(text),
            Part::Name => token.kind == Kind::Name,
            Part::FragmentName => token.kind == Kind::Name && !token.is("on"),
            Part::Variable => token.kind == Kind::Variable,
            Part::Plain => matches!(token.kind, Kind::Name | Kind::Number | Kind::Text),
            _ => true,
        };
        if !fits {
            return None;
        }
        match part {
            Part::Name | Part::FragmentName | Part::Variable => names.push((token.text, vec![])),
            Part::Plain => names.last_mut()?.1.push(token.text),
            _ => {}
        }
    }
    let mut fields = Vec::new();
    for (name, values) in names {
        if values.is_empty() {
            fields.push((name, Vec::new()));
        } else {
            fields.extend(values.into_iter().map(|value| (name.clone(), value)));
        }
    }
    Some(fields)
}

#[cfg(test)]
mod tests {
    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Parser, decode};

    fn found(input: &[u8]) -> Found {
        find(&Args::default(), input).unwrap()
    }

    #[test]
    fn the_fields_have_their_names_and_values() {
        for (input, fields) in [
            (&b""[..], None),
            (b"{a} x", None),
            (b"{a(x:.5)}", None),
            (b"query($v:Int=$w){a}", None),
            (b"{a}\0", None),
            (
                b"query Q($v:[T!]=[1.5 e]){b:a@d(x:$v)}",
                Some(
                    &[
                        ("Q", ""),
                        ("v", ""),
                        ("T", "1.5"),
                        ("T", "e"),
                        ("b", ""),
                        ("a", ""),
                        ("d", ""),
                        ("x", ""),
                        ("v", ""),
                    ][..],
                ),
            ),
            (
                b"{...F ...on T{a(x:{k:\"\\u0127\\n\" l:[]})}}fragment F on on{on}",
                Some(&[
                    ("F", ""),
                    ("T", ""),
                    ("a", ""),
                    ("x", ""),
                    ("k", "\u{127}\n"),
                    ("l", ""),
                    ("F", ""),
                    ("on", ""),
                    ("on", ""),
                ]),
            ),
            (
                b"{a(x:\"\"\"\r\n  b\\\"\"\"\r   c\n \n\"\"\")}",
                Some(&[("a", ""), ("x", "b\"\"\"\n c")]),
            ),
        ] {
            let expected = Found {
                fields: fields
                    .unwrap_or_default()
                    .iter()
                    .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
                    .collect(),
                is_complete: fields.is_some(),
            };
            assert_eq!(found(input), expected, "{}", input.escape_ascii());
        }
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces: &[&[u8]] = &[
            b"{",
            b"}",
            b"(",
            b")",
            b"[",
            b"]",
            b":",
            b"!",
            b"=",
            b"@",
            b"|",
            b"$v",
            b"$",
            b"a",
            b"on",
            b"query ",
            b"fragment ",
            b"...",
            b".",
            b"1",
            b"-0",
            b".5",
            b"e",
            b"+",
            b"true",
            b"\"b\"",
            b"\"\"",
            b"\"",
            b"\\",
            b"\\\"\"\"",
            b"\\u0127",
            b"\\ud83d",
            b"\\ude00",
            b" ",
            b"\r",
            b"\n",
            b"#",
            b"\xef\xbb\xbf",
            b"\xef",
            b"&",
            b"\0",
        ];
        for (start, end) in [
            (&b""[..], &b""[..]),
            (b"{a", b"}"),
            (b"{a(x:", b")}"),
            (b"{a(x:[", b"])}"),
            (b"{a(x:\"", b"\")}"),
            (b"{a(x:\"\"\" b\n  c", b"d\"\"\")}"),
            (b"query", b"{a}"),
            (b"query($v:", b"){a}"),
            (b"fragment F on T", b"{a}"),
            (b"fragment ", b" on T{a}"),
        ] {
            let mut rows = vec![Vec::new()];
            for _ in 0..3 {
                rows = rows
                    .iter()
                    .flat_map(|row| pieces.iter().map(move |piece| [row, *piece].concat()))
                    .collect();
                for row in &rows {
                    let input = [start, row, end].concat();
                    let found = found(&input);
                    let decoded = decode(Parser::Graphql, &Args::default(), &[&input]);
                    let is_complete = decoded.outcome == Outcome::Complete;
                    let input = input.escape_ascii();
                    assert_eq!(found.fields, decoded.fields, "{input}");
                    assert_eq!(found.is_complete, is_complete, "{input}");
                }
            }
        }
    }

    /// The value of `x` in the answer of C++, and whether these rules explain it.
    fn is_explained(input: &[u8], value: &[u8], cpp_error: bool, ids: &[&'static str]) -> bool {
        are_explained(input, &[value], cpp_error, ids)
    }

    /// The same for an `x` with several values.
    fn are_explained(
        input: &[u8],
        values: &[&[u8]],
        cpp_error: bool,
        ids: &[&'static str],
    ) -> bool {
        let mut cpp = vec![(b"a".to_vec(), Vec::new())];
        cpp.extend(values.iter().map(|value| (b"x".to_vec(), value.to_vec())));
        let allowed = Allowed(ids.iter().map(|id| (*id, Consent::NotNeeded)).collect());
        let args = Args::default();
        let compared = Compared {
            parser: Parser::Graphql,
            input,
            chunks: &[input.to_vec()],
            args: &args,
            cpp: &cpp,
            cpp_error,
            ours: &decode(Parser::Graphql, &args, &[input]),
        };
        let used = explain(&compared, &allowed);
        assert!(used.is_empty() || used == ids.iter().copied().collect());
        !used.is_empty()
    }

    #[test]
    fn a_rule_explains_exactly_what_cpp_makes_of_a_string() {
        for (text, value, ids) in [
            (r"b\u0127c", &b"b'c"[..], &[UNICODE][..]),
            (r"\u0080", b"\x80", &[UNICODE]),
            (r"\u00e9\u007f", b"\xe9\x7f", &[UNICODE]),
            (r"\u0122\u015c\u0101", b"\"\\\x01", &[UNICODE]),
            (r"b\u0100c", b"b", &[UNICODE]),
            (r"\ud83d\ude00c", b"=", &[UNICODE]),
            (r"\\u0127\u0127", b"\\u0127'", &[UNICODE]),
            (r"b\u0000c", b"b", &[NUL]),
            (r"\u0127\u0000c", b"'", &[NUL, UNICODE]),
        ] {
            let input = format!("{{a(x:\"{text}\")}}");
            let input = input.as_bytes();
            assert!(is_explained(input, value, false, ids), "{text}");
            assert!(!is_explained(input, value, true, ids), "{text}");
            assert!(!is_explained(input, value, false, &ids[1..]), "{text}");
            let wrong = [value, b"c"].concat();
            assert!(!is_explained(input, &wrong, false, ids), "{text}");
        }
        // Nothing is different here, so no rule applies.
        for text in [r"\u0041", r"\\u0127", "\u{127}"] {
            let input = format!("{{a(x:\"{text}\")}}");
            assert!(!is_explained(input.as_bytes(), b"b", false, &[UNICODE]));
        }
    }

    #[test]
    fn a_string_can_follow_one_that_ends_at_once() {
        for (first, id) in [(r"\u0000b", NUL), (r"\u0100b", UNICODE)] {
            for separator in ["", " "] {
                let input = format!("{{a(x:[\"{first}\"{separator}\"c\"])}}");
                let input = input.as_bytes();
                let shown = input.escape_ascii();
                assert!(are_explained(input, &[b"", b"c"], false, &[id]), "{shown}");
                assert!(!are_explained(input, &[b"", b"d"], false, &[id]), "{shown}");
                assert!(!are_explained(input, &[b"", b"c"], true, &[id]), "{shown}");
            }
        }
    }

    #[test]
    fn the_document_of_cpp_ends_at_a_nul() {
        for input in [&b"{a(x:1)}\0}"[..], b"{a(x:1)}#\0", b"{a(x:1)}\0{b}\0"] {
            assert!(is_explained(input, b"1", false, &[NUL]));
            assert!(!is_explained(input, b"1", true, &[NUL]));
            assert!(!is_explained(input, b"1", false, &[UNICODE]));
            assert!(!is_explained(input, b"2", false, &[NUL]));
        }
        assert!(!is_explained(b"{a(x:1)\0}", b"1", false, &[NUL]));
    }
}
