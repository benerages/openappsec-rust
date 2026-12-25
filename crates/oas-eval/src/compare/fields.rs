//! Finds fields without the decoders, to check what the decoders found.
//!
//! This has no limits and reads the input as a whole. It is written to be simple, not fast.

use super::rules::{escaped_byte, next_token, string_text, text};
use super::{Field, Parser};

/// The fields of an input, and whether nothing in it is malformed.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub fields: Vec<Field>,
    pub is_complete: bool,
}

pub fn find(parser: Parser, input: &[u8]) -> Found {
    let mut fields = Vec::new();
    let is_complete = match parser {
        Parser::Json => json(input, &mut fields).is_some(),
        Parser::Urlencoded => {
            fields.extend(input.split(|byte| *byte == b'&').map(url_field));
            true
        }
    };
    Found {
        fields,
        is_complete,
    }
}

fn url_field(field: &[u8]) -> Field {
    let mut parts = field.splitn(2, |byte| *byte == b'=').map(url_text);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}

fn url_text(mut text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some((&byte, after)) = text.split_first() {
        let escaped = match text {
            [b'%', high, low, after @ ..] => escaped_byte(*high, *low).map(|b| (b, after)),
            _ => None,
        };
        let (byte, after) = match byte {
            b'+' => (b' ', after),
            _ => escaped.unwrap_or((byte, after)),
        };
        out.push(byte);
        text = after;
    }
    out
}

/// What may come next in JSON.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Value,
    ValueOrEnd,
    Name,
    NameOrEnd,
    Colon,
    /// What follows a value.
    After,
}

/// Adds the fields up to the first byte that does not fit. `None` if there is such a byte, if
/// something is missing at the end, or if there is more than one value.
fn json(mut rest: &[u8], fields: &mut Vec<Field>) -> Option<()> {
    // The open arrays and objects, an object with the last name in it.
    let mut levels = Vec::<Option<Vec<u8>>>::new();
    let mut next = Next::Value;
    let mut is_single = true;
    while let Some((token, after)) = next_token(rest) {
        let from_token = rest;
        rest = after;
        next = match (next, token) {
            (_, [b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c] | [b'/', b'/', ..]) => next,
            (_, [b'/', b'*', body @ ..]) => {
                body.strip_suffix(b"*/")?;
                next
            }
            (Next::Name | Next::NameOrEnd, [b'"', ..]) => {
                *levels.last_mut()? = Some(text(string_text(token)?)?);
                Next::Colon
            }
            (Next::Colon, b":") => Next::Value,
            (Next::NameOrEnd, b"}") | (Next::ValueOrEnd, b"]") => {
                levels.pop();
                Next::After
            }
            (Next::After, _) if !levels.is_empty() => match (levels.last()?, token) {
                (Some(_), b",") => Next::Name,
                (None, b",") => Next::Value,
                (Some(_), b"}") | (None, b"]") => {
                    levels.pop();
                    Next::After
                }
                _ => return None,
            },
            (Next::Value | Next::ValueOrEnd | Next::After, _) => {
                is_single &= next != Next::After;
                match token {
                    b"{" => {
                        levels.push(Some(Vec::new()));
                        Next::NameOrEnd
                    }
                    b"[" => {
                        levels.push(None);
                        Next::ValueOrEnd
                    }
                    _ => {
                        let value = if token.starts_with(b"\"") {
                            text(string_text(token)?)?
                        } else {
                            let (value, after) = json_word(from_token)?;
                            rest = after;
                            value.to_vec()
                        };
                        let names = levels.iter().flatten().filter(|name| !name.is_empty());
                        let names: Vec<_> = names.map(Vec::as_slice).collect();
                        fields.push((names.join(&b'.'), value));
                        Next::After
                    }
                }
            }
            _ => return None,
        };
    }
    (is_single && next == Next::After && levels.is_empty()).then_some(())
}

/// Splits after the number, `true`, `false` or `null` at the start.
fn json_word(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let digits = |data: &[u8]| {
        let count = data.iter().take_while(|byte| byte.is_ascii_digit()).count();
        (count > 0).then_some(count)
    };
    let from = |at: usize| data.get(at..).unwrap_or_default();
    for word in [&b"true"[..], b"false", b"null"] {
        if data.starts_with(word) {
            return data.split_at_checked(word.len());
        }
    }
    let mut len = usize::from(data.starts_with(b"-"));
    let whole = digits(from(len))?;
    let starts_with_zero = from(len).starts_with(b"0");
    len = len.checked_add(if starts_with_zero { 1 } else { whole })?;
    if let [b'.', fraction @ ..] = from(len) {
        len = len.checked_add(1)?.checked_add(digits(fraction)?)?;
    }
    if let [b'e' | b'E', exponent @ ..] = from(len) {
        let sign = usize::from(matches!(exponent, [b'+' | b'-', ..]));
        let count = digits(exponent.get(sign..)?)?;
        len = len.checked_add(1)?.checked_add(sign)?.checked_add(count)?;
    }
    data.split_at_checked(len)
}

#[cfg(test)]
mod tests {
    use oas_decode::{Limits, Outcome};

    use super::super::decode_chunks;
    use super::*;

    fn found(parser: Parser, input: &str) -> (Vec<(String, String)>, bool) {
        let found = find(parser, input.as_bytes());
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap_or_default();
        let fields = found.fields.into_iter();
        let fields = fields.map(|(path, value)| (text(path), text(value)));
        (fields.collect(), found.is_complete)
    }

    #[test]
    fn json_fields_have_their_names_and_values() {
        for (input, fields, is_complete) in [
            ("", &[][..], false),
            ("3", &[("", "3")][..], true),
            (
                r#"{"a":{"b":1},"k":"x\ny","c":{"d":[2,{"e":-0.5e+1}]},"f":null}"#,
                &[
                    ("a.b", "1"),
                    ("k", "x\ny"),
                    ("c.d", "2"),
                    ("c.d.e", "-0.5e+1"),
                    ("f", "null"),
                ],
                true,
            ),
            (r#"{"":{"":1,"a":{"":2}}}"#, &[("", "1"), ("a", "2")], true),
            (r#"[1,/*2*/"/*3*/" //4"#, &[("", "1"), ("", "/*3*/")], false),
            (r#"{"a":1} {"b":2}"#, &[("a", "1"), ("b", "2")], false),
            ("[true,x,1]", &[("", "true")], false),
            ("[1,2", &[("", "1"), ("", "2")], false),
            ("[1,2.", &[("", "1")], false),
        ] {
            let fields = fields
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()));
            let expected = (fields.collect(), is_complete);
            assert_eq!(found(Parser::Json, input), expected, "{input}");
        }
    }

    #[test]
    fn url_encoded_fields_have_their_names_and_values() {
        let (fields, _) = found(Parser::Urlencoded, "a+%62=%3d=%&&c%4=%zz");
        let expected = [("a b", "==%"), ("", ""), ("c%4", "%zz")];
        assert_eq!(fields, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoders_find_the_same() {
        let json = [
            "{",
            "}",
            "[",
            "]",
            ",",
            ":",
            "1",
            "-",
            ".5",
            "e",
            "true",
            "\"a\"",
            "\"\"",
            "\"",
            r#""\ud800\u0041""#,
            r#""\q""#,
            "/**/",
            "//",
            "\n",
        ];
        let url = ["a", "4", "%", "+", "=", "&", " ", "\u{fc}"];
        for (parser, starts, pieces) in [
            (
                Parser::Json,
                &["", "{\"b\":", "[{\"b\":{\"c\":2},"][..],
                &json[..],
            ),
            (Parser::Urlencoded, &["", "%4", "a=1&"], &url),
        ] {
            let mut rows: Vec<String> = starts.iter().map(|&start| start.to_owned()).collect();
            for _ in 0..3 {
                rows = rows
                    .iter()
                    .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                    .collect();
                for row in &rows {
                    let found = find(parser, row.as_bytes());
                    let decoded = decode_chunks(parser, &[row.as_bytes()], Limits::default());
                    let is_complete = decoded.outcome == Outcome::Complete;
                    assert_eq!(found.fields, decoded.fields, "{row}");
                    assert_eq!(found.is_complete, is_complete, "{row}");
                }
            }
        }
    }
}
