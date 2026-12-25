//! Differences in multipart bodies. Only the names of the parts have some, and they come from the
//! header values.

use std::collections::BTreeSet;

use super::header_value::{
    INVALID_ESCAPE, QUOTED_SEMICOLON, cpp_fields, explain_with, find_fields,
};
use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field};

/// It has none of its own. The ones it uses are in `header_value`.
pub(crate) const IDS: &[&str] = &[];

/// The ones that can change the name of a part. An empty field at the end is not the name.
const USED: &[&str] = &[INVALID_ESCAPE, QUOTED_SEMICOLON];

/// What the decoder must find, found without it.
pub(crate) fn find(args: &Args, input: &[u8]) -> Option<Found> {
    Some(parts(args.boundary(), input, |value| {
        find_fields(value, true)
    }))
}

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let boundary = c.args.boundary();
    // Both report an error for the same inputs: no rule changes where a part ends.
    let is_complete = parts(boundary, c.input, |_| Vec::new()).is_complete;
    if c.cpp_error == is_complete {
        return BTreeSet::new();
    }
    explain_with(c.cpp, USED, allowed, |applies| {
        parts(boundary, c.input, |value| cpp_fields(value, true, applies)).fields
    })
}

/// The parts as `docs/behaviour/multipart.md` says. `parameters` gives the fields of a header value.
///
/// The end of the data is found by a search for the whole delimiter. This is the same as reading
/// byte by byte, unless the boundary has a CR in it.
fn parts(boundary: &[u8], input: &[u8], parameters: impl Fn(&[u8]) -> Vec<Field>) -> Found {
    let mut fields = Vec::new();
    let is_complete = add_parts(boundary, input, parameters, &mut fields).is_some();
    Found {
        fields,
        is_complete,
    }
}

/// `None` if a byte does not fit or the end is missing.
fn add_parts(
    boundary: &[u8],
    input: &[u8],
    parameters: impl Fn(&[u8]) -> Vec<Field>,
    fields: &mut Vec<Field>,
) -> Option<()> {
    let end = [b"\r\n--", boundary].concat();
    let mut rest = input.strip_prefix(end.get(2..)?)?;
    let mut number = 0_u64;
    loop {
        rest = rest.strip_prefix(b"\r\n")?;
        number = number.checked_add(1)?;
        let mut name = Vec::new();
        let data = loop {
            let is_letter = |byte: &&u8| byte.is_ascii_alphabetic() || **byte == b'-';
            let (header, after) = rest.split_at(rest.iter().take_while(is_letter).count());
            let Some(value) = after.strip_prefix(b":") else {
                break after.strip_prefix(b"\r\n")?;
            };
            let value = value
                .split_at(value.iter().take_while(|b| **b == b' ').count())
                .1;
            let len = value.iter().position(|byte| *byte == b'\r')?;
            let (value, after) = value.split_at_checked(len)?;
            rest = after.strip_prefix(b"\r\n")?;
            if header.eq_ignore_ascii_case(b"content-disposition") {
                name = parameters(value)
                    .into_iter()
                    .rfind(|(name, _)| name.eq_ignore_ascii_case(b"name"))
                    .map(|(_, value)| value)
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| format!("part-{number}").into_bytes());
            }
        };
        let len = data.windows(end.len()).position(|bytes| bytes == end)?;
        fields.push((name, data.get(..len)?.to_vec()));
        rest = data.get(len..)?.strip_prefix(end.as_slice())?;
        if rest.starts_with(b"--") {
            return Some(());
        }
    }
}

#[cfg(test)]
mod tests {
    use oas_decode::{LimitKind, Outcome};
    use serde_json::json;

    use super::*;
    use crate::compare::{Consent, Decoded, Parser, decode};

    fn args() -> Args {
        serde_json::from_value(json!({"boundary": "Qg=="})).unwrap_or_default()
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let args = args();
        let pieces = [
            "--B",
            "\r\n",
            "\r",
            "\n",
            "-",
            "a",
            "1",
            ":",
            " ",
            ";name=",
            "\"",
            "%62",
            "Content-Disposition",
            "\r\n--B",
            "\r\n--B--",
        ];
        for start in [
            "",
            "--B\r\n",
            "--B\r\n\r\n",
            "--B\r\n\r\n\r\n--B",
            "--B\r\nContent-Disposition:",
            "--B\r\nContent-Disposition:;name=a\r\n",
        ] {
            let mut rows = vec![start.to_owned()];
            for _ in 0..4 {
                rows = rows
                    .iter()
                    .flat_map(|row| pieces.iter().map(move |piece| format!("{row}{piece}")))
                    .collect();
                for row in &rows {
                    for end in ["", "\r\n\r\nx\r\n--B--"] {
                        let input = format!("{row}{end}");
                        let found = find(&args, input.as_bytes()).unwrap();
                        let decoded = decode(Parser::Multipart, &args, &[input.as_bytes()]);
                        let is_complete = decoded.outcome == Outcome::Complete;
                        assert_eq!(found.fields, decoded.fields, "{input:?}");
                        assert_eq!(found.is_complete, is_complete, "{input:?}");
                    }
                }
            }
        }
    }

    /// The same as `KNOWN` in `compare.rs`, which has no arguments. The inputs are golden ones.
    #[test]
    fn a_fault_of_the_decoder_is_not_explained() {
        let args = args();
        let allowed = Allowed(USED.iter().map(|id| (*id, Consent::NotNeeded)).collect());
        for (id, input, name, value) in [
            (
                INVALID_ESCAPE,
                "--B\r\nContent-Disposition: form-data; name=\"a+%zz\"\r\n\r\nx\r\n--B--",
                "a%z z",
                "x",
            ),
            (
                QUOTED_SEMICOLON,
                "--B\r\nContent-Disposition: form-data; name=\"a; filename=\"c\" b\"; filename=\"f\"\r\nX-A: b; c=\"d\"\r\n\r\n--b\r\n--B--\r\n",
                "a",
                "--b",
            ),
        ] {
            let chunks = [input.as_bytes().to_vec()];
            let cpp = [(name.as_bytes().to_vec(), value.as_bytes().to_vec())];
            let explain = |ours: &Decoded, cpp_error| {
                let compared = Compared {
                    parser: Parser::Multipart,
                    input: input.as_bytes(),
                    chunks: &chunks,
                    args: &args,
                    cpp: &cpp,
                    cpp_error,
                    ours,
                };
                super::super::explain(&compared, &allowed)
            };
            let decoded = || decode(Parser::Multipart, &args, &[input.as_bytes()]);
            assert_eq!(explain(&decoded(), false), BTreeSet::from([id]));
            assert!(explain(&decoded(), true).is_empty(), "{id}");
            let faults: [fn(&mut Vec<Field>); 4] = [
                |fields| drop(fields.remove(0)),
                |fields| fields.insert(0, (b"z".to_vec(), b"9".to_vec())),
                |fields| fields[0].0.push(b'z'),
                |fields| fields[0].1.push(b'z'),
            ];
            for (fault, change) in faults.iter().enumerate() {
                let mut decoded = decoded();
                change(&mut decoded.fields);
                assert!(explain(&decoded, false).is_empty(), "{id}: fault {fault}");
            }
            for outcome in [
                Outcome::Malformed { offset: 0 },
                Outcome::Incomplete(LimitKind::Work),
            ] {
                let mut decoded = decoded();
                decoded.outcome = outcome;
                assert!(explain(&decoded, false).is_empty(), "{id}: {outcome:?}");
            }
        }
    }
}
