//! Finds and decodes Base64 in values.

use crate::detect::{file_type, is_space, skip_some, skip_while};
use crate::{Budget, FileType, LimitKind};

/// Comes before data that is certainly Base64.
const PREFIX: &[u8] = b"base64,";
/// A shorter value is never Base64.
const MIN_BYTES: usize = 8;

/// What a value holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding<'a> {
    AsIs,
    /// Replaces the value. Empty: binary data.
    Single {
        value: Vec<u8>,
    },
    KeyValue {
        key: &'a [u8],
        value: Vec<u8>,
    },
    /// Both the text and the decoded value have to be examined. The value can be empty.
    Dual {
        key: &'a [u8],
        value: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Test<'a> {
    pub finding: Finding<'a>,
    pub file: Option<FileType>,
}

/// `offset` is 1 for a URL that starts with `/`.
///
/// Counts the value as work and the decoded text as output.
pub fn test<'a>(
    value: &'a [u8],
    offset: usize,
    budget: &mut Budget,
) -> Result<Test<'a>, LimitKind> {
    budget.work(value.len())?;
    let (finding, file) = find(value, offset);
    if let Finding::Single { value }
    | Finding::KeyValue { value, .. }
    | Finding::Dual { value, .. } = &finding
    {
        budget.output(value.len())?;
    }
    Ok(Test { finding, file })
}

fn find(value: &[u8], offset: usize) -> (Finding<'_>, Option<FileType>) {
    if value.len() < MIN_BYTES.saturating_add(offset) {
        return (Finding::AsIs, None);
    }
    let (key, data) = match split_key(value, offset) {
        Some((key, data)) => (Some(key), data),
        None => (None, value.get(offset..).unwrap_or_default()),
    };
    let one = |value| match key {
        Some(key) => Finding::KeyValue { key, value },
        None => Finding::Single { value },
    };

    if has_prefix(value)
        && let Some(chunk) = after_prefix(value)
        && chunk.first().is_some_and(|byte| is_base64(*byte))
    {
        let (status, text) = decode_chunk(chunk, false, true);
        if status != Status::Invalid {
            let file = file_type(&text);
            let binary = status == Status::Incomplete;
            return (one(if binary { Vec::new() } else { text }), file);
        }
    }

    if !data.first().is_some_and(|byte| is_base64(*byte)) || key.is_some_and(<[u8]>::is_empty) {
        return (Finding::AsIs, None);
    }
    let (status, value) = decode_chunk(data, true, false);
    let finding = match status {
        Status::Invalid => Finding::AsIs,
        Status::Suspected => {
            let key = key.unwrap_or_default();
            Finding::Dual { key, value }
        }
        Status::Incomplete => one(Vec::new()),
        Status::Ok => one(value),
    };
    (finding, None)
}

/// The key without its `=`, and the text after it without the spaces at its start.
fn split_key(value: &[u8], offset: usize) -> Option<(&[u8], &[u8])> {
    let end = key_end(value)?;
    let key = value.get(offset..end).unwrap_or_default();
    let data = value.get(end..)?.strip_prefix(b"=")?;
    let data = skip_while(data, |byte| byte == b' ');
    (data.len() > 1 && !data.starts_with(b"=")).then_some((key, data))
}

/// The place of the first `=`, if the value has a match of `^[^<>{};,&\?|=\s]+=\s*.+`.
fn key_end(value: &[u8]) -> Option<usize> {
    let is_key = |byte| !b"<>{};,&?|=".contains(&byte) && !is_space(byte);
    let rest = skip_some(value, is_key)?;
    // `\s*` can match line feeds, and gives back a space if nothing else follows.
    let text = rest.strip_prefix(b"=")?;
    text.iter().any(|byte| *byte != b'\n').then_some(())?;
    value.len().checked_sub(rest.len())
}

/// Whether the value has a match of
/// `^data:T/T(?:;T=T)*;base64,D|^base64,D|=\s*data:T/T(?:;T=T)*;base64,D|=\s*base64,D`
/// with `T` = `[a-zA-Z0-9.+-]+` and `D` = `[A-Za-z0-9+/]+={0,2}`.
fn has_prefix(value: &[u8]) -> bool {
    // A media type has no `:`, so a second `data:` ends the search that began at the first one,
    // and no part of the value is read more than twice.
    is_prefixed(value)
        || value
            .split(|byte| *byte == b'=')
            .scan(value, |rest, part| {
                // What follows this part and its `=`.
                *rest = rest.get(part.len().saturating_add(1)..)?;
                Some(*rest)
            })
            .any(|rest| is_prefixed(skip_while(rest, is_space)))
}

/// Whether the value starts with `data:T/T(?:;T=T)*;base64,D` or `base64,D`.
fn is_prefixed(value: &[u8]) -> bool {
    let data = || {
        let Some(media_type) = value.strip_prefix(b"data:") else {
            return value.strip_prefix(PREFIX);
        };
        let is_token = |byte: u8| byte.is_ascii_alphanumeric() || b".+-".contains(&byte);
        let subtype = skip_some(media_type, is_token)?.strip_prefix(b"/")?;
        let mut rest = skip_some(subtype, is_token)?;
        loop {
            let parameter = rest.strip_prefix(b";")?;
            if let Some(data) = parameter.strip_prefix(PREFIX) {
                return Some(data);
            }
            let value = skip_some(parameter, is_token)?.strip_prefix(b"=")?;
            rest = skip_some(value, is_token)?;
        }
    };
    data().is_some_and(|data| data.first().is_some_and(|byte| is_base64(*byte)))
}

/// What follows the first `base64,`.
fn after_prefix(value: &[u8]) -> Option<&[u8]> {
    let mut windows = value.windows(PREFIX.len());
    let at = windows.position(|window| window == PREFIX)?;
    value.get(at..)?.strip_prefix(PREFIX)
}

/// How sure it is that a chunk is Base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    /// Without a text: it is binary data.
    Ok,
    Suspected,
    Incomplete,
    Invalid,
}

/// `clear`: binary data gives an empty text. `prefix`: the chunk came after `base64,`.
fn decode_chunk(chunk: &[u8], clear: bool, prefix: bool) -> (Status, Vec<u8>) {
    let invalid = (Status::Invalid, Vec::new());
    let padding = skip_while(chunk, is_base64);
    if chunk.len() % 4 == 1 || !matches!(padding, b"" | b"=" | b"==") {
        return invalid;
    }
    let text = decode(chunk.strip_suffix(padding).unwrap_or(chunk));
    let n = text.len();
    if n < 5 {
        return invalid;
    }

    let is_text = |byte: &u8| matches!(byte, b' '..=b'~' | b'\n' | b'\t');
    let not_text = text.iter().filter(|byte| !is_text(byte)).count();
    let returns = text.iter().filter(|byte| **byte == b'\r').count();
    // All but one of the carriage returns are text.
    let not_text = not_text.saturating_sub(returns.saturating_sub(1));

    let (encoded, decoded) = (entropy(chunk), entropy(&text));
    let pad = padding.len();
    let garbage = not_text.saturating_mul(10) >= n;
    let suspected = encoded - decoded + (pad as f64) < 0.25;
    let odd = encoded < decoded && encoded > 5.0 && decoded > 5.4 && !prefix && n > 16 && n < 1024;

    let status = match (garbage, suspected) {
        (false, false) => Status::Ok,
        (false, true) if odd && not_text != 0 => Status::Invalid,
        (false, true) => Status::Suspected,
        (true, true) if n < 16 && not_text.saturating_mul(4) > n => Status::Invalid,
        (true, true) if odd => Status::Ok,
        (true, true) => Status::Suspected,
        (true, false) if n < 16 && not_text.saturating_mul(2) > n && pad == 0 => Status::Invalid,
        (true, false) => Status::Incomplete,
    };
    if status == Status::Invalid {
        return invalid;
    }
    let drop = garbage && clear;
    (status, if drop { Vec::new() } else { text })
}

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')
}

/// Decodes bytes of the alphabet. Bits that are left over at the end are ignored.
fn decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for group in data.chunks(4) {
        // 6 bits for each byte, from the highest of 24 bits on.
        let bits = (0..4).fold(0_u32, |bits, at| {
            bits << 6 | group.get(at).map_or(0, |byte| u32::from(sextet(*byte)))
        });
        let [_, bytes @ ..] = bits.to_be_bytes();
        out.extend(bytes.into_iter().take(group.len().saturating_sub(1)));
    }
    out
}

fn sextet(byte: u8) -> u8 {
    let (first, value) = match byte {
        b'A'..=b'Z' => (b'A', 0),
        b'a'..=b'z' => (b'a', 26),
        b'0'..=b'9' => (b'0', 52),
        b'+' => (b'+', 62),
        _ => (b'/', 63),
    };
    byte.wrapping_sub(first).wrapping_add(value)
}

/// In bits for each byte. The result is compared with fixed limits, so the order of the operations
/// must stay.
fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0_u64; 256];
    for byte in data {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    let mut sum = 0.0;
    for count in counts.into_iter().filter(|count| *count > 0) {
        let p = count as f64 / data.len() as f64;
        sum += p * libm::log2(p);
    }
    -sum
}

/// A text whose Base64 parts were decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    pub text: Vec<u8>,
    pub decoded: u32,
    pub deleted: u32,
}

/// Decodes the text if all of it is Base64, else the parts after `base64,`.
///
/// Counts the value as work and the new text as output.
pub fn replace(value: &[u8], budget: &mut Budget) -> Result<Replaced, LimitKind> {
    budget.work(value.len())?;
    let mut replaced = Replaced {
        text: Vec::new(),
        decoded: 0,
        deleted: 0,
    };
    if value.len() < MIN_BYTES {
        return Ok(replaced);
    }
    // Where a run starts, and whether it starts with the prefix.
    let mut run: Option<(usize, bool)> = None;
    for (at, &byte) in value.iter().enumerate() {
        let Some((start, prefixed)) = run else {
            if is_base64(byte) {
                run = Some((at, false));
            } else {
                replaced.text.push(byte);
            }
            continue;
        };
        let source = value.get(start..at).unwrap_or_default();
        let before = if prefixed { PREFIX.len() } else { 0 };
        let length = source.len().saturating_sub(before);
        if byte == b',' && source == b"base64" {
            run = Some((start, true));
        } else if !is_base64(byte) && !(byte == b'=' && length % 4 >= 2) {
            replaced.end_run(source, false);
            replaced.text.push(byte);
            run = None;
        }
    }
    if let Some((start, _)) = run {
        let source = value.get(start..).unwrap_or_default();
        replaced.end_run(source, start == 0);
    }
    budget.output(replaced.text.len())?;
    Ok(replaced)
}

impl Replaced {
    fn end_run(&mut self, run: &[u8], is_whole_text: bool) {
        let chunk = run.strip_prefix(PREFIX);
        let Some(chunk) = chunk.or(is_whole_text.then_some(run)) else {
            self.text.extend_from_slice(run);
            return;
        };
        match decode_chunk(chunk, true, false) {
            (Status::Invalid, _) => self.text.extend_from_slice(run),
            (_, text) if text.is_empty() => self.deleted = self.deleted.saturating_add(1),
            (_, text) => {
                self.text.extend(text);
                self.decoded = self.decoded.saturating_add(1);
            }
        }
    }
}

/// Fills up with `=` to a multiple of 4, if one or two are missing.
pub fn align(value: &[u8]) -> Vec<u8> {
    let missing = match value.len() % 4 {
        2 => 2,
        3 => 1,
        _ => 0,
    };
    let mut out = value.to_vec();
    out.extend((0..missing).map(|_| b'='));
    out
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use regex::bytes::Regex;

    use super::*;
    use Status::{Incomplete, Invalid, Ok, Suspected};

    /// SplitMix64 with a fixed start.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn pick<'a>(&mut self, parts: &[&'a [u8]]) -> &'a [u8] {
            parts[usize::try_from(self.next()).unwrap() % parts.len()]
        }

        /// One of `starts` and up to 11 of `parts`.
        fn value(&mut self, starts: &[&[u8]], parts: &[&[u8]], out: &mut Vec<u8>) {
            self.pick(starts).clone_into(out);
            for _ in 0..self.next() % 12 {
                out.extend_from_slice(self.pick(parts));
            }
        }
    }

    type Decoded<'a> = (Status, &'a [u8]);

    #[test]
    fn a_chunk_as_in_the_text() {
        let examples: &[(&[u8], Decoded, Decoded)] = &[
            (
                b"aGVsbG8gd29ybGQ=",
                (Ok, b"hello world"),
                (Ok, b"hello world"),
            ),
            (
                b"aGVsbG8gd29ybGQ",
                (Ok, b"hello world"),
                (Ok, b"hello world"),
            ),
            (b"aGVsbG8gd29ybG", (Ok, b"hello worl"), (Ok, b"hello worl")),
            (b"PHNjcmlwdD4=", (Ok, b"<script>"), (Ok, b"<script>")),
            (b"YWJjZA==", (Invalid, b""), (Invalid, b"")),
            (b"YWJjZGU=", (Ok, b"abcde"), (Ok, b"abcde")),
            (
                b"abcdefgh",
                (Incomplete, b""),
                (Incomplete, b"i\xb7\x1dy\xf8!"),
            ),
            (b"admin123", (Invalid, b""), (Invalid, b"")),
            (b"password", (Invalid, b""), (Invalid, b"")),
            (b"AAAAAAAA", (Invalid, b""), (Invalid, b"")),
            (
                b"AAECAwQFBgcICQ==",
                (Incomplete, b""),
                (Incomplete, b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\t"),
            ),
            (b"aGVs=bG8", (Invalid, b""), (Invalid, b"")),
            (b"aGVsbG8===", (Invalid, b""), (Invalid, b"")),
            (b"aGVsbG8gd=", (Ok, b"hello "), (Ok, b"hello ")),
            (b"aGVsbG8gd29ybA=", (Ok, b"hello worl"), (Ok, b"hello worl")),
            (b"a", (Invalid, b""), (Invalid, b"")),
            (b"aGVsb", (Invalid, b""), (Invalid, b"")),
            (b"aGVsbG8gd29ybGQ=x", (Invalid, b""), (Invalid, b"")),
            (b"aGVs bG8=", (Invalid, b""), (Invalid, b"")),
            (b"aGVs-bG8", (Invalid, b""), (Invalid, b"")),
            (b"", (Invalid, b""), (Invalid, b"")),
            (
                b"U0VMRUNUICogRlJPTSB1c2VycyBXSEVSRSBpZD0xIE9SIDE9MQ==",
                (Ok, b"SELECT * FROM users WHERE id=1 OR 1=1"),
                (Ok, b"SELECT * FROM users WHERE id=1 OR 1=1"),
            ),
            (
                b"bGluZTENCmxpbmUyDQpsaW5lMw==",
                (Ok, b"line1\r\nline2\r\nline3"),
                (Ok, b"line1\r\nline2\r\nline3"),
            ),
            (
                b"AAECAwQFBgdhYmNkZWZnaA==",
                (Incomplete, b""),
                (Incomplete, b"\x00\x01\x02\x03\x04\x05\x06\x07abcdefgh"),
            ),
            (b"Mozilla/5", (Invalid, b""), (Invalid, b"")),
            (b"Content/Type", (Invalid, b""), (Invalid, b"")),
            (
                b"eyJhbGciOiJub25lIn0=",
                (Ok, b"{\"alg\":\"none\"}"),
                (Ok, b"{\"alg\":\"none\"}"),
            ),
            (b"====", (Invalid, b""), (Invalid, b"")),
            (b"ab==", (Invalid, b""), (Invalid, b"")),
            (
                b"abcdefghijklmnop",
                (Incomplete, b""),
                (Incomplete, b"i\xb7\x1dy\xf8!\x8a9%\x9az)"),
            ),
        ];
        for (chunk, first, second) in examples {
            let context = chunk.escape_ascii();
            let expected = (first.0, first.1.to_vec());
            assert_eq!(decode_chunk(chunk, true, false), expected, "{context}");
            let expected = (second.0, second.1.to_vec());
            assert_eq!(decode_chunk(chunk, false, true), expected, "{context}");
        }
    }

    #[test]
    fn random_bytes_as_in_the_text() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (n, first, second) in [
            (20, Incomplete, Incomplete),
            (60, Ok, Suspected),
            (120, Ok, Suspected),
            (300, Ok, Suspected),
        ] {
            let mut random = Random(13);
            let bytes: Vec<u8> = (0..n).map(|_| random.next().to_le_bytes()[0]).collect();
            let mut chunk = Vec::new();
            for group in bytes.chunks(3) {
                let bits = group
                    .iter()
                    .fold(0_u32, |bits, byte| bits << 8 | u32::from(*byte));
                let bits = bits << (8 * (3 - group.len()));
                for at in 0..=group.len() {
                    chunk.push(alphabet[(bits >> (18 - 6 * at) & 0x3F) as usize]);
                }
            }
            let chunk = align(&chunk);
            assert_eq!(
                decode_chunk(&chunk, true, false),
                (first, Vec::new()),
                "{n}"
            );
            assert_eq!(decode_chunk(&chunk, false, true), (second, bytes), "{n}");
        }
    }

    #[test]
    fn the_key_is_its_pattern() {
        let pattern = Regex::new(r"(?-u)^[^<>{};,&\?|=\s]+=\s*.+").unwrap();
        let parts: &[&[u8]] = &[
            b"a", b"/", b"=", b" ", b"\t", b"\n", b"\r", b"\x0b", b"&", b"<", b"\xe9", b"\0",
        ];
        let starts: &[&[u8]] = &[b"", b"k=", b"k=\n"];
        let (mut random, mut value, mut matches) = (Random(13), Vec::new(), 0);
        for _ in 0..1_000_000 {
            random.value(starts, parts, &mut value);
            let first = || value.iter().position(|byte| *byte == b'=');
            let expected = pattern.is_match(&value).then(first).flatten();
            assert_eq!(key_end(&value), expected, "{}", value.escape_ascii());
            matches += u32::from(expected.is_some());
        }
        assert!((100_000..900_000).contains(&matches), "{matches}");
    }

    #[test]
    fn the_prefix_is_its_pattern() {
        let data = r"base64,[A-Za-z0-9+/]+={0,2}";
        let token = r"[a-zA-Z0-9.+-]+";
        let media = format!("data:{token}/{token}(?:;{token}={token})*;");
        let pattern = format!(r"(?-u)^{media}{data}|^{data}|=\s*{media}{data}|=\s*{data}");
        let pattern = Regex::new(&pattern).unwrap();
        let parts: &[&[u8]] = &[
            b"a",
            b"/",
            b"=",
            b";",
            b" ",
            b"\n",
            b"-",
            b"a/b",
            b";c=d",
            b";base64,",
            b"base64,",
            b"base64",
            b"data:",
            b"=data:a/b",
            b",",
            b"\xe9",
        ];
        let starts: &[&[u8]] = &[b"", b"data:a/b", b"k=data:a/b;", b"k= "];
        let (mut random, mut value, mut matches) = (Random(13), Vec::new(), 0);
        for _ in 0..1_000_000 {
            random.value(starts, parts, &mut value);
            let expected = pattern.is_match(&value);
            assert_eq!(has_prefix(&value), expected, "{}", value.escape_ascii());
            matches += u32::from(expected);
        }
        assert!((20_000..900_000).contains(&matches), "{matches}");
    }
}
