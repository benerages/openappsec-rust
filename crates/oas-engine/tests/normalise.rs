//! The examples and tables of `docs/behaviour/normalise.md`, and each step against a plain version.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use oas_decode::{Budget, LimitKind, Limits, detect};
use oas_engine::normalise::{
    backslashes, contains_invalid_hex, filter_unicode, filter_utf7, find_broken_utf8,
    fix_broken_utf8, fix_invalid_hex, fix_nbsp, has_percent_encoding, is_binary_text, replace_all,
    sub, trim_spaces, unescape, unescape_unicode,
};
use regex::bytes::Regex;

const TEXT: &str = include_str!("../../../docs/behaviour/normalise.md");

type Step = fn(&[u8], &mut Vec<u8>);

/// All steps that write a text.
const STEPS: [(&str, Step); 11] = [
    ("fix_nbsp", fix_nbsp),
    ("filter_unicode", filter_unicode),
    ("filter_utf7", filter_utf7),
    ("backslashes", backslashes),
    ("unescape_unicode", unescape_unicode),
    ("trim_spaces", trim_spaces),
    ("fix_invalid_hex", fix_invalid_hex),
    ("fix_broken_utf8", fix_broken_utf8),
    ("unquote", |value, out| detect::unquote(value, true, out)),
    ("decode_entities", detect::decode_entities),
    ("fix_nbsp + filter_unicode", |value, out| {
        filter_unicode(&run(fix_nbsp, value), out);
    }),
];

fn run(step: Step, value: &[u8]) -> Vec<u8> {
    let mut out = b"old".to_vec();
    step(value, &mut out);
    out
}

fn unescaped(value: &[u8]) -> Vec<u8> {
    let mut budget = Budget::new(Limits::default());
    let mut out = Vec::new();
    unescape(value, &mut out, &mut Vec::new(), &mut budget).unwrap();
    out
}

fn step(name: &str) -> Step {
    if name == "unescape" {
        return |value, out| *out = unescaped(value);
    }
    let found = STEPS.iter().find(|(other, _)| *other == name);
    found.unwrap_or_else(|| panic!("no function {name}")).1
}

/// The bytes of a string as the text writes it.
fn bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let (byte, length) = match (byte, tail.first()) {
            (b'\\', Some(b'x')) => (u8::from_str_radix(&text_of(&tail[1..3]), 16).unwrap(), 3),
            (b'\\', Some(b'n')) => (b'\n', 1),
            (b'\\', Some(b'r')) => (b'\r', 1),
            (b'\\', Some(b't')) => (b'\t', 1),
            (b'\\', Some(quoted @ (b'\\' | b'"'))) => (*quoted, 1),
            (b'\\', _) => panic!("escape in {text}"),
            _ => (byte, 0),
        };
        out.push(byte);
        rest = &tail[length..];
    }
    out
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn quoted(text: &str) -> Vec<u8> {
    let inner = text
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'));
    bytes(inner.unwrap_or_else(|| panic!("no quotes: {text}")))
}

/// The lines of the first block after `heading`.
fn block(heading: &str) -> Vec<&'static str> {
    let (_, text) = TEXT.split_once(heading).unwrap();
    let (_, text) = text.split_once("```text\n").unwrap();
    text.split_once("\n```").unwrap().0.lines().collect()
}

/// Checks each line of a block, `"value" => "result"`.
fn check_block(heading: &str, step: Step, count: usize) {
    let lines = block(heading);
    assert_eq!(lines.len(), count, "{heading}");
    for line in lines {
        let (value, expected) = line.split_once(" => ").unwrap();
        let found = run(step, &quoted(value));
        assert_eq!(found, quoted(expected), "{line}: {}", found.escape_ascii());
    }
}

/// SplitMix64 with a fixed start.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    /// Up to `most` of `parts`.
    fn value(&mut self, parts: &[&[u8]], most: usize, out: &mut Vec<u8>) {
        out.clear();
        for _ in 0..self.below(most + 1) {
            out.extend_from_slice(parts[self.below(parts.len())]);
        }
    }
}

/// Every byte with a meaning in some step, and a few that have none.
const PARTS: &[&[u8]] = &[
    b"%", b"%", b"\\", b"\\", b"+", b"-", b"&", b"#", b";", b"x", b"X", b"u", b"U", b"0", b"1",
    b"2", b"4", b"8", b"a", b"b", b"c", b"f", b"g", b"l", b"n", b"t", b"z", b"A", b"D", b"w", b"/",
    b" ", b"\t", b"\r", b"\n", b"\x0b", b"\0", b"\"", b"\xa0", b"\xc0", b"\xc2", b"\xc3", b"\xaf",
    b"\xe2", b"\xef", b"\xbc", b"\x9c", b"\xf0", b"\xf8", b"\xfc", b"\xff", b"&lt", b"&nbsp;",
    b"\\u00", b"+ADw-",
];

#[test]
fn the_table_for_all_functions() {
    let (_, table) = TEXT.split_once("One table for all functions:\n\n").unwrap();
    let (table, _) = table.split_once("\n\n").unwrap();
    let mut rows = 0;
    for row in table.lines().skip(2) {
        let cells: Vec<_> = row.trim_matches('|').split(" | ").map(str::trim).collect();
        let [name, value, expected] = cells[..] else {
            panic!("{row}");
        };
        if name.starts_with("repeat and words") {
            continue;
        }
        rows += 1;
        if name == "is_binary_text" {
            assert_eq!(value, "26 bytes, 8 / 9 of them 0xE4");
            assert_eq!(expected, "no / yes");
            continue;
        }
        let unmark = |cell: &str| bytes(cell.trim_matches('`'));
        let expected = match expected {
            "empty" => Vec::new(),
            _ => unmark(expected),
        };
        let found = run(step(name), &unmark(value));
        assert_eq!(found, expected, "{row}: {}", found.escape_ascii());
    }
    assert_eq!(rows, 61);
}

#[test]
fn the_examples_of_the_tests_for_broken_escapes() {
    let lines = block("In the examples, `invalid` and `broken`");
    assert_eq!(lines.len(), 25);
    for line in lines {
        let (left, right) = line.split_once(" => ").unwrap();
        let (name, value) = left.split_once(' ').unwrap();
        let (answer, fixed) = right.split_once(' ').unwrap_or((right, ""));
        let value = quoted(value);
        let (found, step): (bool, Step) = match name {
            "invalid" => (contains_invalid_hex(&value), fix_invalid_hex),
            "broken" => (find_broken_utf8(&value, b"").is_some(), fix_broken_utf8),
            "has_percent_encoding" => {
                assert_eq!(has_percent_encoding(&value), answer == "yes", "{line}");
                continue;
            }
            _ => panic!("{line}"),
        };
        assert_eq!(found, answer == "yes", "{line}");
        assert_eq!(run(step, &value), quoted(fixed), "{line}");
    }
}

#[test]
fn the_examples_of_decode_entities() {
    check_block("More for `decode_entities`:", detect::decode_entities, 62);
}

#[test]
fn the_examples_of_backslashes() {
    check_block("\nFor `backslashes`:", backslashes, 33);
}

#[test]
fn the_examples_of_unescape_unicode() {
    check_block("\nFor `unescape_unicode`:", unescape_unicode, 39);
}

#[test]
fn the_examples_of_filter_utf7() {
    check_block("\nFor `filter_utf7`:", filter_utf7, 31);
}

#[test]
fn the_examples_of_unquote() {
    let unquote = |value: &[u8], out: &mut Vec<u8>| detect::unquote(value, true, out);
    check_block("\nFor `unquote`, with `plus` = true:", unquote, 14);
}

/// Written here again, so that a change of the text alone cannot change what is right.
#[test]
fn examples_that_do_not_come_from_the_text() {
    for (name, value, expected) in [
        ("unescape", &b"%253Cb%253E"[..], &b"<b>"[..]),
        ("unescape", b"%25253C", b"%3c"),
        ("unescape", b"A&nbsp;B", b"ab"),
        ("unescape", b"A%C2%A0B", b"a b"),
        ("unescape", b"%u003c", b"%u003c"),
        ("filter_utf7", b"+ADwAPgA8-", b"<><"),
        ("filter_utf7", b"++ADw-", b"++ADw-"),
        ("fix_invalid_hex", b"%zz", b"%53"),
        ("fix_broken_utf8", b"a%2%fb%2%e", b"a%2fb%2e"),
        // Longer forms than needed, and bytes that begin nothing or have no end.
        ("filter_unicode", b"\xf0\x80\x80\xbca", b"<a"),
        ("filter_unicode", b"\xf8\x80\x80\x80\xbca", b"<a"),
        ("filter_unicode", b"\xfc\x80\x80\x80\x80\xbca", b"<a"),
        ("filter_unicode", b"\x80a\xfeb\xe2\x80", b"ab"),
        (
            "trim_spaces",
            b"\r\r \n\n\x0ca\n\r\nb \n \rc",
            b"\r\na\n\rb\n\rc",
        ),
        // The code is 0x2028. It becomes LF, which a chunk must not have.
        ("filter_utf7", b"+ICg-", b"+ICg-"),
    ] {
        let found = run(step(name), value);
        assert_eq!(
            found,
            expected,
            "{name} of {}: {}",
            value.escape_ascii(),
            found.escape_ascii()
        );
    }
}

/// `ascii_of`, seen through `unescape_unicode`.
fn ascii_of(code: u32) -> Vec<u8> {
    run(unescape_unicode, format!("\\U{code:08X}").as_bytes())
}

#[test]
fn every_code_that_stands_for_an_ascii_character() {
    let latin = block("| anything else | nothing |").concat().into_bytes();
    assert_eq!(latin.len(), 192);
    let expected = |code: u32| -> Option<u8> {
        match code {
            0..=0x7F => u8::try_from(code).ok(),
            0xFF01..=0xFF5E => u8::try_from(code - 0xFF01 + 0x21).ok(),
            0x2028 | 0x2029 => Some(b'\n'),
            0x2215 => Some(b'/'),
            0x2216 | 0xEFC8 | 0xF025 => Some(b'\\'),
            0xD7 | 0xF7 => None,
            0xC0..=0x17F => Some(latin[usize::try_from(code).unwrap() - 0xC0]),
            _ => None,
        }
    };
    let far = [0x1_0041, 0x1_FF1C, 0x8000_0041, u32::MAX];
    for code in (0..=0xFFFF).chain(far) {
        let expected: Vec<u8> = expected(code).into_iter().collect();
        assert_eq!(ascii_of(code), expected, "{code:#x}");
        // As UTF-8. The other step uses the same table.
        if let Some(character) = char::from_u32(code) {
            let text = character.to_string();
            assert_eq!(run(filter_unicode, text.as_bytes()), expected, "{code:#x}");
        }
    }
}

#[test]
fn binary_text_has_enough_other_bytes() {
    let value = |length: usize, others: usize, other: u8| {
        let mut value = vec![b'a'; length];
        value[..others].fill(other);
        value
    };
    for (length, others, other, expected) in [
        (26, 8, 0xE4, false),
        (26, 9, 0xE4, true),
        (25, 25, 0xE4, false),
        (32, 10, 0, true),
        (32, 9, 0, false),
        (32, 32, 0x7F, true),
        (32, 32, 0x1F, true),
        (32, 32, 0x7E, false),
        (32, 32, b' ', false),
        (32, 32, b'\t', false),
        (32, 32, b'\n', false),
        (32, 32, b'\r', false),
        (32, 32, 0x0B, true),
        (0, 0, 0, false),
    ] {
        let found = is_binary_text(&value(length, others, other));
        assert_eq!(found, expected, "{others} of {length} are {other:#x}");
    }
}

#[test]
fn the_decoded_value_is_searched_first() {
    let (value, unquoted) = (&b"a%2%f"[..], &b"b%3%e"[..]);
    assert_eq!(find_broken_utf8(value, unquoted), Some(unquoted));
    assert_eq!(find_broken_utf8(value, b"b"), Some(value));
    assert_eq!(find_broken_utf8(b"a", unquoted), Some(unquoted));
    assert_eq!(find_broken_utf8(b"a%2%F", b"%%2%f"), None);
}

#[test]
fn replace_all_goes_from_left_to_right() {
    for (value, from, to, expected) in [
        (&b"aaa"[..], &b"aa"[..], &b"b"[..], &b"ba"[..]),
        (b"aaaa", b"aa", b"a", b"aa"),
        (b"%c0x%c0", b"%c0", b"%c0%", b"%c0%x%c0%"),
        (b"a2fb2f", b"2f", b"/", b"a/b/"),
        (b"abc", b"", b"x", b"abc"),
        (b"abc", b"b", b"", b"ac"),
        (b"ab", b"abc", b"x", b"ab"),
        (b"aab", b"ab", b"x", b"ax"),
        (b"", b"a", b"x", b""),
    ] {
        let mut out = b"old".to_vec();
        replace_all(value, from, to, &mut out);
        assert_eq!(out, expected, "{}", value.escape_ascii());
    }
}

#[test]
fn sub_writes_plain_text() {
    for (pattern, value, with, expected) in [
        ("(a)", &b"bab"[..], &b"$1"[..], &b"b$1b"[..]),
        ("a|aa", b"aaa", b"$$", b"$$$$$$"),
        ("(?-u)[^a]+", b"a\xff\0a", b"\\0", b"a\\0a"),
        ("x", b"abc", b"y", b"abc"),
        ("b", b"abc", b"", b"ac"),
        ("x*", b"ab", b"-", b"-a-b-"),
    ] {
        let mut out = b"old".to_vec();
        sub(&Regex::new(pattern).unwrap(), value, with, &mut out);
        assert_eq!(out, expected, "{pattern}: {}", out.escape_ascii());
    }
}

#[test]
fn the_result_is_ascii_and_never_longer() {
    let mut random = Random(17);
    let (mut value, mut out, mut tmp) = (Vec::new(), Vec::new(), Vec::new());
    let mut shorter = 0;
    for _ in 0..1_000_000 {
        random.value(PARTS, 16, &mut value);
        let mut budget = Budget::new(Limits::default());
        unescape(&value, &mut out, &mut tmp, &mut budget).unwrap();
        assert!(out.is_ascii(), "{}", value.escape_ascii());
        assert!(out.len() <= value.len(), "{}", value.escape_ascii());
        assert!(!out.iter().any(u8::is_ascii_uppercase));
        shorter += usize::from(out.len() < value.len());
        fix_invalid_hex(&value, &mut out);
        assert_eq!(out.len(), value.len(), "{}", value.escape_ascii());
    }
    assert!(shorter > 100_000, "{shorter}");
}

#[test]
fn used_buffers_give_the_same_as_new_ones() {
    let mut random = Random(18);
    let mut value = Vec::new();
    // They keep what the value before left in them.
    let (mut out, mut tmp) = (vec![b'%'; 300], vec![b'\\'; 300]);
    let mut outs = vec![vec![b'+'; 300]; STEPS.len()];
    for _ in 0..50_000 {
        random.value(PARTS, 16, &mut value);
        let mut budget = Budget::new(Limits::default());
        unescape(&value, &mut out, &mut tmp, &mut budget).unwrap();
        assert_eq!(out, unescaped(&value), "{}", value.escape_ascii());
        for ((name, step), out) in STEPS.iter().zip(&mut outs) {
            step(&value, out);
            let mut new = Vec::new();
            step(&value, &mut new);
            assert_eq!(*out, new, "{name} of {}", value.escape_ascii());
        }
    }
}

#[test]
fn unescape_is_its_steps_in_their_order() {
    let order = [
        "fix_nbsp",
        "filter_unicode",
        "filter_utf7",
        "unquote",
        "fix_nbsp",
        "filter_unicode",
        "decode_entities",
        "backslashes",
        "filter_unicode",
        "unquote",
        "unescape_unicode",
        "filter_unicode",
        "trim_spaces",
    ];
    let mut random = Random(19);
    let mut value = Vec::new();
    for _ in 0..50_000 {
        random.value(PARTS, 16, &mut value);
        let steps = order.iter().map(|name| step(name));
        let expected = steps.fold(value.clone(), |value, step| run(step, &value));
        let expected = expected.to_ascii_lowercase();
        assert_eq!(unescaped(&value), expected, "{}", value.escape_ascii());
    }
}

/// `fix_invalid_hex` with the pattern of the text.
fn plain_fix_invalid_hex(pattern: &Regex, value: &[u8]) -> Vec<u8> {
    let fixed = pattern.replace_all(value, |found: &regex::bytes::Captures| {
        let digit = |at: usize| char::from(found[0][at]).to_digit(36).unwrap();
        format!("%{:02x}", ((digit(1) << 4) + digit(2)) & 0xff).into_bytes()
    });
    fixed.into_owned()
}

/// `fix_broken_utf8`, with the position of the marked `%` as in the text.
fn plain_fix_broken_utf8(value: &[u8]) -> Vec<u8> {
    let is_hex = |at: usize| value.get(at).is_some_and(u8::is_ascii_hexdigit);
    let mut last: Option<usize> = None;
    let mut out = Vec::new();
    for (i, byte) in value.iter().enumerate() {
        if *byte == b'%' {
            if last.is_some_and(|last| last + 2 == i) && is_hex(i - 1) && is_hex(i + 1) {
                last = None;
                continue;
            }
            if last.is_none_or(|last| i - last > 1) {
                last = Some(i);
            }
        }
        out.push(*byte);
    }
    out
}

/// The decoded bytes of a chunk and its length with the `-`. Reads the whole chunk each time.
fn plain_utf7_chunk(value: &[u8]) -> Option<(Vec<u8>, usize)> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut acc, mut bits) = (0_u32, 0_u32);
    let mut out = Vec::new();
    for (at, byte) in value.iter().enumerate() {
        if *byte == b'-' {
            return (!out.is_empty()).then_some((out, at + 1));
        }
        let digit = ALPHABET.iter().position(|other| other == byte)?;
        acc = acc << 6 | u32::try_from(digit).unwrap();
        bits += 6;
        if bits < 16 {
            continue;
        }
        let code = (acc >> (bits - 16)) & 0xFFFF;
        let code = match code {
            0xFF01..=0xFF5E => code - 0xFF01 + 0x21,
            0x2028 | 0x2029 => 0x0A,
            0x2215 => 0x2F,
            0x2216 | 0xEFC8 | 0xF025 => 0x5C,
            _ => code,
        };
        if code != 0 && !(0x20..=0x7E).contains(&code) {
            return None;
        }
        out.push(u8::try_from(code).unwrap());
        bits -= 16;
        acc &= 1_u32.wrapping_sub(1 << bits);
    }
    None
}

fn plain_filter_utf7(mut value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some((&byte, rest)) = value.split_first() {
        value = rest;
        if byte != b'+' {
            out.push(byte);
        } else if let Some(rest) = rest.strip_prefix(b"-") {
            out.push(b'+');
            value = rest;
        } else if let Some((decoded, length)) = plain_utf7_chunk(rest) {
            out.extend(decoded);
            value = &rest[length..];
        } else {
            out.push(b'+');
            if let Some((next, rest)) = rest.split_first() {
                out.push(*next);
                value = rest;
            }
        }
    }
    out
}

#[test]
fn each_step_agrees_with_a_plain_version() {
    let invalid = r"(?-u)%([g-zG-Z][0-9a-zA-Z]|[0-9a-zA-Z][g-zG-Z])";
    let invalid = Regex::new(invalid).unwrap();
    let broken = Regex::new(r"(?-u)(?:^|[^%])(%[0-9a-f]%[0-9a-f])").unwrap();
    let percent = Regex::new(r"(?-u)%[A-Fa-f0-9]{2}").unwrap();
    let parts: &[&[u8]] = &[
        b"%", b"%", b"%", b"%", b"0", b"9", b"a", b"f", b"g", b"z", b"A", b"F", b"G", b"Z", b"-",
        b"\n", b"\xe4", b"@", b"[", b"`", b"{", b"%4a", b"%E9", b"%2%f", b"%B%0",
    ];
    let mut random = Random(20);
    let (mut value, mut unquoted) = (Vec::new(), Vec::new());
    let mut counts = [0; 4];
    for _ in 0..1_000_000 {
        random.value(parts, 9, &mut value);
        random.value(parts, 9, &mut unquoted);
        let text = value.escape_ascii();

        let expected = invalid.is_match(&value);
        assert_eq!(contains_invalid_hex(&value), expected, "{text}");
        counts[0] += usize::from(expected);
        let expected = plain_fix_invalid_hex(&invalid, &value);
        assert_eq!(run(fix_invalid_hex, &value), expected, "{text}");

        let expected = percent.find_iter(&value).count() >= 2;
        assert_eq!(has_percent_encoding(&value), expected, "{text}");
        counts[1] += usize::from(expected);

        let both = [&unquoted[..], &value[..]];
        let expected = both.into_iter().find(|text| broken.is_match(text));
        assert_eq!(find_broken_utf8(&value, &unquoted), expected, "{text}");
        counts[2] += usize::from(expected.is_some());

        let expected = plain_fix_broken_utf8(&value);
        assert_eq!(run(fix_broken_utf8, &value), expected, "{text}");
        counts[3] += usize::from(expected.len() < value.len());
    }
    assert!(counts.iter().all(|count| *count > 5_000), "{counts:?}");
}

#[test]
fn filter_utf7_agrees_with_a_plain_version() {
    // Many of them give codes that are allowed, so long chunks occur too.
    let parts: &[&[u8]] = &[
        b"+",
        b"+",
        b"A",
        b"AAAAAAAA",
        b"ADw",
        b"APgA8AD4",
        b"AGE",
        b"/xz/",
        b"/xw",
        b"-",
        b"D",
        b"w",
        b"g",
        b"IBg",
        b"IhY",
        b"78g",
        b" ",
    ];
    let few: &[&[u8]] = &[b"+", b"A", b"A", b"A", b"A", b"A", b"A", b"D", b"E", b"8"];
    let mut random = Random(21);
    let mut value = Vec::new();
    let mut decoded = 0;
    for number in 0..1_000_000 {
        if number % 2 == 0 {
            random.value(parts, 12, &mut value);
        } else {
            random.value(few, 40, &mut value);
            value.push(b'-');
        }
        let expected = plain_filter_utf7(&value);
        let found = run(filter_utf7, &value);
        assert_eq!(found, expected, "{}", value.escape_ascii());
        decoded += usize::from(found != value);
    }
    assert!(decoded > 100_000, "{decoded}");
}

#[test]
fn a_call_counts_the_length_once() {
    let value = b"a%2541+ADw-&lt;\\x41";
    let length = u64::try_from(value.len()).unwrap();
    // Nothing goes to `input` or `output`: their limits allow nothing.
    let limits = |work_bytes| Limits {
        body_bytes: 0,
        output_bytes: 0,
        ratio: 0,
        work_bytes,
        ..Limits::default()
    };
    let (mut out, mut tmp) = (b"old".to_vec(), b"old".to_vec());

    let mut budget = Budget::new(limits(length));
    assert_eq!(unescape(value, &mut out, &mut tmp, &mut budget), Ok(()));
    assert_eq!(out, b"aa<<a");
    assert_eq!(unescape(b"", &mut out, &mut tmp, &mut budget), Ok(()));
    assert_eq!(out, b"");
    assert_eq!(budget.input(0), Ok(()));
    assert_eq!(budget.output(0), Ok(()));
    // All of the work is used.
    assert_eq!(budget.work(0), Ok(()));
    assert_eq!(budget.work(1), Err(LimitKind::Work));

    let mut budget = Budget::new(limits(length - 1));
    out = b"old".to_vec();
    let result = unescape(value, &mut out, &mut tmp, &mut budget);
    assert_eq!(result, Err(LimitKind::Work));
    assert_eq!(out, b"");
}
