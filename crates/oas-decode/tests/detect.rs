//! The examples and tables of `docs/behaviour/detect.md`, and of `normalise.md` and `skipped.md`
//! for the functions of the module `detect`.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use oas_decode::{Budget, Endian, FileType, LimitKind, Limits, Stats, detect};
use regex::bytes::Regex;

type Param<'a> = Option<Option<(&'a [u8], &'a [u8])>>;

fn entities(value: &[u8]) -> Vec<u8> {
    let mut out = b"old".to_vec();
    detect::decode_entities(value, &mut out);
    out
}

fn unquote(value: &[u8], plus: bool) -> Vec<u8> {
    let mut out = b"old".to_vec();
    detect::unquote(value, plus, &mut out);
    out
}

/// `None` if the statistics do not see UTF-16.
fn utf16(value: &[u8]) -> Option<Vec<u8>> {
    let endian = Stats::of(value).utf16?;
    let mut budget = Budget::new(Limits::default());
    Some(detect::utf16_to_utf8(value, endian, &mut budget).unwrap())
}

fn query_offset(value: &[u8]) -> Option<usize> {
    detect::query_offset(value, &Stats::of(&entities(value)))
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

    /// `start` and up to 11 of `parts`.
    fn value(&mut self, start: &[u8], parts: &[&[u8]], out: &mut Vec<u8>) {
        start.clone_into(out);
        for _ in 0..self.below(12) {
            out.extend_from_slice(parts[self.below(parts.len())]);
        }
    }
}

/// Compares a function with its pattern on a million values. Both answers have to be frequent.
fn same_as_pattern(
    is: fn(&[u8]) -> bool,
    pattern: &str,
    starts: &[&[u8]],
    parts: &[&[u8]],
    at_least: usize,
) {
    let regex = Regex::new(pattern).unwrap();
    let mut random = Random(13);
    let mut value = Vec::new();
    let mut matches = 0;
    for _ in 0..1_000_000 {
        let start = starts[random.below(starts.len())];
        random.value(start, parts, &mut value);
        let expected = regex.is_match(&value);
        assert_eq!(is(&value), expected, "{}", value.escape_ascii());
        matches += usize::from(expected);
    }
    assert!(
        (at_least..=1_000_000 - at_least).contains(&matches),
        "{matches} matches"
    );
}

#[test]
fn json_param_is_its_pattern() {
    let pattern = Regex::new(r#"(?-u)\A[^<>{};,&\?\|=\s]+=[{\[][^;",}\]]*[,:"].+[\s\S]"#).unwrap();
    let parts: &[&[u8]] = &[
        b"a", b"=", b"{", b"[", b"}", b"]", b":", b",", b"\"", b"\n", b";", b" ", b"\xe9", b"\0",
    ];
    let mut random = Random(13);
    let mut value = Vec::new();
    let mut counts = [0; 3];
    for number in 0..1_000_000 {
        let start: &[u8] = [&b""[..], b"a={", b"b=[", b"a="][number % 4];
        random.value(start, parts, &mut value);
        let mut expected: Param = None;
        if pattern.is_match(&value) {
            expected = match value.iter().position(|byte| *byte == b'{') {
                Some(at) if value.len() - at < 8 => None,
                Some(at) => Some(Some((&value[..at - 1], &value[at..]))),
                None => Some(None),
            };
        }
        counts[match expected {
            None => 0,
            Some(None) => 1,
            Some(Some(_)) => 2,
        }] += 1;
        let found = detect::json_param(&value);
        assert_eq!(found, expected, "{}", value.escape_ascii());
    }
    assert!(counts.iter().all(|count| *count > 10_000), "{counts:?}");
}

#[test]
fn is_php_is_its_pattern() {
    same_as_pattern(
        detect::is_php,
        r"(?-u)^(N;)|^([ibdsOoCcRra]:\d+)",
        &[b""],
        &[
            b"N", b";", b":", b"i", b"b", b"d", b"s", b"O", b"o", b"C", b"c", b"R", b"r", b"a",
            b"0", b"9", b"x", b"\n",
        ],
        5_000,
    );
}

#[test]
fn is_confluence_is_its_pattern() {
    same_as_pattern(
        detect::is_confluence,
        r#"(?s-u)\A\{[^"]+:.+\|[^\|]+\}\z"#,
        &[b"", b"{", b"{a:"],
        &[b"{", b"}", b"a", b":", b"|", b"\"", b"\n", b"\xff"],
        5_000,
    );
}

#[test]
fn is_screened_json_is_its_pattern() {
    same_as_pattern(
        detect::is_screened_json,
        r#"(?-u)^"\{\s*\\"\w+\\"\s*:\s*\\"["\w]"#,
        &[b"", b"\"{", b"\"{\\\"a", b"\"{ \\\"a\\\":"],
        &[
            b"\"", b"{", b"\\", b"\\\"", b"a", b"_", b"0", b" ", b"\n", b"\x0b", b":", b"-",
            b"\xe9",
        ],
        5_000,
    );
}

#[test]
fn is_nosql_key_is_its_pattern() {
    let long = [b'w'; 46];
    same_as_pattern(
        detect::is_nosql_key,
        r"(?-u)\w{1,48}\s*[\[\{\(]\s*\$\w{1,48}\s*[\]\}\)]",
        &[b"", b"a[", b"a[$"],
        &[
            b"a", b"_", b"$", b"[", b"{", b"(", b"]", b"}", b")", b" ", b"\t", b"-", &long,
        ],
        5_000,
    );
}

#[test]
fn a_percent_sign_and_only_url_bytes_are_url_encoded() {
    for value in [&b"%41"[..], b"%4"] {
        assert!(detect::is_url_encoded(value), "{}", value.escape_ascii());
    }
    for value in [&b"%4%41"[..], b"a b%41", b"abc", b"%41{"] {
        assert!(!detect::is_url_encoded(value), "{}", value.escape_ascii());
    }
}

#[test]
fn every_byte_outside_an_escape() {
    for byte in 0..=u8::MAX {
        let allowed = byte.is_ascii_alphanumeric() || b"%.-_~!*'();:@&=+$,/?#[]".contains(&byte);
        let value = [b'%', b'4', b'1', byte];
        assert_eq!(detect::is_url_encoded(&value), allowed, "{byte:#x}");
    }
}

#[test]
fn a_query_with_an_entity_uses_the_statistics_of_the_decoded_text() {
    assert_eq!(query_offset(b"/p?a&#61;1"), Some(3));
    let value = b"/p?a&#61;1";
    assert_eq!(detect::query_offset(value, &Stats::of(value)), None);
}

#[test]
fn a_query_is_not_looked_for_after_a_nul() {
    assert_eq!(query_offset(b"/p\0?a=1"), None);
    assert_eq!(query_offset(b"/p?\0a=1"), Some(3));
}

#[test]
fn bytes_that_utf8_does_not_have() {
    for (value, bare, bad) in [
        (&b""[..], false, false),
        (b"a%c0b", true, false),
        (b"%C0", true, false),
        (b"%c1", false, true),
        (b"a%C1%c0", true, true),
        (b"%c", false, false),
        (b"%%c0", true, false),
        (b"c0", false, false),
        (b"\xc0\xc1", false, false),
    ] {
        assert_eq!(
            detect::has_bare_utf8(value),
            bare,
            "{}",
            value.escape_ascii()
        );
        assert_eq!(detect::has_bad_utf8(value), bad, "{}", value.escape_ascii());
    }
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG: &[u8] = b"\xff\xd8\xff";

#[test]
fn file_types_as_in_the_text() {
    let at = |before: usize, start: &[u8], after: usize| {
        [&vec![b'x'; before], start, &vec![b'y'; after]].concat()
    };
    for (value, expected) in [
        (at(0, PNG, 8), Some(FileType::Png)),
        (at(0, PNG, 7), None),
        (at(56, PNG, 20), Some(FileType::Png)),
        (at(57, PNG, 20), None),
        (at(0, b"%PDF-xx\xff\xd8\xff", 20), Some(FileType::Jpeg)),
        (at(20, JPEG, 3), None),
        (at(61, JPEG, 20), Some(FileType::Jpeg)),
        (at(62, JPEG, 20), None),
        (at(0, b"%PDF-", 11), Some(FileType::Pdf)),
        (at(0, b"%PDF-", 10), None),
        (at(59, b"%PDF-", 20), Some(FileType::Pdf)),
        (at(60, b"%PDF-", 20), None),
        // The first type that is found decides, also if too little follows it.
        ([&at(0, b"%PDF-", 20), PNG].concat(), None),
        (Vec::new(), None),
    ] {
        assert_eq!(
            detect::file_type(&value),
            expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn a_pdf_header_is_in_the_first_64_bytes() {
    let at = |before: usize, after: usize| {
        [&vec![b'x'; before], &b"%PDF-"[..], &vec![b'y'; after]].concat()
    };
    for (value, expected) in [
        (at(0, 5), true),
        (at(0, 4), false),
        (at(5, 0), true),
        (at(59, 0), true),
        (at(60, 9), false),
        (b"%PDF 1.4 and more".to_vec(), false),
    ] {
        assert_eq!(
            detect::has_pdf_header(&value),
            expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn wbxml_fields_can_be_read() {
    for (value, expected) in [
        (&b"\x01\x00\x00\x00"[..], true),
        (b"\x03\x01\x6a\x00", true),
        (b"\x00\x01\x6a\x00", false),
        (b"\x04\x01\x6a\x00", false),
        (b"\x03\x01\x6a", false),
        (b"\x03\x01\x01\x00", false),
        (b"\x03\x01\x02\x00", false),
        (b"\x03\x01\x03\x00", true),
        (b"\x03\x01\x0c\x00", true),
        (b"\x03\x01\x0d\x00", false),
        (b"\x03\x01\x11\x00", true),
        // 1000, 1015 and 2026 have two bytes.
        (b"\x03\x01\x87\x68\x00", true),
        (b"\x03\x01\x87\x77\x00", true),
        (b"\x03\x01\x8f\x6a\x00", true),
        (b"\x03\x01\x8f\x6b\x00", false),
        (b"\x03\x01\x6a\x01", false),
        (b"\x03\x01\x6a\x01x", true),
        // Five bytes, and a sixth one.
        (b"\x03\x81\x81\x81\x81\x01\x6a\x00", true),
        (b"\x03\x81\x81\x81\x81\x81\x01\x6a\x00", false),
        // The value wraps: 16 * 2^28 is 0.
        (b"\x03\x01\x90\x80\x80\x80\x00\x00", true),
        (b"", false),
    ] {
        assert_eq!(
            detect::is_wbxml(value),
            expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn every_html_tag_of_the_text() {
    let text = include_str!("../../../docs/behaviour/detect.md");
    let names = text.split("## HTML tags").nth(1).unwrap();
    let names = names.split("```text\n").nth(1).unwrap();
    let names: Vec<_> = names
        .split("```")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    assert!(names.len() > 100, "{}", names.len());
    for name in names {
        for end in ["\t", "\n", "\x0b", "\x0c", "\r", " ", ">", "/"] {
            assert!(detect::starts_with_html_tag(
                (name.to_owned() + end).as_bytes()
            ));
            let upper = name.to_ascii_uppercase() + end + "x";
            assert!(detect::starts_with_html_tag(upper.as_bytes()));
        }
        assert!(!detect::starts_with_html_tag(name.as_bytes()), "{name}");
        let longer = name.to_owned() + "-x>";
        assert!(!detect::starts_with_html_tag(longer.as_bytes()), "{name}");
    }
}

/// Names and values of the table in `normalise.md`, in their order.
fn named_entities() -> Vec<(&'static str, u32)> {
    let text = include_str!("../../../docs/behaviour/normalise.md");
    let table = text.split("## Named entities").nth(1).unwrap();
    let table = table.split("```").nth(1).unwrap();
    let entries = table.trim_start_matches("text").split_whitespace();
    entries
        .map(|entry| {
            let (name, value) = entry.split_once(';').unwrap();
            (name, u32::from_str_radix(value, 16).unwrap())
        })
        .collect()
}

#[test]
fn every_named_entity_of_the_text() {
    let table = named_entities();
    assert_eq!(table.len(), 324);
    for (name, _) in &table {
        // The last one that begins like this decides, also if its name is longer.
        let mut same = table.iter().filter(|(other, _)| other.starts_with(name));
        let expected = char::from_u32(same.next_back().unwrap().1).unwrap();
        let value = format!("a&{name};b");
        assert_eq!(
            entities(value.as_bytes()),
            format!("a{expected}b").as_bytes(),
            "{name}"
        );
    }
    for (name, code) in [
        ("num", 0x2007),
        ("ldquo", 0x201E),
        ("plus", 0xB1),
        ("theta", 0x3D1),
        ("comma", 0x40),
        ("pi", 0x3D6),
        ("not", 0x2209),
        ("sub", 0x2286),
        ("emsp", 0x2005),
        ("sup", 0x2287),
        ("lsquo", 0x201A),
    ] {
        let expected = char::from_u32(code).unwrap().to_string();
        assert_eq!(
            entities(format!("&{name};").as_bytes()),
            expected.as_bytes()
        );
    }
}

#[test]
fn an_entity_can_be_a_surrogate() {
    assert_eq!(entities(b"&#xd800;"), b"\xed\xa0\x80");
}

#[test]
fn plus_stays_without_its_option() {
    assert_eq!(unquote(b"a+%41%+%4+%2b", false), b"a+A%+%4++");
    assert_eq!(unquote(b"a+%41%+%4+%2b", true), b"a A%+%4++");
}

#[test]
fn utf16_in_either_order() {
    let mut budget = Budget::new(Limits::default());
    let mut decode = |value: &[u8], endian| detect::utf16_to_utf8(value, endian, &mut budget);
    // utf16-high-byte
    assert_eq!(
        decode(b"a\0\xe9\0c\0d\0", Endian::Little).unwrap(),
        "aécd".as_bytes()
    );
    assert_eq!(
        decode(b"\0a\0\xe9\x20\xac", Endian::Big).unwrap(),
        "aé€".as_bytes()
    );
    // Only the mark of the same order is left out, and only at the start.
    assert_eq!(
        decode(b"\xfe\xff\0a\xfe\xff", Endian::Big).unwrap(),
        "a\u{feff}".as_bytes()
    );
    assert_eq!(
        decode(b"\xff\xfe\0a", Endian::Big).unwrap(),
        "\u{fffe}a".as_bytes()
    );
    assert_eq!(
        decode(b"\xd8\x3d\xde\x00", Endian::Big).unwrap(),
        b"\xed\xa0\xbd\xed\xb8\x80"
    );
    // A byte that is left over is a unit of its own.
    assert_eq!(decode(b"\0ab", Endian::Big).unwrap(), b"ab");
    assert_eq!(decode(b"", Endian::Big).unwrap(), b"");
}

#[test]
fn utf16_ends_at_the_limits() {
    let value = b"\0a\0\xe9\x20\xac";
    let decode = |limits| detect::utf16_to_utf8(value, Endian::Big, &mut Budget::new(limits));
    let limits = |work_bytes, output_bytes| Limits {
        work_bytes,
        output_bytes,
        ..Limits::default()
    };
    assert!(decode(limits(6, 6)).is_ok());
    assert_eq!(decode(limits(5, 6)), Err(LimitKind::Work));
    assert_eq!(decode(limits(6, 5)), Err(LimitKind::Output));
}

#[test]
fn url_encoded_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"", false),
        (b"abc", false),
        (b"%41", true),
        (b"a b%41", false),
        (b"%4", true),
        (b"%", true),
        (b"%%41", true),
        (b"%4%41", false),
        (b"%zz", false),
        (b"%41\"", false),
        (b"%41{", false),
        (b"-._~!*'();:@&=+$,/?#[]%20", true),
        (b"\xc3%41", false),
        (b"%41%", true),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::is_url_encoded(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn json_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"{", false),
        (b"{}", true),
        (b"[]", true),
        (b"{\"a\":1}", true),
        (b"[1e5]", false),
        (b"[1e5,2]", false),
        (b"[1e10]", true),
        (b"[1e+5]", true),
        (b"[1e", true),
        (b"[1.5]", true),
        (b"[1.]", false),
        (b"[1.", true),
        (b"[-1]", true),
        (b"[-a]", false),
        (b"[-", true),
        (b"[01]", true),
        (b"[true]", true),
        (b"[tru", true),
        (b"[truex]", false),
        (b"[t]", false),
        (b"[nul", true),
        (b"{a:1}", false),
        (b"{\"a\" 1}", false),
        (b"{%22a%22:1}", true),
        (b"{%2", true),
        (b"{%", true),
        (b"[%22a%22]", true),
        (b"[%22a\"]", true),
        (b"[\"a\\\"b\"]", true),
        (b"[\"a\\\\\"b\"]", false),
        (b"{}}", false),
        (b"[]]", false),
        (b"{} {}", true),
        (b"[1 2]", false),
        (b"{\"a\":}", false),
        (b"{\"a\":]", false),
        (b"[\"a\":1]", true),
        (b"[1,]", false),
        (b"[,1]", false),
        (b" {}", false),
        (b"{\"abcdefghijklmnopq !! not json", true),
        (b"[1,2,3,4,5,6,7,8 garbage", true),
        (b"{\"a\":1}x", false),
        (b"{,", false),
        (b"[1][2]", true),
        (b"[1}", false),
        (b"{\x00\"\x00a\x00\"\x00:\x001\x00}\x00", true),
        (b"\x00{", true),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::looks_like_json(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn utf16_as_in_the_text() {
    let examples: &[(&[u8], Option<&[u8]>)] = &[
        (b"a\x00b\x00c\x00", Some(b"abc")),
        (b"\x00a\x00b\x00c", Some(b"abc")),
        (b"\xff\xfea\x00b\x00c\x00", Some(b"abc")),
        (b"\xfe\xff\x00a\x00b\x00c", Some(b"abc")),
        (b"a\x00b\x00c", None),
        (b"a\x00b\x00", None),
        (b"a\x00\xe9\x00c\x00d\x00", Some(b"a\xc3\xa9cd")),
        (b"a\x00\xac c\x00d\x00e\x00", Some(b"a\xe2\x82\xaccde")),
        (b"\xe9\x00a\x00b\x00c\x00", Some(b"\xc3\xa9abc")),
        (b"a\x00b\x00c\x00\x00\x00d\x00", None),
        (b"a\x00b\x00c\x00\x00\x00", Some(b"abc\x00")),
    ];
    for (value, expected) in examples {
        assert_eq!(
            utf16(value).as_deref(),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn json_param_as_in_the_text() {
    let examples: &[(&[u8], Param)] = &[
        (b"a={\"b\":1}", None),
        (b"a={\"b\":1}x", Some(Some((b"a", b"{\"b\":1}x")))),
        (b"a=[1,2,3]", Some(None)),
        (b"a=[{\"b\":1}]", Some(Some((b"a=", b"{\"b\":1}]")))),
        (b"a={b}", None),
        (b"a={b:1}", None),
        (b"a={\"\":1", None),
        (b"a&b={\"x\":1}", None),
        (b"a= {\"b\":1}", None),
        (b"={\"b\":1}", None),
        (b"a={\"b\":\n1}", Some(Some((b"a", b"{\"b\":\n1}")))),
        (b"a={\"b\":1}&c=2", Some(Some((b"a", b"{\"b\":1}&c=2")))),
        (b"a={bcdef:12}", Some(Some((b"a", b"{bcdef:12}")))),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::json_param(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn is_screened_json_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"\"{\\\"a\\\":\\\"b\\\"}\"", true),
        (b"\"{ \\\"a\\\" : \\\"b", true),
        (b"\"{\\\"a\\\":1", false),
        (b"\"{\\\"a\\\":\\\"", false),
        (b"\"{\\\"a-b\\\":\\\"b", false),
        (b"\"{\\\"a\\\":\\\"-", false),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::is_screened_json(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn is_sensor_data_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"{\"sensor_data\":\"x", true),
        (b"{ \"sensor_data\":\"x", false),
        (b"{\"sensor_data\": \"x", false),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::is_sensor_data(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn prefixed_json_as_in_the_text() {
    let examples: &[(&[u8], Option<usize>)] = &[
        (b"1-{\"a\":1}", Some(2)),
        (b"-{ab", Some(1)),
        (b"abc", None),
        (b"-{a", None),
        (b"1234-{", None),
        (b"12-{", None),
        (b"-{}x", Some(1)),
        (b"0123456789012345678901234567--{", None),
        (b"01234567890123456789012345678-{x", Some(30)),
        (b"012345678901234567890123456789-{x", None),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::prefixed_json(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn nosql_keys_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"a[$ne]", true),
        (b"a[ $ne ]", true),
        (b"[$ne]", false),
        (b"a{$ne)", true),
        (b"a[ne]", false),
        (b"a[$]", false),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::is_nosql_key(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn html_tags_as_in_the_text() {
    let examples: &[(&[u8], bool)] = &[
        (b"b>", true),
        (b"B >", true),
        (b"br/", true),
        (b"bx>", false),
        (b"b", false),
        (b"script\t", true),
        (b"html", false),
        (b"article>", true),
        (b"h6>", true),
    ];
    for (value, expected) in examples {
        assert_eq!(
            detect::starts_with_html_tag(value),
            *expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn query_offset_as_in_the_text() {
    let examples: &[(&[u8], Option<usize>)] = &[
        (b"/a/b?c=1", Some(5)),
        (b"/p?a=1&b=2", Some(3)),
        (b"/a/b?u=http://h/x", Some(5)),
        (b"/a=1", None),
        (b"a/b?c=1", None),
        (b"http://h/p?a=1", Some(11)),
        (b"https://u@h:80/p/q?a=1", Some(19)),
        (b"http://h?a=1", None),
        (b"HTTP://h/p?a=1", None),
        (b"/a/b=1?", Some(7)),
        (b"/p?a&#61;1", Some(3)),
        (b"/p?a", None),
    ];
    for (value, expected) in examples {
        assert_eq!(query_offset(value), *expected, "{}", value.escape_ascii());
    }
}

#[test]
fn unquote_as_in_the_text() {
    let examples: &[(&[u8], &[u8])] = &[
        (b"a+b%20c", b"a b c"),
        (b"%%41", b"%A"),
        (b"%4%41", b"%4A"),
        (b"%4+", b"%4+"),
        (b"%+", b"%+"),
        (b"a+b", b"a b"),
        (b"%41", b"A"),
        (b"%4", b"%4"),
        (b"%", b"%"),
        (b"%zz", b"%zz"),
        (b"%%41", b"%A"),
        (b"%4%41", b"%4A"),
        (b"%4g", b"%4g"),
        (b"%00", b"\x00"),
        (b"%u0041", b"%u0041"),
        (b"%c3%A9", b"\xc3\xa9"),
        (b"a%2", b"a%2"),
        (b"%%", b"%%"),
        (b"%2525", b"%25"),
    ];
    for (value, expected) in examples {
        assert_eq!(unquote(value, true), *expected, "{}", value.escape_ascii());
    }
}

#[test]
fn entities_as_in_the_text() {
    let examples: &[(&[u8], &[u8])] = &[
        (b"&num;", b"\xe2\x80\x87"),
        (b"&comma;", b"@"),
        (b"&l&lt;", b"&l&lt;"),
        (b"&&lt;", b"&&lt;"),
        (b"&lt", b"&lo"),
        (b"&#60", b"<"),
        (b"&#65596;", b"<"),
        (b"&#x;", b"&#x;"),
        (b"&#x3cz", b"<z"),
        (b"&#x&lt;", b"&#x<"),
        (b"&amp;lt;", b"&lt;"),
        (b"&lt;", b"<"),
        (b"&LT;", b"<"),
        (b"&Lt;", b"&Lt;"),
        (b"&lt", b"&lo"),
        (b"&lt x", b"&lt x"),
        (b"&ltx;", b"&ltx;"),
        (b"&#60;", b"<"),
        (b"&#60", b"<"),
        (b"&#60x", b"<x"),
        (b"&#x3c;", b"<"),
        (b"&#X3C", b"<"),
        (b"&#x3cg", b"<g"),
        (b"&#;", b"&#;"),
        (b"&#x;", b"&#x;"),
        (b"&#x", b"&#x"),
        (b"&#", b"&#"),
        (b"&#a", b"&#a"),
        (b"&", b"&"),
        (b"&&lt;", b"&&lt;"),
        (b"&a&lt;", b"&a&lt;"),
        (b"&#60&lt;", b"<<"),
        (b"&#x&lt;", b"&#x<"),
        (b"&#&lt;", b"&#<"),
        (b"&jx;", b"&jx;"),
        (b"&1;", b"&1;"),
        (b"&#65601;", b"A"),
        (b"&#x10041;", b"A"),
        (b"&#233;", b"\xc3\xa9"),
        (b"&#8364;", b"\xe2\x82\xac"),
        (b"&#0;", b"\x00"),
        (b"&sub;", b"\xe2\x8a\x86"),
        (b"&not;", b"\xe2\x88\x89"),
        (b"&notin;", b"\xe2\x88\x89"),
        (b"&ApplyFunction;", b"\xe0\xa0\x8d"),
        (b"&nbsp;", b"\xc2\xa0"),
        (b"&amp;lt;", b"&lt;"),
        (b"&unknown;", b"&unknown;"),
        (b"&colon;", b":"),
        (b"&lsqb;", b"["),
        (b"&rsqb;", b"]"),
        (b"&NewLine;", b"\n"),
        (b"&l", b"&l"),
        (b"&Tab;x", b"\tx"),
        (b"&#00000060;", b"<"),
        (b"&;", b"&;"),
        (b"a&b=c", b"a&b=c"),
        (b"&sup1;", b"\xc2\xb9"),
        (b"a&copy", b"a&copy"),
        (b"x&amp", b"x&amp"),
        (b"&am", b"&as"),
        (b"&gt", b"&ge"),
        (b"&quot", b"&quot"),
        (b"&nbsp", b"&nbsp"),
        (b"&lt&gt;", b"&lt&gt;"),
        (b"&ampx", b"&ampx"),
        (b"&g", b"&g"),
        (b"&lt;&gt", b"<&ge"),
        (b"&a", b"&a"),
        (b"&quo", b"&que"),
        (b"&AMP;", b"&AMP;"),
        (b"&#x3c&#x3e", b"<>"),
        (b"&#60;x&lt", b"<x&lo"),
    ];
    for (value, expected) in examples {
        assert_eq!(entities(value), *expected, "{}", value.escape_ascii());
    }
}
