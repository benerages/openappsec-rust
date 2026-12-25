//! Patterns of the model become the text that was checked, and everything unknown is refused.
#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![allow(clippy::single_range_in_vec_init)] // One range is meant, not its numbers.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use oas_engine::signatures::translate::{Function, Pattern, Translated, translate};
use serde_json::Value;

const LIST: &str = "words_regex_list";
/// Says only yes or no.
const TEST: &str = "longtext_re";
/// Removes what it finds.
const RANGE: &str = "comment_ev_pattern";

fn unpacked(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let mut text = String::new();
    GzDecoder::new(File::open(path.join(name)).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text
}

fn model_pattern(name: &str) -> String {
    let model: Value = serde_json::from_str(&unpacked("waap.data.gz")).unwrap();
    model["waap_signatures"][name].as_str().unwrap().to_owned()
}

fn row(list: &str) -> Vec<String> {
    let table = unpacked("patterns.tsv.gz");
    let mut rows = table.lines().map(|row| row.split('\t'));
    let row = rows.find(|row| row.clone().next() == Some(list)).unwrap();
    row.map(str::to_owned).collect()
}

fn single_pattern(list: &str) -> Pattern {
    Pattern::new(list, list, &row(list)[5]).unwrap()
}

/// The regex without `(?-u)(?:` and `)`.
fn inner(pcre2: &str) -> String {
    let translated = translate(TEST, pcre2).unwrap();
    let text = translated.text().unwrap();
    let text = text.strip_prefix("(?-u)(?:").unwrap();
    text.strip_suffix(')').unwrap().to_owned()
}

fn matches(name: &str, pcre2: &str, value: &[u8]) -> bool {
    let pattern = Pattern::new(name, name, pcre2).unwrap();
    pattern.is_match(value)
}

#[test]
fn a_list_pattern_keeps_its_group() {
    let translated = translate(LIST, r"(?P<x>\<sub(?!\w))").unwrap();
    let text = r"(?-u)(?P<x>\x3Csub\b{end-half})";
    assert_eq!(translated, Translated::Whole(text.to_owned()));
}

#[test]
fn every_pattern_translates_to_the_checked_text() {
    let table = unpacked("patterns.tsv.gz");
    let mut functions = Vec::new();
    let mut rows = 0;
    for row in table.lines().skip(1) {
        let row: Vec<_> = row.split('\t').collect();
        let [list, index, _, _, _, pcre2, rust] = row[..] else {
            panic!("{row:?}");
        };
        let translated = translate(list, pcre2);
        let translated = translated.unwrap_or_else(|error| panic!("{list} {index}: {error}"));
        match translated.text() {
            Some(text) => assert_eq!(text, rust, "{list} {index}"),
            None => {
                assert_eq!(rust, "hand-written function", "{list}");
                functions.push(list);
            }
        }
        rows += 1;
    }
    assert_eq!(rows, 2005);
    let expected = [
        "headers_re.accept",
        "headers_re.accept-charset",
        "headers_re.accept-encoding",
        "headers_re.accept-language",
        "format_types_regex_list.administration_config",
        "format_types_regex_list.html_input",
        "html_regex",
        "evasion_hex_regex",
    ];
    assert_eq!(functions, expected);
}

#[test]
fn the_name_of_a_client_has_its_own_text() {
    let name = "user_agent_prefix_re";
    let translated = translate(name, &model_pattern(name)).unwrap();
    let text = r"(?-u)\Apip/\d+\.\d+\.\d+\s*";
    assert_eq!(translated.text(), Some(text));
}

#[test]
fn the_two_filters_match_the_whole_text() {
    let binary = model_pattern("binary_data_kw_filter");
    let translated = translate("binary_data_kw_filter", &binary).unwrap();
    let text = format!(r"(?s-u)\A(?:{binary})\z");
    assert_eq!(translated.text(), Some(text.as_str()));
    for (value, expected) in [
        (&b"encoded_\n%"[..], true),
        (b"sqli_fast_reg_0", true),
        (b"sqli_fast_reg_0\n", false),
        (b"an encoded", false),
    ] {
        assert_eq!(matches("binary_data_kw_filter", &binary, value), expected);
    }

    let wbxml = model_pattern("wbxml_data_kw_filter");
    let translated = translate("wbxml_data_kw_filter", &wbxml).unwrap();
    let text = format!(r"(?-u)\A(?:{})\z", wbxml.replace(r"\'", r"\z"));
    assert_eq!(translated.text(), Some(text.as_str()));
    for (value, expected) in [
        (&b" and\n"[..], true),
        (b"", true),
        (b"'", false),
        (b"and or", false),
    ] {
        assert_eq!(matches("wbxml_data_kw_filter", &wbxml, value), expected);
    }
}

#[test]
fn a_confluence_macro_is_the_whole_text() {
    let pcre2 = r#"{[^"]+:(?>.+\|)+.+}"#;
    let translated = translate("confluence_macro", pcre2).unwrap();
    let text = r#"(?s-u)\A\{[^"]+:.+\|[^\|]+\}\z"#;
    assert_eq!(translated.text(), Some(text));
    assert!(matches("confluence_macro", pcre2, b"{a:b=1|\nc=2}"));
    assert!(!matches("confluence_macro", pcre2, b"{a:b=1|c=2} "));
}

#[test]
fn literals_and_escapes_become_bytes() {
    for (pcre2, expected) in [
        ("a_1", "a_1"),
        ("-% \n", r"\x2D\x25\x20\x0A"),
        (r"\<\_\\\.", r"\x3C_\x5C\x2E"),
        (r"\w\W\d\D\s\S\r\n\t\x0a", r"\w\W\d\D\s\S\r\n\t\x0a"),
        (r"\bx\B", r"\bx\B"),
        ("^.", r"\A[^\n]"),
        ("]}", r"\x5D\x7D"),
        (r"(?<!\w)a(?!\w)", r"\b{start-half}a\b{end-half}"),
        (r"(?>\b)a(?>.|[\r\n])*", r"\ba(?s:.)*"),
        ("(a|(?:b)|)c", "(a|(?:b)|)c"),
        ("a$|b", r"a(?:\n?\z)|b"),
    ] {
        assert_eq!(inner(pcre2), expected, "{pcre2:?}");
    }
}

#[test]
fn only_a_quantifier_keeps_its_braces() {
    for (pcre2, expected) in [
        ("a{2}b{2,}c{2,3}?", "a{2}b{2,}c{2,3}?"),
        ("a*b+c?d*?e+?f??", "a*b+c?d*?e+?f??"),
        ("a{b}", r"a\x7Bb\x7D"),
        ("{a", r"\x7Ba"),
        ("a{1,", r"a\x7B1\x2C"),
        // Possessive. At the end it gives the same answer as the usual quantifier.
        ("a{4,}+", "a{4,}+"),
    ] {
        assert_eq!(inner(pcre2), expected, "{pcre2:?}");
    }
}

#[test]
fn members_of_a_class_become_bytes() {
    for (pcre2, expected) in [
        ("[a-z_/]", r"[a-z_\x2F]"),
        ("[^a]", "[^a]"),
        (r"[\x00-\x08+-/]", r"[\x00-\x08\x2B-\x2F]"),
        (r"[\w-.]", r"[\w\x2D\x2E]"),
        ("[a-]", r"[a\x2D]"),
        ("[-a]", r"[\x2Da]"),
        ("[a-c-e]", r"[a-c\x2De]"),
        ("[a^[&&~~]", r"[a\x5E\x5B\x26\x26\x7E\x7E]"),
        (r"[\]\-.$]", r"[\x5D\x2D\x2E\x24]"),
    ] {
        assert_eq!(inner(pcre2), expected, "{pcre2:?}");
    }
}

#[test]
fn everything_else_is_an_error() {
    for pcre2 in [
        "a(?=b)",
        "(?<=a)b",
        "(?!a)",
        "(?>a)",
        "(?i)a",
        "(?P<a>b)",
        "(?",
        "(*UTF)a",
        r"(a)\1",
        r"\Aa",
        r"\za",
        r"\Qa",
        r"\h",
        r"\x4",
        r"\x{41}",
        r"a\",
        "a)",
        "(a",
        "[a",
        "[]a]",
        "[^]a]",
        "[]",
        "[[:alpha:]]",
        r"[\b]",
        r"[\x4]",
        r"[a\",
        r"[a-\w]",
        "[a-",
        "*a",
        "(+a)",
        "a|?",
        "^*",
        "a**",
        "a+?+",
        "a*+a",
        "(a++)",
        "a{,3}",
        "a{ 1, 3 }",
        "a{1 }",
        "é",
        "[é]",
    ] {
        let result = translate(TEST, pcre2);
        assert!(result.is_err(), "{pcre2:?}: {result:?}");
    }
}

#[test]
fn a_possessive_quantifier_has_no_ranges() {
    for pcre2 in ["a{2}+", "a?+", "a++"] {
        assert!(translate(TEST, pcre2).is_ok(), "{pcre2}");
        assert!(translate(RANGE, pcre2).is_err(), "{pcre2}");
    }
}

#[test]
fn nothing_follows_the_end() {
    for pcre2 in ["a$", "(a$)", "(a$|b)|c", "((a|b$)|c)"] {
        assert!(translate(TEST, pcre2).is_ok(), "{pcre2}");
    }
    for pcre2 in [
        r"a$\n",
        r"a$\b",
        "a$b",
        "a$$",
        "a$?",
        r"(a$)\n",
        r"(a$|b)\n",
        r"((a|b$)|c)\n",
        "(a$)*",
    ] {
        assert!(translate(TEST, pcre2).is_err(), "{pcre2}");
    }
}

#[test]
fn an_error_names_the_construct() {
    let error = translate(LIST, "(?P<new_one>a(?=b))").unwrap_err();
    assert!(error.contains("(?="), "{error}");
}

#[test]
fn the_end_of_a_list_pattern_stands_after_the_group() {
    let translated = translate(LIST, "(?P<x>a(b(c$)))").unwrap();
    let text = r"(?-u)((?P<x>a(b(c))))(?:\n?\z)";
    assert_eq!(translated, Translated::Named(text.to_owned()));
}

#[test]
fn an_end_at_another_place_is_an_error() {
    for (list, pcre2) in [
        (LIST, "(?P<x>a$b)"),
        (LIST, "(?P<x>a|b$)"),
        (LIST, "(?P<x>a(b|c$))"),
        (LIST, "(?P<x>(a$)+)"),
        (RANGE, "a$"),
    ] {
        assert!(translate(list, pcre2).is_err(), "{list} {pcre2}");
    }
}

#[test]
fn one_named_group_is_around_a_list_pattern() {
    for pcre2 in [
        "",
        "a",
        "(a)",
        "(?P<x>a)b",
        "(?P<x>a)(?P<y>b)",
        "(?P<x>a(?P<y>b))",
        "(?P<x>a",
        "(?P<>a)",
        "(?P<1>a)",
        "(?P<x-y>a)",
        "(?P<x",
    ] {
        assert!(translate(LIST, pcre2).is_err(), "{pcre2}");
    }
}

#[test]
fn a_changed_pattern_loses_its_translation_by_hand() {
    let table = unpacked("patterns.tsv.gz");
    let mut changed = 0;
    for row in table.lines().skip(1) {
        let row: Vec<_> = row.split('\t').collect();
        let by_hand = [
            "(?>.{",
            "(?=",
            r"(\4)",
            "(?<=",
            "(?>div",
            "(?>body",
            "(?<!(?<!0x",
        ];
        if by_hand.iter().any(|part| row[5].contains(part)) {
            // The rest of the pattern stays, so only the key of the translation is missing.
            let start = row[5].find('>').filter(|_| !row[1].is_empty());
            let (before, after) = row[5].split_at(start.map_or(0, |place| place + 1));
            let new = format!("{before}x{after}");
            assert!(translate(row[0], &new).is_err(), "{new}");
            changed += 1;
        }
    }
    // 5 delimiters, 10 wildcards and 5 others.
    assert_eq!(changed, 20);
}

#[test]
fn ranges_are_those_of_the_group() {
    let whole = Pattern::new(LIST, "x", "(?P<x>ab?)").unwrap();
    assert_eq!(whole.ranges(b"ab a ab", 2), Some(vec![0..2, 3..4]));
    let named = Pattern::new(LIST, "x", "(?P<x>b+$)").unwrap();
    assert_eq!(named.ranges(b"b abb\n", 5), Some(vec![3..5]));
    assert_eq!(named.ranges(b"b ", 5), Some(Vec::new()));
    let empty = Pattern::new(RANGE, "x", "a*").unwrap();
    assert_eq!(empty.ranges(b"aab", 5), Some(vec![0..2, 2..2]));
}

#[test]
fn a_function_knows_no_ranges() {
    let accept = Pattern::new("headers_re.accept", "accept", &accept()).unwrap();
    assert_eq!(accept.ranges(b"a", 5), None);
}

fn accept() -> String {
    let model: Value = serde_json::from_str(&unpacked("waap.data.gz")).unwrap();
    let pattern = &model["waap_signatures"]["headers_re"]["accept"];
    pattern.as_str().unwrap().to_owned()
}

#[test]
fn accept_headers_are_read_from_left_to_right() {
    for (value, expected) in [
        ("*/*", true),
        ("text/html, a/b;q=0.8,*/*;q=.5", true),
        ("a\n", true),
        ("a;b\n\n", true),
        ("gzip, deflate, br", true),
        ("a b c d", true),
        ("a=1", true),
        (";a", true),
        ("a=12=c", false),
        ("", false),
        ("\n", false),
        (",", false),
        ("a,", false),
        ("a;;b", false),
        ("a//b", false),
        ("a=", false),
        ("1.", false),
        ("a'", false),
        ("/a", false),
    ] {
        assert_eq!(
            Function::Accept.is_match(value.as_bytes()),
            expected,
            "{value:?}"
        );
    }
}

#[test]
fn a_hex_number_needs_the_right_neighbours() {
    for (value, expected) in [
        ("0x2f.", true),
        (".0x2f", true),
        ("0x2f", false),
        (" 0x2f ", false),
        ("0x2F.", false),
        ("0x2", false),
        // Two hex digits before it need a prefix of their own.
        ("ab0x2f", false),
        ("ab0x2f.", false),
        ("0xab0x2f", true),
        ("%uab0x2f", true),
        ("%ab0x2f", true),
        ("uab0x2f", false),
        ("b0x2f", true),
        ("0x2f 0x2fa", true),
    ] {
        assert_eq!(
            Function::EvasionHex.is_match(value.as_bytes()),
            expected,
            "{value:?}"
        );
    }
}

const HTML_INPUT: &str = "format_types_regex_list.html_input";
const HTML_REGEX: &str = "html_regex";

#[test]
fn two_tags_are_at_most_400_bytes_apart() {
    for (list, tag) in [(HTML_INPUT, "<a>"), (HTML_REGEX, "<body>")] {
        let pattern = single_pattern(list);
        for (gap, expected) in [(0, true), (400, true), (401, false)] {
            let value = format!("{tag}{}{tag}", "\n".repeat(gap));
            assert_eq!(pattern.is_match(value.as_bytes()), expected, "{gap}");
            // The last ">" on the line of the tag counts.
            let value = format!("{tag}{}>{}{tag}", "x".repeat(500), "x".repeat(gap));
            assert_eq!(pattern.is_match(value.as_bytes()), expected, "{gap}");
        }
    }
    for (value, input, regex) in [
        ("<a><a", false, false),
        ("<a\n><a>", false, false),
        ("<a><a\n>", false, false),
        ("<a <a>", false, false),
        ("<a <a><a>", true, false),
        ("</a></h6 x>", true, false),
        ("<h7><h7>", false, false),
        ("<ab><ab>", false, false),
        ("<A><A>", false, false),
        ("<body><head x>", true, true),
        ("</body></head>", true, false),
        ("<html", false, true),
        ("<htmlx", false, true),
    ] {
        let value_bytes = value.as_bytes();
        assert_eq!(
            single_pattern(HTML_INPUT).is_match(value_bytes),
            input,
            "{value}"
        );
        assert_eq!(
            single_pattern(HTML_REGEX).is_match(value_bytes),
            regex,
            "{value}"
        );
    }
}

/// The functions give the answers of the patterns with a gap that a regex can count.
#[test]
fn the_functions_for_tags_agree_with_a_regex() {
    let input = r"(?-u)(?:</?(?:div|li|ul|tr|th|p|table|body|html|title|h[1-6]|input|img|head|label|button|br|hr|a)\b[^\n]*?>(?s:.){0,400}?){2}";
    let regex = r"(?-u)(?:<(?:body|head)\b[^\n]*>(?s:.){0,400}){2}|<html";
    let parts = [
        "<", "</", ">", "\n", " ", "x", "/", "_", "a", "h1", "h7", "p", "ul", "br", "hr", "table",
        "body", "head", "html", "div", "<a", "</p", "<body", "<head", "<body>", "<head>", "<a>",
    ];
    // Around the longest gap.
    let gaps: Vec<_> = (394..=404)
        .map(|length| "x\n>".repeat(200)[..length].to_owned())
        .collect();
    let mut state = 1_u64;
    let mut random = |most: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % most as u64).unwrap()
    };
    let values: Vec<_> = (0..100_000)
        .map(|_| {
            let mut value = String::new();
            for _ in 0..random(12) {
                if random(12) == 0 {
                    let gap = &gaps[random(gaps.len())];
                    let without = ["", ">", "\n", ">\n"][random(4)];
                    value.extend(
                        gap.chars()
                            .map(|char| if without.contains(char) { 'x' } else { char }),
                    );
                } else {
                    value.push_str(parts[random(parts.len())]);
                }
            }
            value
        })
        .collect();
    for (list, regex) in [(HTML_INPUT, input), (HTML_REGEX, regex)] {
        let regex = regex::bytes::Regex::new(regex).unwrap();
        let pattern = single_pattern(list);
        let mut found = 0;
        for value in &values {
            let expected = regex.is_match(value.as_bytes());
            assert_eq!(
                pattern.is_match(value.as_bytes()),
                expected,
                "{list}: {value:?}"
            );
            found += usize::from(expected);
        }
        assert!((1000..99_000).contains(&found), "{list}: {found}");
    }
}

const ADMINISTRATION_CONFIG: &str = "format_types_regex_list.administration_config";

#[test]
fn six_words_are_at_most_100_bytes_apart() {
    let pattern = single_pattern(ADMINISTRATION_CONFIG);
    for (gap, expected) in [(1, true), (100, true), (101, false)] {
        for word in ["$a", ".sh", "dir"] {
            let value = [word; 6].join(&"-".repeat(gap));
            assert_eq!(pattern.is_match(value.as_bytes()), expected, "{word} {gap}");
        }
    }
    // Five words, and what can be the sixth.
    let five = "error server boot local code";
    for (last, expected) in [
        (" conf", true),
        ("conf", false),
        (" conf_", false),
        (" conf\u{e9}", true),
        ("\nconf", false),
        (" Conf", false),
        ("-.exe", true),
        (".exe", false),
        ("-.exe1", false),
        (" $_1", true),
        ("$_1", false),
        (" $", false),
        (" >> ", false),
        ("- >> ", true),
        ("- >> a", false),
        ("- >>", false),
        (" 1.22.333.4", true),
        (" 1.22.333.4.", true),
        (" 1.22.333.4444", false),
        (" 1.22.3333.4", false),
        (" 1.22.333.a", false),
        (" 1.22.333", false),
    ] {
        let value = format!("{five}{last}");
        assert_eq!(pattern.is_match(value.as_bytes()), expected, "{value:?}");
    }
    for (value, expected) in [
        // Words can overlap. A chain takes only those that do not.
        (" >> ".repeat(6), true),
        (" >>".repeat(11) + " ", true),
        (" >>".repeat(10) + " ", false),
        ("1.".repeat(23) + "1", true),
        ("1.".repeat(22) + "1", false),
        ("$error ".repeat(6), true),
        ("$error ".repeat(5), false),
    ] {
        assert_eq!(pattern.is_match(value.as_bytes()), expected, "{value:?}");
    }
}

/// The function gives the answers of the translated pattern.
#[test]
fn the_function_for_six_words_agrees_with_a_regex() {
    let regex = r"(?-u)(?:\b{start-half}(?:error|server|boot|local|code|conf|admin|enable|disable|log|echo|py|ls|dir|cat|\.(?:exe|sh|bin)|\$\w+| >> |(?:\d{1,3}\.){3}\d{1,3})\b{end-half}[^\n]{0,100}?){6}";
    let regex = regex::bytes::Regex::new(regex).unwrap();
    let pattern = single_pattern(ADMINISTRATION_CONFIG);
    let words = [
        "error",
        "server",
        "boot",
        "local",
        "code",
        "conf",
        "admin",
        "enable",
        "disable",
        "log",
        "echo",
        "py",
        "ls",
        "dir",
        "cat",
        ".exe",
        ".sh",
        ".bin",
        "$a",
        "$_9",
        "$log",
        " >> ",
        "1.2.3.4",
        "11.222.33.4",
        "1.1.1.1.1",
        "1.",
        "$1.1.1.1",
        ">> ",
        "$",
    ];
    let others = [
        "\n", "a", "_", "1", "1111", ".", " ", "-", "/", "\u{e9}", "",
    ];
    let mut state = 1_u64;
    let mut random = |most: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % most as u64).unwrap()
    };
    let mut found = 0;
    for _ in 0..100_000 {
        let mut value = String::new();
        for _ in 0..random(12) {
            value.push_str(words[random(words.len())]);
            match random(12) {
                0 => value.push_str(others[random(others.len())]),
                // Around the longest gap.
                1 => value.push_str(&"-".repeat(97 + random(6))),
                2 | 3 => {}
                _ => value.push_str(["-", " ", "."][random(3)]),
            }
        }
        let expected = regex.is_match(value.as_bytes());
        assert_eq!(pattern.is_match(value.as_bytes()), expected, "{value:?}");
        found += usize::from(expected);
    }
    assert!((1000..99_000).contains(&found), "{found}");
}

/// The middle of some runs. Other programs take time too, and the states of the runs before stay.
fn time(pattern: &Pattern, value: &[u8]) -> Duration {
    let runs = (0..9).map(|_| {
        let start = Instant::now();
        assert!(!pattern.is_match(value));
        start.elapsed()
    });
    let mut runs: Vec<_> = runs.collect();
    runs.sort_unstable();
    runs[4]
}

#[test]
fn many_ends_of_a_tag_take_little_time() {
    for (list, tag) in [(HTML_INPUT, "<a>"), (HTML_REGEX, "<body>")] {
        let value = format!("{tag}{}", ">".repeat(1 << 20));
        let time = time(&single_pattern(list), value.as_bytes());
        assert!(time < Duration::from_secs(1), "{list}: {time:?}");
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "only a release build has the speed")]
fn the_types_of_a_sample_have_room_for_their_states() {
    let mut value = b" code conf.shserver code ".to_vec();
    value.extend(b". ".repeat(1 << 19));
    let pattern = single_pattern("format_types_regex_list.administration_config");
    let time = time(&pattern, &value);
    assert!(time < Duration::from_millis(50), "{time:?}");
}
