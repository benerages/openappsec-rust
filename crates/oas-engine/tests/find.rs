//! The search for patterns and what a match adds to the findings.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Budget, LimitKind, Limits, Outcome};
use oas_engine::signatures::translate::Pattern;
use oas_engine::{Findings, Gate, List, Match, MatchSink, PatternId, Signatures, find, record};
use serde_json::Value;

static MODEL: LazyLock<Value> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut text = String::new();
    let file = File::open(path).unwrap();
    GzDecoder::new(file).read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
});

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| Signatures::from_json(&MODEL).unwrap());

fn budget(work_bytes: u64) -> Budget {
    Budget::new(Limits {
        work_bytes,
        ..Limits::default()
    })
}

/// Fixed pseudo-random numbers.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let n = u64::try_from(n).unwrap();
        usize::try_from((x ^ (x >> 31)).checked_rem(n).unwrap()).unwrap()
    }

    /// Words of the model in any case and other bytes.
    fn value(&mut self) -> Vec<u8> {
        let keys = MODEL["waap_signatures"]["precondition_keys"]
            .as_array()
            .unwrap();
        let mut value = Vec::new();
        for _ in 0..self.below(12) {
            match self.below(6) {
                0 => value.push(u8::try_from(self.below(256)).unwrap()),
                1 => value.push(b" =;(<a_"[self.below(7)]),
                2 => value.extend(
                    keys[self.below(keys.len())]
                        .as_str()
                        .unwrap()
                        .to_ascii_uppercase()
                        .bytes(),
                ),
                3 if !value.is_empty() => value.extend_from_within(self.below(value.len())..),
                _ => value.extend(keys[self.below(keys.len())].as_str().unwrap().bytes()),
            }
            value.truncate(400);
        }
        value
    }
}

type Found = (PatternId, String, Vec<u8>);

#[derive(Default)]
struct Matches(Vec<Found>);

impl MatchSink for Matches {
    fn matched(&mut self, m: &Match<'_>) {
        self.0.push((m.id, m.name.to_owned(), m.value.to_vec()));
    }
}

const REQUEST: [List; 3] = [List::Specific, List::Words, List::Pattern];
const RESPONSE: [List; 2] = [List::ResponseWords, List::ResponsePattern];

fn list_name(list: List) -> &'static str {
    match list {
        List::Specific => "specific_acuracy_keywords_regex_list",
        List::Words => "words_regex_list",
        List::Pattern => "pattern_regex_list",
        List::ResponseWords => "resp_body_words_regex_list",
        List::ResponsePattern => "resp_body_pattern_regex_list",
    }
}

fn search(list: List, gate: Option<&Gate>, value: &[u8]) -> Vec<Found> {
    let mut matches = Matches::default();
    let mut budget = budget(1 << 20);
    let outcome = find(&SIGNATURES, list, gate, value, &mut budget, &mut matches);
    assert_eq!(outcome, Outcome::Complete);
    matches.0
}

fn gated(gate: &mut Gate, list: List, value: &[u8]) -> Vec<Found> {
    gate.fill(&SIGNATURES, value, &mut budget(1 << 20)).unwrap();
    search(list, Some(gate), value)
}

fn named(found: &[Found], name: &str) -> Vec<Vec<u8>> {
    let found = found.iter().filter(|(_, other, _)| other == name);
    found.map(|(_, _, value)| value.clone()).collect()
}

/// Every pattern of a list on its own.
fn plain(patterns: &[Pattern], list: List, value: &[u8]) -> Vec<(PatternId, Vec<u8>)> {
    let mut found = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        let id = PatternId {
            list,
            index: u16::try_from(index).unwrap(),
        };
        let ranges = pattern.ranges(value, 5).unwrap();
        found.extend(ranges.into_iter().map(|range| (id, value[range].to_vec())));
    }
    found
}

fn patterns(list: List) -> Vec<Pattern> {
    let list = list_name(list);
    let texts = MODEL["waap_signatures"][list].as_array().unwrap();
    let patterns = texts
        .iter()
        .map(|text| Pattern::new(list, "", text.as_str().unwrap()).unwrap());
    patterns.collect()
}

#[test]
fn a_literal_matches_in_any_case_and_reports_the_lower_case_word() {
    let mut gate = Gate::default();
    let found = gated(&mut gate, List::Words, b"/BACKUP");
    assert_eq!(named(&found, "vuln_os_dirs_4"), [b"/backup"]);
    // There is one match, however often the word is there.
    let found = gated(&mut gate, List::Words, b"/backup /Backup /BACKUP");
    assert_eq!(named(&found, "vuln_os_dirs_4"), [b"/backup"]);
    let found = gated(&mut gate, List::Words, b"/backups");
    assert!(named(&found, "vuln_os_dirs_4").is_empty());
}

#[test]
fn a_literal_needs_its_word_also_without_a_gate() {
    let found = search(List::Words, None, b"/BACKUP");
    assert_eq!(named(&found, "vuln_os_dirs_4"), [b"/backup"]);
    let found = search(List::Words, None, b"/backups");
    assert!(named(&found, "vuln_os_dirs_4").is_empty());
}

#[test]
fn a_pattern_gives_at_most_five_matches() {
    let found = search(List::ResponseWords, None, &b"[odbc]".repeat(6));
    assert_eq!(
        named(&found, "resp_body_data_leak_sql_67"),
        vec![b"[odbc]"; 5]
    );
}

#[test]
fn responses_run_every_pattern_without_the_gate() {
    let mut random = Random(2);
    let mut total = 0;
    for list in RESPONSE {
        let patterns = patterns(list);
        for number in 0..300 {
            let mut value = random.value();
            if number % 3 == 0 {
                value.extend(b" [odbc] SQL syntax error in ODBC driver at line 1 <b>Warning</b>");
            }
            let found = search(list, None, &value);
            total += found.len();
            let found: Vec<_> = found
                .into_iter()
                .map(|(id, _, value)| (id, value))
                .collect();
            assert_eq!(
                found,
                plain(&patterns, list, &value),
                "{}",
                value.escape_ascii()
            );
            // A gate knows nothing about these lists, so it changes nothing.
            let mut gate = Gate::default();
            let with_gate = gated(&mut gate, list, &value);
            let with_gate: Vec<_> = with_gate
                .into_iter()
                .map(|(id, _, value)| (id, value))
                .collect();
            assert_eq!(with_gate, found);
        }
    }
    assert!(total >= 100, "{total}");
}

#[test]
fn matches_come_in_the_order_of_the_list() {
    let mut random = Random(3);
    let mut gate = Gate::default();
    let mut total = 0;
    for _ in 0..1000 {
        let value = random.value();
        for list in REQUEST {
            let found = gated(&mut gate, list, &value);
            assert!(found.iter().all(|(id, _, _)| id.list == list));
            assert!(found.is_sorted_by_key(|(id, _, _)| *id));
            total += found.len();
        }
    }
    assert!(total >= 1000, "{total}");
}

#[test]
fn a_used_gate_gives_the_same_as_a_new_one() {
    let mut random = Random(4);
    let mut used = Gate::default();
    for _ in 0..1000 {
        let value = random.value();
        for list in REQUEST {
            let expected = gated(&mut Gate::default(), list, &value);
            assert_eq!(
                gated(&mut used, list, &value),
                expected,
                "{}",
                value.escape_ascii()
            );
        }
    }
}

#[test]
fn a_search_counts_the_value_once_or_not_at_all() {
    let value = b"select a from b where c='1'";
    let len = u64::try_from(value.len()).unwrap();
    let mut gate = Gate::default();
    let mut exact = budget(len);
    gate.fill(&SIGNATURES, value, &mut exact).unwrap();
    let mut sink = Matches::default();
    for list in REQUEST {
        let outcome = find(&SIGNATURES, list, Some(&gate), value, &mut exact, &mut sink);
        assert_eq!(outcome, Outcome::Complete);
    }
    assert!(!sink.0.is_empty());
    let all = REQUEST.into_iter().chain(RESPONSE);
    for list in all {
        let mut exact = budget(len);
        let outcome = find(&SIGNATURES, list, None, value, &mut exact, &mut sink);
        assert_eq!(outcome, Outcome::Complete);
        assert_eq!(exact.work(0), Ok(()));
        assert_eq!(exact.work(1), Err(LimitKind::Work));
        let mut small = budget(len - 1);
        let mut nothing = Matches::default();
        let outcome = find(&SIGNATURES, list, None, value, &mut small, &mut nothing);
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Work));
        assert!(nothing.0.is_empty());
    }
}

#[test]
fn after_a_limit_a_search_is_incomplete() {
    let value = b"select a from b where c='1'";
    let incomplete = Outcome::Incomplete(LimitKind::Work);
    let mut sink = Matches::default();
    let mut gate = Gate::default();
    // This gate has seen no value.
    let outcome = find(
        &SIGNATURES,
        List::Words,
        Some(&gate),
        value,
        &mut budget(99),
        &mut sink,
    );
    assert_eq!(outcome, incomplete);
    // This one did not get through, whatever the budget of the search is.
    let mut small = budget(3);
    assert!(gate.fill(&SIGNATURES, value, &mut small).is_err());
    for budget in [&mut small, &mut budget(99)] {
        let outcome = find(
            &SIGNATURES,
            List::Words,
            Some(&gate),
            value,
            budget,
            &mut sink,
        );
        assert_eq!(outcome, incomplete);
    }
    // Something else used up the budget.
    let mut full = budget(99);
    gate.fill(&SIGNATURES, value, &mut full).unwrap();
    assert!(full.work(99).is_err());
    let outcome = find(
        &SIGNATURES,
        List::Words,
        Some(&gate),
        value,
        &mut full,
        &mut sink,
    );
    assert_eq!(outcome, incomplete);
    assert!(sink.0.is_empty());
}

#[derive(Clone, Copy, Default)]
struct Kind {
    long: bool,
    binary: bool,
}

const PLAIN: Kind = Kind {
    long: false,
    binary: false,
};
const LONG: Kind = Kind {
    long: true,
    binary: false,
};
const BINARY: Kind = Kind {
    long: false,
    binary: true,
};

fn recorded_in(list: List, name: &str, value: &[u8], kind: Kind) -> Findings {
    let id = PatternId { list, index: 0 };
    let mut findings = Findings::default();
    let found = Match { id, name, value };
    // The second time changes nothing.
    for _ in 0..2 {
        record(&found, kind.long, kind.binary, &SIGNATURES, &mut findings);
    }
    findings
}

fn recorded(name: &str, value: &[u8], kind: Kind) -> Findings {
    recorded_in(List::Words, name, value, kind)
}

fn findings(keyword: Option<&[u8]>, name: &str, value: &[u8]) -> Findings {
    Findings {
        keywords: keyword.into_iter().map(<[u8]>::to_vec).collect(),
        patterns: [(name.to_owned(), vec![value.to_vec()])].into(),
        ..Findings::default()
    }
}

#[test]
fn record_1_skips_short_words_of_binary_data() {
    assert_eq!(recorded("a_name", b"ab", BINARY), Findings::default());
    assert_eq!(recorded("a_fast_reg", b"ab", BINARY), Findings::default());
    assert_eq!(
        recorded("a_name", b"abc", BINARY),
        findings(Some(b"abc"), "a_name", b"abc")
    );
    assert_eq!(
        recorded("a_name", b"ab", PLAIN),
        findings(Some(b"ab"), "a_name", b"ab")
    );
}

#[test]
fn record_2_takes_the_name_of_a_fast_reg() {
    let expected = findings(Some(b"a_fast_reg_1"), "a_fast_reg_1", b"text");
    assert_eq!(recorded("a_fast_reg_1", b"text", PLAIN), expected);
}

#[test]
fn record_3_describes_the_bytes_of_an_evasion() {
    let name = "a_fast_reg_evasion_1";
    let value = b"a'\n\x01'";
    let expected = findings(Some(br"encoded_\'\n\x01"), name, value);
    assert_eq!(recorded(name, value, PLAIN), expected);
    let value = b"\x07\x08\t\n\x0B\x0C\r\\\"?\x1F\x7F%\xFF_%Z9";
    let expected = findings(
        Some(b"encoded_\\a\\b\\t\\n\\v\\f\\r\\\\\\\"\\?\\x1F\x7F%_"),
        name,
        value,
    );
    assert_eq!(recorded(name, value, PLAIN), expected);
    let expected = findings(Some(b"character_encoding"), name, b"a1\xFF");
    assert_eq!(recorded(name, b"a1\xFF", PLAIN), expected);
}

#[test]
fn record_4_and_5_keep_an_evasion_in_long_text_out_of_the_keywords() {
    let name = "a_fast_reg_evasion_1";
    for value in [&b"%u2215"[..], b"abc"] {
        assert_eq!(
            recorded(name, value, LONG),
            findings(None, "longtext", value)
        );
        assert_eq!(recorded(name, value, BINARY), findings(None, name, value));
    }
}

#[test]
fn record_5_keeps_words_with_a_backslash_out_of_long_text_and_binary_data() {
    for value in [&b"\\abc"[..], b"encoded_a", b"character_encoding"] {
        for kind in [LONG, BINARY] {
            assert_eq!(
                recorded("a_name", value, kind),
                findings(None, "a_name", value)
            );
        }
        assert_eq!(
            recorded("a_name", value, PLAIN),
            findings(Some(value), "a_name", value)
        );
    }
}

#[test]
fn record_6_leaves_out_what_is_common_in_binary_data() {
    let nothing = Findings::default();
    for value in [&b"<a>"[..], b"<ab>"] {
        assert_eq!(recorded("a_name", value, BINARY), nothing);
        assert_eq!(
            recorded("a_name", value, LONG),
            findings(Some(value), "a_name", value)
        );
    }
    let long = findings(Some(b"<abc>"), "a_name", b"<abc>");
    assert_eq!(recorded("a_name", b"<abc>", BINARY), long);
    assert_eq!(recorded("vuln_os_dirs_4", b"/backup", BINARY), nothing);
    let other = findings(Some(b"/backup"), "a_vuln_os_dirs_4", b"/backup");
    assert_eq!(recorded("a_vuln_os_dirs_4", b"/backup", BINARY), other);
}

#[test]
fn record_7_and_8_keep_each_text_once() {
    let mut findings = Findings::default();
    for (name, value) in [("a", "xy"), ("b", "xy"), ("a", "yz"), ("a", "xy")] {
        let id = PatternId {
            list: List::Specific,
            index: 0,
        };
        let value = value.as_bytes();
        record(
            &Match { id, name, value },
            false,
            false,
            &SIGNATURES,
            &mut findings,
        );
    }
    assert_eq!(findings.keywords, [b"xy", b"yz"]);
    assert_eq!(findings.patterns["a"], [b"xy", b"yz"]);
    assert_eq!(findings.patterns["b"], [b"xy"]);
}

#[test]
fn matches_of_the_pattern_list_are_regexes() {
    for list in REQUEST.into_iter().chain(RESPONSE) {
        let found = recorded_in(list, "a_name", b"text", PLAIN);
        let (words, others) = if list == List::Pattern {
            (&found.regexes, &found.keywords)
        } else {
            (&found.keywords, &found.regexes)
        };
        assert_eq!(*words, [b"text"], "{list:?}");
        assert!(others.is_empty(), "{list:?}");
    }
}

#[test]
fn attack_types_of_an_unknown_name_are_general() {
    let types = SIGNATURES.attack_types("code_execution_fast_reg_0");
    assert_eq!(types, ["Remote Code Execution"]);
    assert_eq!(SIGNATURES.attack_types("no_such_name"), ["General"]);
}
