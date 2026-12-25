//! The gate: which words are active in a value.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Budget, LimitKind, Limits};
use oas_engine::{Gate, Signatures};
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

fn active_with(gate: &mut Gate, value: &[u8]) -> Vec<&'static str> {
    let all = u64::try_from(value.len()).unwrap();
    gate.fill(&SIGNATURES, value, &mut budget(all)).unwrap();
    gate.active(&SIGNATURES)
}

fn active(value: &[u8]) -> Vec<&'static str> {
    active_with(&mut Gate::default(), value)
}

fn times(word: &str, value: &[u8]) -> usize {
    let active = active(value);
    active.iter().filter(|active| **active == word).count()
}

#[test]
fn the_empty_value_has_only_the_empty_word() {
    assert_eq!(active(b""), [""]);
}

#[test]
fn the_third_occurrence_of_a_word_ignores_its_neighbours() {
    assert_eq!(times("ex", b"aexb aexb"), 1);
    assert_eq!(times("ex", b"aexb aexb aexb"), 2);
}

#[test]
fn a_neighbour_counts_only_if_it_is_a_word_character() {
    for value in [&b"ex"[..], b" ex ", b"\xE9exb", b"-ex-", b"EX"] {
        assert_eq!(times("ex", value), 2, "{}", value.escape_ascii());
    }
    for value in [&b"aex"[..], b"_ex", b"0ex", b"Zex"] {
        assert_eq!(times("ex", value), 1, "{}", value.escape_ascii());
    }
}

#[test]
fn a_literal_never_ignores_its_neighbours() {
    assert_eq!(times("/backup", b"/backups"), 1);
    assert_eq!(times("/backup", &b"/backups".repeat(9)), 1);
    assert_eq!(
        times(
            "/backup",
            &[&b"/backups".repeat(9)[..], b"/backup"].concat()
        ),
        2
    );
}

#[test]
fn a_group_needs_all_its_words() {
    assert_eq!(times("3_\r,\n,=", b"\r\n"), 0);
    assert_eq!(times("3_\r,\n,=", b"\r\n\r\n"), 0);
    assert_eq!(times("3_\r,\n,=", b"\r\n="), 1);
}

#[test]
fn active_words_are_sorted() {
    let words = active(b"select a from b where c=1;<script>");
    assert!(words.len() > 10);
    assert!(words.is_sorted());
}

#[test]
fn a_used_gate_has_the_same_words_as_a_new_one() {
    let mut random = Random(1);
    let mut used = Gate::default();
    for number in 0..3000 {
        let value = random.value();
        let expected = active(&value);
        if number % 7 == 0 {
            // A limit in between leaves nothing behind.
            let result = used.fill(&SIGNATURES, b"select=1", &mut budget(0));
            assert_eq!(result, Err(LimitKind::Work));
            assert!(used.active(&SIGNATURES).is_empty());
        }
        assert_eq!(
            active_with(&mut used, &value),
            expected,
            "{}",
            value.escape_ascii()
        );
    }
}

#[test]
fn a_fill_counts_the_length_of_the_value_once() {
    for value in [&b""[..], b"a", b"select * from a", &b"''".repeat(5000)] {
        let len = u64::try_from(value.len()).unwrap();
        let mut gate = Gate::default();
        let mut exact = budget(len.saturating_mul(2));
        assert_eq!(gate.fill(&SIGNATURES, value, &mut exact), Ok(()));
        assert_eq!(gate.fill(&SIGNATURES, value, &mut exact), Ok(()));
        assert_eq!(exact.work(0), Ok(()));
        assert_eq!(exact.work(1), Err(LimitKind::Work));
        if len > 0 {
            let mut small = budget(len.saturating_sub(1));
            assert_eq!(
                gate.fill(&SIGNATURES, value, &mut small),
                Err(LimitKind::Work)
            );
        }
    }
}
