//! Headers that need no scan.
#![allow(clippy::unwrap_used)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_engine::{CleanHeaders, Signatures};
use serde_json::Value;

static MODEL: LazyLock<Value> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut text = String::new();
    let file = File::open(path).unwrap();
    GzDecoder::new(file).read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
});

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| Signatures::from_json(&MODEL).unwrap());

fn is_clean(name: &str, value: &[u8]) -> Option<bool> {
    let clean = SIGNATURES.header_is_clean(name.as_bytes(), value, CleanHeaders::Model);
    // Switch: task 29.
    for rules in [CleanHeaders::Strict, CleanHeaders::None] {
        let other = SIGNATURES.header_is_clean(name.as_bytes(), value, rules);
        assert_eq!(other, clean, "{rules:?}");
    }
    clean
}

/// Entry `clean-header-length`.
#[test]
fn a_long_value_is_not_clean() {
    for name in ["user-agent", "User-Agent", "USER-AGENT", "forwarded"] {
        assert_eq!(is_clean(name, &[b'a'; 200]), Some(true), "{name}");
        assert_eq!(is_clean(name, &[b'a'; 201]), Some(false), "{name}");
    }
}

#[test]
fn a_name_without_a_rule_has_no_answer() {
    for name in ["x-own", "", "user-agent ", "user-agen"] {
        assert_eq!(is_clean(name, b"a"), None, "{name}");
        assert_eq!(is_clean(name, &[b'a'; 201]), None, "{name}");
    }
}

#[test]
fn the_pattern_of_the_header_decides() {
    assert_eq!(is_clean("Host", b"shop.example:80"), Some(true));
    assert_eq!(is_clean("Host", b"shop.example<"), Some(false));
    assert_eq!(is_clean("Accept", b"text/html, */*;q=0.8"), Some(true));
    assert_eq!(is_clean("Accept", b"a=12=c"), Some(false));
}

#[test]
fn a_harmless_name_has_only_word_characters() {
    for name in [&b""[..], b"x-own", b" a[1]_b", b"a\n"] {
        assert!(SIGNATURES.name_is_harmless(name), "{}", name.escape_ascii());
    }
    for name in [&b"a b"[..], b"a.b", b"a'", b"\xE4", b"  a"] {
        assert!(
            !SIGNATURES.name_is_harmless(name),
            "{}",
            name.escape_ascii()
        );
    }
}
