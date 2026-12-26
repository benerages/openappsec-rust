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

/// The headers that have another pattern with `Strict`.
const STRICT: [&str; 3] = ["forwarded", "surrogate-capability", "x-operamini-phone"];

fn is_clean_by(rules: CleanHeaders, name: &str, value: &[u8]) -> Option<bool> {
    SIGNATURES.header_is_clean(name.as_bytes(), value, rules)
}

/// By the model. Also compares the other rules with it.
fn is_clean(name: &str, value: &[u8]) -> Option<bool> {
    let clean = is_clean_by(CleanHeaders::Model, name, value);
    if !STRICT.contains(&name.to_ascii_lowercase().as_str()) {
        assert_eq!(is_clean_by(CleanHeaders::Strict, name, value), clean);
    }
    // No value is clean, and a name without a rule still has none.
    let none = is_clean_by(CleanHeaders::None, name, value);
    assert_eq!(none, clean.map(|_| false));
    clean
}

fn is_strictly_clean(name: &str, value: &str) -> bool {
    let clean = is_clean_by(CleanHeaders::Strict, name, value.as_bytes()).unwrap();
    // The case of the name does not matter.
    let name = name.to_ascii_uppercase();
    let other = is_clean_by(CleanHeaders::Strict, &name, value.as_bytes());
    assert_eq!(other, Some(clean));
    clean
}

#[test]
fn strict_accepts_the_usual_values() {
    for (name, value) in [
        ("forwarded", "for=192.0.2.1;proto=https"),
        ("forwarded", "for=\"[2001:db8::1]:80\", for=10.0.0.1"),
        ("forwarded", "for=\"\""),
        ("forwarded", "by=a ;\tfor=b"),
        ("surrogate-capability", "abc=\"ESI/1.0\""),
        ("surrogate-capability", "varnish=ESI/1.0"),
        (
            "surrogate-capability",
            "a=\"ESI/1.0 ESI-INV/1.0\", b=\"X/2\"",
        ),
        ("x-operamini-phone", "Sony Ericsson # W810i"),
        ("x-operamini-phone", "#"),
        ("x-operamini-phone", "a#b c d"),
    ] {
        assert!(is_strictly_clean(name, value), "{name}: {value}");
    }
}

#[test]
fn strict_scans_other_values() {
    for (name, value) in [
        ("forwarded", ""),
        ("forwarded", "for=1;x"),
        ("forwarded", "for=../x"),
        ("forwarded", "for=1;"),
        ("forwarded", "for=1\n"),
        ("forwarded", "for=\"a"),
        ("forwarded", "for=<b>"),
        // A name of dots only.
        ("forwarded", "..=1"),
        ("surrogate-capability", ""),
        ("surrogate-capability", "abc=../1.0"),
        ("surrogate-capability", "abc=\"../1.0\""),
        // A device of dots or dashes only.
        ("surrogate-capability", "...=ESI/1.0"),
        ("surrogate-capability", "-=ESI/1.0"),
        ("surrogate-capability", "a=ESI/1.0, ..=ESI/1.0"),
        ("surrogate-capability", "abc=ESI"),
        ("surrogate-capability", "abc=ESI/1.0 ESI/1.0"),
        ("surrogate-capability", "abc=\"ESI/1.0\"\n"),
        ("x-operamini-phone", ""),
        ("x-operamini-phone", "Sony Ericsson"),
        ("x-operamini-phone", "a b c # d"),
        ("x-operamini-phone", "a # <b>"),
        ("x-operamini-phone", "a # b\n"),
    ] {
        assert!(!is_strictly_clean(name, value), "{name}: {value}");
    }
}

#[test]
fn a_long_value_is_not_clean_with_strict() {
    let value = |bytes: usize| format!("for={}", "a".repeat(bytes - 4));
    assert!(is_strictly_clean("forwarded", &value(200)));
    assert!(!is_strictly_clean("forwarded", &value(201)));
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
