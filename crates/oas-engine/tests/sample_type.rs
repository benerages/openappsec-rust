//! What a value looks like.
#![allow(clippy::unwrap_used)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use oas_decode::Samples;
use oas_engine::Signatures;
use serde_json::Value;

static MODEL: LazyLock<Value> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut text = String::new();
    let file = File::open(path).unwrap();
    GzDecoder::new(file).read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
});

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| Signatures::from_json(&MODEL).unwrap());

fn has(value: &[u8], name: &str) -> bool {
    SIGNATURES
        .types(value)
        .iter()
        .any(|kind| kind.name() == name)
}

#[test]
fn is_binary_needs_two_nul_bytes_or_a_known_start() {
    for value in [&b"a\0b\0"[..], b"\0\0", b"%PDF", b"GIF89a", b"\xFF\xD8\xFF"] {
        assert!(SIGNATURES.is_binary(value), "{}", value.escape_ascii());
    }
    for value in [&b"a\0b"[..], b"", b"a%PDF", b"GIF88a"] {
        assert!(!SIGNATURES.is_binary(value), "{}", value.escape_ascii());
    }
}

/// A value that fits and one that does not.
#[test]
fn each_type_has_its_pattern() {
    let rows: [(&str, &[u8], &[u8]); 12] = [
        ("ampersand_delimiter", b"one&two&", b"one&two"),
        ("asterisk_delimiter", b"one*two*", b"one*two"),
        ("comma_delimiter", b"one,two,", b"one\n,two,"),
        ("pipes", b"one|two|", b"||one"),
        ("semicolon_delimiter", b"one;two;", b"one;two"),
        ("long_random_text", &[b'a'; 40], &[b'a'; 39]),
        (
            "urls",
            b"https://example.com/a/b/",
            b"https://example.com/a/b",
        ),
        ("local_file_path", b"dir/sub/file.txt", b"dir/sub/file"),
        ("html_input", b"<div><p>text</p></div>", b"<div>text"),
        (
            "administration_config",
            b"error server boot local code conf",
            b"error server boot local code",
        ),
        ("free_text", b"the car is on the road", b"the car"),
        ("binary_input", b"a\0b\0", b"a\0b"),
    ];
    for (name, fits, other) in rows {
        assert!(has(fits, name), "{name}");
        assert!(!has(other, name), "{name}");
    }
}

#[test]
fn an_ordinary_value_has_no_type() {
    for value in [&b""[..], b"a", b"hello"] {
        assert!(SIGNATURES.types(value).is_empty());
    }
}

/// Values of other shapes fill the states that a search keeps.
#[test]
#[cfg_attr(debug_assertions, ignore = "only a release build has the speed")]
fn the_values_before_do_not_make_types_slow() {
    const PARTS: [&str; 24] = [
        "server", "dir", "dir/", "error", "conf", "cat", "log", ".sh", ".exe", ".", ":", "$a",
        "1.1.1.1", "1.", " >> ", " ", "\n", "<p", "~", "-", ",", "a", "/", "the ",
    ];
    let mut state = 1_u64;
    let mut random = |most: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % most as u64).unwrap()
    };
    for _ in 0..200 {
        let length = 300 + random(65_237);
        let mut value = String::new();
        while value.len() < length {
            value.push_str(PARTS[random(PARTS.len())]);
        }
        SIGNATURES.types(value.as_bytes());
    }
    for unit in ["dir/dir/~\n", "dir/$a<p<p.dir/a.,$a-1.1.1.11.1.1.1~\n"] {
        let value = unit.repeat((1 << 20) / unit.len());
        let runs = (0..5).map(|_| {
            let start = Instant::now();
            SIGNATURES.types(value.as_bytes());
            start.elapsed()
        });
        let fastest = runs.min().unwrap();
        // More than ten times what it takes.
        assert!(
            fastest < Duration::from_millis(150),
            "{unit:?}: {fastest:?}"
        );
    }
}
