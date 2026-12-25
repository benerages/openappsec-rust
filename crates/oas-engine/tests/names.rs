//! The names under which something is learned.

use oas_decode::Location;
use oas_engine::{filter_key, normalise_param, normalise_uri};

const MIB: usize = 1024 * 1024;

fn text(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

#[test]
fn numbers_and_identifiers_in_a_path_are_replaced() {
    for (uri, expected) in [
        ("/users/42?x=1", "/users/_num"),
        ("/commit/9f1ce07", "/commit/_num"),
        ("/facade", "/facade"),
        ("", ""),
        ("a", "a"),
        ("/12-34", "/12-34"),
        ("/a1-b2c3", "/_num"),
        ("/", "/"),
        ("//1//", "//_num//"),
        ("?1", ""),
        ("1?/2?3", "_num"),
        ("/-", "/-"),
        ("/12345-", "/12345-"),
        ("/123456-", "/_num"),
        ("/ABCDE1", "/_num"),
        ("/abcd1", "/abcd1"),
        ("/abcdeg1", "/abcdeg1"),
        ("/1.2", "/1.2"),
    ] {
        assert_eq!(text(&normalise_uri(uri.as_bytes())), expected, "{uri}");
    }
}

#[test]
fn numbers_and_identifiers_in_a_name_are_replaced() {
    for (name, expected) in [
        (&b"a.12.b"[..], &b"a._num.b"[..]),
        (b"abc123", b"_num"),
        (b"deadbeef", b"_num"),
        (b"facade", b"_num"),
        (b"12345", b"_num"),
        (b"a1b2c", b"a1b2c"),
        (b"a[0].id", b"a[_num].id"),
        (b"x_9f1ce07_y", b"x__num_y"),
        (b"", b""),
        (b".", b"."),
        (b"1", b"_num"),
        (b"12g", b"12g"),
        (b"\xc3\xa91", b"\xc3\xa9_num"),
        (b"FACADE-1", b"_num-_num"),
        (b"facadeg", b"facadeg"),
    ] {
        assert_eq!(text(&normalise_param(name)), text(expected));
    }
}

#[test]
fn the_key_has_the_location_and_the_name_or_the_path() {
    for (location, name, expected) in [
        (Location::Header, "x-1", "header#x-_num"),
        (Location::Cookie, "facade", "cookie#_num"),
        (Location::UrlParam, "a[0]", "url_param#a[_num]"),
        (Location::UrlParam, "", "url_param#"),
        (Location::RefererParam, "a[0]", "url_param#a[_num]"),
        (Location::Body, "a.12", "body#a._num"),
        (Location::Body, "", "body#/a/_num"),
        (Location::Url, "x", "url#/a/_num"),
        (Location::Referer, "x", "url#/users/_num"),
    ] {
        let key = filter_key(location, name.as_bytes(), b"/a/7?b=1", b"/users/42");
        assert_eq!(text(&key), expected, "{location:?} {name}");
    }
    let key = filter_key(Location::Referer, b"", b"/a", b"/users/42");
    assert_eq!(text(&key), "url#/users/_num");
}

#[test]
fn a_long_name_is_one_pass() {
    // The length of the result bounds the replacements: one for each segment or run.
    let slashes = vec![b'/'; MIB];
    assert_eq!(normalise_uri(&slashes), slashes);
    let dots = vec![b'.'; MIB];
    assert_eq!(normalise_param(&dots), dots);
    let digits = vec![b'7'; MIB];
    assert_eq!(normalise_uri(&digits), b"_num");
    assert_eq!(normalise_param(&digits), b"_num");
    assert_eq!(normalise_uri(&b"/1".repeat(MIB / 2)).len(), MIB / 2 * 5);
    assert_eq!(normalise_param(&b".1".repeat(MIB / 2)).len(), MIB / 2 * 5);
}
