//! The examples of `docs/behaviour/base64.md` for `test`, `replace` and `align`. Those for a
//! single chunk are in the module, because its function is private.
#![allow(clippy::unwrap_used)]

use oas_decode::base64::{Finding, Finding::AsIs, Replaced, Test, align, replace, test};
use oas_decode::{Budget, FileType, LimitKind, Limits};

const HELLO: &[u8] = b"aGVsbG8gd29ybGQ=";

fn single(value: &[u8]) -> Finding<'static> {
    let value = value.to_vec();
    Finding::Single { value }
}

fn key_value<'a>(key: &'a [u8], value: &[u8]) -> Finding<'a> {
    let value = value.to_vec();
    Finding::KeyValue { key, value }
}

fn dual<'a>(key: &'a [u8], value: &[u8]) -> Finding<'a> {
    let value = value.to_vec();
    Finding::Dual { key, value }
}

fn check(examples: &[(&[u8], usize, Finding, Option<FileType>)]) {
    for (value, offset, finding, file) in examples {
        let mut budget = Budget::new(Limits::default());
        let expected = Test {
            finding: finding.clone(),
            file: *file,
        };
        assert_eq!(
            test(value, *offset, &mut budget).unwrap(),
            expected,
            "{}",
            value.escape_ascii()
        );
    }
}

fn replaced(value: &[u8]) -> Replaced {
    replace(value, &mut Budget::new(Limits::default())).unwrap()
}

#[test]
fn a_value_as_in_the_text() {
    check(&[
(b"bGluZTENmxpbmUyDQpsaW5lMw==", 0, single(b""), None),
(b"aGVsbG8gd29ybGQ=", 0, single(b"hello world"), None),
(b"key=aGVsbG8gd29ybGQ=", 0, key_value(b"key", b"hello world"), None),
(b"key==aGVsbG8gd29ybGQ", 0, AsIs, None),
(b"key= aGVsbG8gd29ybGQ=", 0, key_value(b"key", b"hello world"), None),
(b"key=\taGVsbG8gd29ybGQ=", 0, AsIs, None),
(b"base64,aGVsbG8gd29ybGQ=", 0, single(b"hello world"), None),
(b"data:text/plain;base64,aGVsbG8gd29ybGQ=", 0, single(b"hello world"), None),
(b"k=data:text/plain;base64,aGVsbG8gd29ybGQ=", 0, key_value(b"k", b"hello world"), None),
(b"k=base64,aGVsbG8gd29ybGQ=", 0, key_value(b"k", b"hello world"), None),
(b"xbase64,aGVsbG8gd29ybGQ=", 0, AsIs, None),
(b"base64,aGVsbG8gd29ybGQ=;x", 0, AsIs, None),
(b"aGVsbG8", 0, AsIs, None),
(b"short", 0, AsIs, None),
(b"abcdefgh", 0, single(b""), None),
(b"password", 0, AsIs, None),
(b"key=password", 0, AsIs, None),
(b"abcdefg=x", 0, AsIs, None),
(b"<b>aGVsbG8gd29ybGQ=", 0, AsIs, None),
(b"a&b=aGVsbG8gd29ybGQ=", 0, AsIs, None),
(b"base64,-GVsbG8gd29ybGQ=", 0, AsIs, None),
(b"key=%20abcdefgh", 0, AsIs, None),
(b"username", 0, AsIs, None),
(b"image/png", 0, AsIs, None),
(b"1234567890", 0, AsIs, None),
(b"text/html", 0, AsIs, None),
(b"=aGVsbG8gd29ybGQ=", 0, AsIs, None),
(b"/aGVsbG8gd29ybGQ=", 1, single(b"hello world"), None),
(b"/key=aGVsbG8gd29ybGQ=", 1, key_value(b"key", b"hello world"), None),
(b"base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ", 0, single(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"), Some(FileType::Png)),
(b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ", 0, dual(b"", b""), None),
    ]);
}

#[test]
fn a_key_needs_text_after_it() {
    check(&[
        // Nothing after the `=`: there is no key, and all of the value is one chunk.
        (b"abcdefg=", 0, single(b""), None),
        // One byte or only spaces: the same, but this is no chunk.
        (b"abcdefgh=a", 0, AsIs, None),
        (b"abcdefgh=   ", 0, AsIs, None),
        // The first line break after the key is no match, and none is skipped.
        (b"key=\naGVsbG8gd29ybGQ=", 0, AsIs, None),
        // With an offset, the key can be empty.
        (b"/=aGVsbG8gd29ybGQ=", 1, AsIs, None),
    ]);
}

#[test]
fn a_file_is_found_only_after_a_prefix() {
    check(&[
        (
            b"k=data:image/png;a=b;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ",
            0,
            key_value(
                b"k",
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89",
            ),
            Some(FileType::Png),
        ),
        // Incomplete: the text is dropped.
        (b"base64,abcdefghijklmnop", 0, single(b""), None),
    ]);
}

#[test]
fn runs_as_in_the_text() {
    let examples: &[(&[u8], &[u8], u32, u32)] = &[
        (b"aGVsbG8gd29ybGQ=", b"hello world", 1, 0),
        (b"x aGVsbG8gd29ybGQ= y", b"x aGVsbG8gd29ybGQ= y", 0, 0),
        (b"base64,aGVsbG8gd29ybGQ=", b"hello world", 1, 0),
        (b"x base64,aGVsbG8gd29ybGQ= y", b"x hello world y", 1, 0),
        (b"short", b"", 0, 0),
        (b"aGVs", b"", 0, 0),
        (b"aGVsbG8===", b"aGVsbG8===", 0, 0),
        (b"AAAAAAAAAAAAAAAA", b"AAAAAAAAAAAAAAAA", 0, 0),
        (b"eyJhbGciOiJub25lIn0=", b"{\"alg\":\"none\"}", 1, 0),
        (b"eyJhbGciOiJub25lIn0", b"{\"alg\":\"none\"}", 1, 0),
        (b"ab=cdefghi", b"ab=cdefghi", 0, 0),
        (b",base64,", b",base64,", 0, 0),
    ];
    for (value, text, decoded, deleted) in examples {
        let expected = Replaced {
            text: text.to_vec(),
            decoded: *decoded,
            deleted: *deleted,
        };
        assert_eq!(replaced(value), expected, "{}", value.escape_ascii());
    }
}

#[test]
fn binary_runs_are_deleted() {
    let expected = Replaced {
        text: b"x  y ".to_vec(),
        decoded: 0,
        deleted: 2,
    };
    let value = b"x base64,abcdefghijklmnop y base64,abcdefgh";
    assert_eq!(replaced(value), expected);
}

#[test]
fn padding_as_in_the_text() {
    let examples: &[(&[u8], &[u8])] = &[
        (b"abcd", b"abcd"),
        (b"abc", b"abc="),
        (b"ab", b"ab=="),
        (b"a", b"a"),
        (b"abcde", b"abcde"),
    ];
    for (value, expected) in examples {
        assert_eq!(align(value), *expected);
    }
}

#[test]
fn every_limit_ends_with_an_error() {
    let limits = |work_bytes, output_bytes| Limits {
        work_bytes,
        output_bytes,
        ..Limits::default()
    };
    let (work, output) = (HELLO.len() as u64, b"hello world".len() as u64);
    for (limits, expected) in [
        (limits(work, output), Ok(())),
        (limits(work - 1, output), Err(LimitKind::Work)),
        (limits(work, output - 1), Err(LimitKind::Output)),
    ] {
        let tested = test(HELLO, 0, &mut Budget::new(limits));
        assert_eq!(tested.map(drop), expected);
        let replaced = replace(HELLO, &mut Budget::new(limits));
        assert_eq!(replaced.map(drop), expected);
    }
}
