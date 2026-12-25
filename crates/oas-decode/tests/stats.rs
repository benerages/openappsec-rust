//! The tables of `docs/behaviour/detect.md` for the statistics of a value.
#![allow(clippy::arithmetic_side_effects)]

use oas_decode::{Endian, Stats};

#[test]
fn nothing_is_known_of_empty_and_packed_values() {
    assert_eq!(Stats::of(b""), Stats::default());
    assert_eq!(Stats::of(b"\x1f\x8b"), Stats::default());
    assert_eq!(
        Stats::of(b"\x1f\x8b/:&;|<\"%== a\0b\0c\0"),
        Stats::default()
    );
    assert!(Stats::of(b"\x1f/\x8b").slash);
}

#[test]
fn single_characters() {
    type Field = fn(&Stats) -> bool;
    let fields: [(u8, Field); 9] = [
        (b'/', |stats| stats.slash),
        (b':', |stats| stats.colon),
        (b'&', |stats| stats.amp),
        (b';', |stats| stats.semicolon),
        (b'|', |stats| stats.pipe),
        (b'<', |stats| stats.less),
        (b'"', |stats| stats.quote),
        (b'%', |stats| stats.percent),
        (b'=', |stats| stats.equal),
    ];
    for byte in 0..=u8::MAX {
        let stats = Stats::of(&[b'a', byte]);
        for (character, field) in &fields {
            assert_eq!(field(&stats), byte == *character, "{byte:#x}");
        }
        let space = b" \t\n\x0b\x0c\r".contains(&byte);
        assert_eq!(stats.space, space, "{byte:#x}");
        let word = byte.is_ascii_alphanumeric();
        assert_eq!(
            stats.can_split_semicolon,
            word || b".-_=,();".contains(&byte),
            "{byte:#x}"
        );
        assert_eq!(
            stats.can_split_pipe,
            word || space || b":?.-_=,[]/()|+".contains(&byte),
            "{byte:#x}"
        );
    }
}

#[test]
fn equal_signs_are_counted_up_to_two() {
    for (value, equal, two_equal) in [
        (&b"a"[..], false, false),
        (b"a=", true, false),
        (b"a=b=", true, true),
        (b"===", true, true),
    ] {
        let stats = Stats::of(value);
        assert_eq!((stats.equal, stats.two_equal), (equal, two_equal));
    }
}

#[test]
fn url_encoded_as_in_detect() {
    assert!(Stats::of(b"a=%41").url_encoded);
    assert!(!Stats::of(b"a=41").url_encoded);
    assert!(!Stats::of(b"a %41").url_encoded);
}

#[test]
fn the_byte_order_of_utf16() {
    for (value, expected) in [
        (&b"a\0b\0c\0"[..], Some(Endian::Little)),
        (b"\0a\0b\0c", Some(Endian::Big)),
        (b"\xff\xfea\0b\0c\0", Some(Endian::Little)),
        (b"\xfe\xff\0a\0b\0c", Some(Endian::Big)),
        // The mark decides, not the zeros.
        (b"\xfe\xffa\0b\0c\0", Some(Endian::Big)),
        (b"\xff\xfe\0a\0b\0c", Some(Endian::Little)),
        // Too short, or an odd length.
        (b"\0a", None),
        (b"a\0b\0", None),
        (b"a\0b\0c", None),
        (b"a\0b\0c\0d", None),
        // Runs that are too short.
        (b"a\0b\0cd", None),
        (b"a\0b\0cde\0", None),
        // A pair of NUL bytes, inside and at the end.
        (b"a\0b\0c\0\0\0d\0", None),
        (b"a\0b\0c\0\0\0", Some(Endian::Little)),
        // NUL bytes at an odd and an even position are no pair, but the runs begin again.
        (b"a\0b\0c\0d\0\0e", Some(Endian::Little)),
        (b"a\0b\0\0c\0d", None),
        (b"abcdef", None),
    ] {
        assert_eq!(Stats::of(value).utf16, expected, "{}", value.escape_ascii());
    }
}
