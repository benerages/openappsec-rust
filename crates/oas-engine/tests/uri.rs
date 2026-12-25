//! The parts of a URI.

use oas_engine::uri_parts;

#[test]
fn a_uri_has_a_base_a_rest_and_a_separator() {
    type Row<'a> = (&'a [u8], &'a [u8], Option<(&'a [u8], u8)>);
    let rows: [Row<'_>; 24] = [
        // Nothing found.
        (b"/a", b"/a", None),
        (b"", b"", None),
        // The last byte.
        (b"/a?", b"/a", None),
        (b"/a;", b"/a", None),
        (b"?", b"", None),
        // A `?`.
        (b"/a?b=1&c=2", b"/a", Some((b"b=1&c=2", b'&'))),
        (b"/a?b;c", b"/a", Some((b"b;c", b'&'))),
        (b"/a??", b"/a", Some((b"?", b'&'))),
        (b"?a=1", b"", Some((b"a=1", b'&'))),
        (b"/a?;b=1;c=2", b"/a", Some((b";b=1;c=2", b'&'))),
        // A `;` and a name.
        (b"/a;b=1&c=2", b"/a", Some((b"b=1&c=2", b'&'))),
        (b"/a;b=1;c=2", b"/a", Some((b"b=1;c=2", b';'))),
        (b"/a;b=1;c=2&d=3", b"/a", Some((b"b=1;c=2&d=3", b';'))),
        (b"/a;b=1", b"/a", Some((b"b=1", b'&'))),
        (b"/a;b=1;", b"/a", Some((b"b=1;", b'&'))),
        (b"/a;=1", b"/a", Some((b"=1", b'&'))),
        (b"/a;aZ0_*-=1", b"/a", Some((b"aZ0_*-=1", b'&'))),
        // A `;` and something else.
        (b"/a;x/b?c=1", b"/a;x/b?c=1", None),
        (b"/a;b.c=1?d=2", b"/a;b.c=1?d=2", None),
        (b"/a;b", b"/a;b", None),
        (b"/a;b;c=1", b"/a;b;c=1", None),
        // Only what comes before the first NUL byte is looked at.
        (b"/a\0?b=1", b"/a\0?b=1", None),
        (b"/a\0;b=1", b"/a\0;b=1", None),
        (b"/a?\0b=1", b"/a", Some((b"\0b=1", b'&'))),
    ];
    for (uri, base, rest) in rows {
        assert_eq!(uri_parts(uri), (base, rest), "{}", uri.escape_ascii());
    }
}
