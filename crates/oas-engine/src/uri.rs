//! Divides the URI into parts.

/// The base, and the rest with the separator of its parameters.
///
/// `docs/behaviour/request.md` has the table.
pub fn uri_parts(uri: &[u8]) -> (&[u8], Option<(&[u8], u8)>) {
    let text = uri.split(|byte| *byte == 0).next().unwrap_or_default();
    let Some(at) = text.iter().position(|byte| b"?;".contains(byte)) else {
        return (uri, None);
    };
    let (base, rest) = uri.split_at_checked(at).unwrap_or((uri, b""));
    match rest {
        [_] => (base, None),
        [b';', rest @ ..] => match separator_after_name(rest) {
            Some(separator) => (base, Some((rest, separator))),
            None => (uri, None),
        },
        [_, rest @ ..] => (base, Some((rest, b'&'))),
        [] => (uri, None),
    }
}

/// `None` if the text does not begin with a name and a `=`.
fn separator_after_name(rest: &[u8]) -> Option<u8> {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"_*-".contains(byte);
    let end = rest.iter().position(|byte| !is_name(byte))?;
    let value = rest.get(end..)?.strip_prefix(b"=")?;
    // A separator at the end divides nothing.
    let (_, before_last) = value.split_last().unwrap_or((&0, b""));
    let separator = before_last.iter().find(|byte| b"&;".contains(byte));
    Some(separator.copied().unwrap_or(b'&'))
}

/// The segments of a path. `None` if it has no `/`. One `/` at the start begins no segment.
pub(crate) fn segments(path: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    let has_slash = path.contains(&b'/');
    let path = path.strip_prefix(b"/").unwrap_or(path);
    has_slash.then(|| path.split(|byte| *byte == b'/'))
}

/// The referer without its scheme, and without its host if that is the host of the request.
pub(crate) fn referer_path<'a>(referer: &'a [u8], host: &[u8]) -> &'a [u8] {
    let start = referer.windows(3).position(|bytes| bytes == b"://");
    let rest = start
        .and_then(|at| referer.get(at.checked_add(3)?..))
        .unwrap_or(referer);
    match rest.strip_prefix(host) {
        Some(path) if path.starts_with(b"/") => path,
        _ => rest,
    }
}
