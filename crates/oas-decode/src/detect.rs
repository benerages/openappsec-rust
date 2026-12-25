//! Recognises formats and small encodings in a value.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::{Budget, Endian, FileType, LimitKind, Stats};

/// How many bytes `looks_like_json` looks at.
const JSON_BYTES: usize = 16;
/// `prefixed_json` looks for the end of the prefix in so many bytes.
const JSON_PREFIX_BYTES: usize = 32;
/// The value of a parameter has at least so many bytes from its `{` on.
const JSON_PARAM_BYTES: usize = 8;
/// The start of a file lies in so many bytes.
const FILE_START_BYTES: usize = 64;
/// A file has at least so many bytes.
const FILE_BYTES: usize = 16;
const PDF_START: &[u8] = b"%PDF-";
/// Words around the operator of a name have at most so many bytes.
const NOSQL_WORD_BYTES: u8 = 48;

/// True if there is a `%` and all bytes can be in a URL. Only the last escape can be cut off.
pub fn is_url_encoded(value: &[u8]) -> bool {
    let mut state = Escape::Outside;
    let mut found = false;
    for byte in value {
        state = match (state, byte) {
            (Escape::Outside | Escape::First, b'%') => {
                found = true;
                Escape::First
            }
            (Escape::Outside, byte) if is_url_byte(*byte) => Escape::Outside,
            (Escape::First, byte) if byte.is_ascii_hexdigit() => Escape::Second(*byte),
            (Escape::Second(_), byte) if byte.is_ascii_hexdigit() => Escape::Outside,
            _ => return false,
        };
    }
    found
}

/// Where a text with percent escapes stands.
#[derive(Clone, Copy)]
enum Escape {
    Outside,
    /// After `%`.
    First,
    /// After `%` and this digit.
    Second(u8),
}

fn is_url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b".-_~!*'();:@&=+$,/?#[]".contains(&byte)
}

/// White space, also VT, which `is_ascii_whitespace` does not have.
pub(crate) fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn trim_space(value: &[u8]) -> &[u8] {
    skip_while(value, is_space)
}

/// What is left after the bytes at the start for which `is` is true.
pub(crate) fn skip_while(value: &[u8], is: impl Fn(u8) -> bool) -> &[u8] {
    let end = value.iter().position(|byte| !is(*byte));
    end.and_then(|end| value.get(end..)).unwrap_or_default()
}

/// Like `skip_while`, for at least one byte.
pub(crate) fn skip_some(value: &[u8], is: impl Fn(u8) -> bool) -> Option<&[u8]> {
    let rest = skip_while(value, is);
    (rest.len() < value.len()).then_some(rest)
}

fn has(value: &[u8], part: &[u8]) -> bool {
    value.windows(part.len()).any(|window| window == part)
}

/// Tests the first 16 bytes. Brackets can stay open.
pub fn looks_like_json(value: &[u8]) -> bool {
    if value.len() < 2 {
        return false;
    }
    let mut state = Json::Start;
    // Whether quotes are written as `%22`.
    let mut encoded = false;
    let (mut braces, mut brackets) = (0_i32, 0_i32);
    let mut at = 0_usize;
    while at < JSON_BYTES
        && let Some((&byte, rest)) = value.get(at..).and_then(<[u8]>::split_first)
    {
        // For UTF-16.
        if byte == 0 {
            at = at.saturating_add(1);
            continue;
        }
        if let Json::Text { first, end } = state {
            let quote = match byte {
                b'"' => first || !is_escaped(value, at),
                b'%' => encoded && rest.starts_with(b"22"),
                _ => false,
            };
            state = match (quote, end) {
                (true, TextEnd::Name) => Json::NameEnd,
                (true, TextEnd::Text) => Json::TextEnd,
                (false, _) => Json::Text { first: false, end },
            };
            at = at.saturating_add(if quote && byte == b'%' { 3 } else { 1 });
            continue;
        }
        let Some((next, length)) = state.next(byte, rest) else {
            return false;
        };
        if matches!(next, Json::Text { .. }) && byte == b'%' {
            encoded = true;
        }
        match byte {
            b'{' => braces = braces.saturating_add(1),
            b'}' => braces = braces.saturating_sub(1),
            b'[' => brackets = brackets.saturating_add(1),
            b']' => brackets = brackets.saturating_sub(1),
            _ => {}
        }
        state = next;
        at = at.saturating_add(length);
    }
    braces >= 0 && brackets >= 0
}

/// True if there is a backslash before `at` and none before that.
fn is_escaped(value: &[u8], at: usize) -> bool {
    let is_backslash = |back| {
        let at = at.checked_sub(back);
        at.and_then(|at| value.get(at)) == Some(&b'\\')
    };
    is_backslash(1) && !is_backslash(2)
}

/// What `looks_like_json` read last.
#[derive(Clone, Copy)]
enum Json {
    Start,
    ObjectStart,
    ArrayStart,
    /// The end of an object or array.
    End,
    Number,
    /// A word, or white space after a number.
    Scalar,
    /// Inside a string or name. `first`: nothing of it was read yet.
    Text {
        first: bool,
        end: TextEnd,
    },
    TextEnd,
    NameEnd,
    Comma,
    Colon,
}

#[derive(Clone, Copy)]
enum TextEnd {
    Text,
    Name,
}

impl Json {
    /// The state after `byte`, and how many bytes belong to it. `None`: it does not fit.
    fn next(self, byte: u8, rest: &[u8]) -> Option<(Self, usize)> {
        let one = |state| Some((state, 1));
        let text = |end| quote(byte, rest).map(|length| (Self::Text { first: true, end }, length));
        match (self, byte) {
            // A leading space is an error.
            (Self::Start, b'{') => one(Self::ObjectStart),
            (Self::Start, b'[') => one(Self::ArrayStart),
            (Self::Start, _) => None,
            (Self::Number, _) if is_space(byte) => one(Self::Scalar),
            (_, _) if is_space(byte) => one(self),

            (Self::ObjectStart, b'}') => one(Self::End),
            (Self::ObjectStart, _) => text(TextEnd::Name),

            (Self::ArrayStart | Self::Colon, b']') => one(Self::End),
            (Self::ArrayStart | Self::Colon | Self::Comma, b'{') => one(Self::ObjectStart),
            (Self::ArrayStart | Self::Colon | Self::Comma, b'[') => one(Self::ArrayStart),
            (Self::ArrayStart | Self::Colon | Self::Comma, _) => {
                if is_number(byte, rest) {
                    return one(Self::Number);
                }
                let word = word(byte, rest).map(|length| (Self::Scalar, length));
                word.or_else(|| text(TextEnd::Text))
            }

            (Self::End, b'{') => one(Self::ObjectStart),
            (Self::End, b'[') => one(Self::ArrayStart),
            (Self::TextEnd | Self::NameEnd, b':') => one(Self::Colon),
            (Self::End | Self::Number | Self::Scalar | Self::TextEnd, b',') => one(Self::Comma),
            (Self::End | Self::Number | Self::Scalar | Self::TextEnd, b']' | b'}') => {
                one(Self::End)
            }

            (Self::Number, _) => number(byte, rest).map(|length| (Self::Number, length)),
            _ => None,
        }
    }
}

/// The length of a quote that is written as `"` or `%22`. At the end of the value, the beginning
/// of `%22` is enough.
fn quote(byte: u8, rest: &[u8]) -> Option<usize> {
    match (byte, rest) {
        (b'"', _) | (b'%', []) => Some(1),
        (b'%', b"2") => Some(2),
        (b'%', [b'2', b'2', ..]) => Some(3),
        _ => None,
    }
}

/// Whether a number starts here.
fn is_number(byte: u8, rest: &[u8]) -> bool {
    byte.is_ascii_digit() || byte == b'-' && rest.first().is_none_or(u8::is_ascii_digit)
}

/// The length of the next part of a number.
fn number(byte: u8, rest: &[u8]) -> Option<usize> {
    match (byte, rest) {
        (b'0'..=b'9', _) | (b'.' | b'e' | b'E', []) | (b'.', [b'0'..=b'9', ..]) => Some(1),
        (b'e' | b'E', [b'0'..=b'9' | b'+' | b'-', b'0'..=b'9', ..]) => Some(2),
        _ => None,
    }
}

/// The length of `true`, `false` or `null`. At the end of the value, a beginning is enough.
fn word(byte: u8, rest: &[u8]) -> Option<usize> {
    let word: &[u8] = match byte {
        b't' => b"rue",
        b'f' => b"alse",
        b'n' => b"ull",
        _ => return None,
    };
    let fits = rest.starts_with(word) || word.starts_with(rest);
    fits.then(|| word.len().min(rest.len()).saturating_add(1))
}

/// `^"{\s*\\"\w+\\"\s*:\s*\\"["\w]`
pub fn is_screened_json(value: &[u8]) -> bool {
    let first = || {
        let name = trim_space(value.strip_prefix(b"\"{")?).strip_prefix(b"\\\"")?;
        let colon = trim_space(skip_some(name, is_word)?.strip_prefix(b"\\\"")?);
        let text = trim_space(colon.strip_prefix(b":")?).strip_prefix(b"\\\"")?;
        text.first()
    };
    first().is_some_and(|byte| *byte == b'"' || is_word(*byte))
}

pub fn is_sensor_data(value: &[u8]) -> bool {
    value.starts_with(b"{\"sensor_data\":\"")
}

/// `^(N;)|^([ibdsOoCcRra]:\d+)`
pub fn is_php(value: &[u8]) -> bool {
    match value {
        [b'N', b';', ..] => true,
        [kind, b':', b'0'..=b'9', ..] => b"ibdsOoCcRra".contains(kind),
        _ => false,
    }
}

/// `{[^"]+:.+\|[^\|]+}` for the whole value, where `.` is any byte.
pub fn is_confluence(value: &[u8]) -> bool {
    let Some(inner) = value
        .strip_prefix(b"{")
        .and_then(|value| value.strip_suffix(b"}"))
    else {
        return false;
    };
    // The last group has no `|`, so the last one in the value comes before it. Of the colons, the
    // first one with a byte before it leaves the most room.
    let colon = inner.iter().skip(1).position(|byte| *byte == b':');
    let pipe = inner.iter().rposition(|byte| *byte == b'|');
    let (Some(colon), Some(pipe)) = (colon.map(|at| at.saturating_add(1)), pipe) else {
        return false;
    };
    pipe > colon.saturating_add(1)
        && pipe.saturating_add(1) < inner.len()
        && !inner.iter().take(colon).any(|byte| *byte == b'"')
}

/// Where the JSON starts after its prefix.
pub fn prefixed_json(value: &[u8]) -> Option<usize> {
    if value.len() < 4 {
        return None;
    }
    let places = value.len().min(JSON_PREFIX_BYTES).saturating_sub(2);
    let mut pairs = value.windows(2).take(places);
    let at = pairs.position(|pair| pair == b"-{")?;
    Some(at.saturating_add(1))
}

/// Name and value of `name={...`. Outer `None`: no match. Inner `None`: match with an empty name
/// and value.
///
/// `\A[^<>{};,&\?\|=\s]+=[{\[][^;",}\]]*[,:"].+[\s\S]`
pub fn json_param(value: &[u8]) -> Option<Option<(&[u8], &[u8])>> {
    let name_byte = |byte| !b"<>{};,&?|=".contains(&byte) && !is_space(byte);
    let start = skip_some(value, name_byte)?.strip_prefix(b"=")?;
    let [b'{' | b'[', text @ ..] = start else {
        return None;
    };
    // A colon can be in the text before the separator, so each one can be the separator. After it
    // comes a byte that is no line feed, and any other byte.
    let end = text.iter().position(|byte| b";\",}]".contains(byte));
    let end = end.unwrap_or(text.len());
    let is_separator = |at: usize, byte: u8| match byte {
        b':' => at < end,
        b',' | b'"' => at == end,
        _ => false,
    };
    let mut triples = text.windows(3).enumerate().take(end.saturating_add(1));
    triples.find(|(at, triple)| {
        matches!(triple, [byte, after, _] if is_separator(*at, *byte) && *after != b'\n')
    })?;

    let Some(brace) = value.iter().position(|byte| *byte == b'{') else {
        return Some(None);
    };
    let (name, param) = value.split_at_checked(brace)?;
    let (_, name) = name.split_last()?;
    (param.len() >= JSON_PARAM_BYTES).then_some(Some((name, param)))
}

/// Where the query string of a URL starts. `stats` are those of the value with decoded HTML
/// entities.
pub fn query_offset(value: &[u8], stats: &Stats) -> Option<usize> {
    let rest = if stats.slash && stats.equal && value.len() > 1 && value.starts_with(b"/") {
        let is_name = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
        let rest = skip_while(value.get(1..)?, is_name);
        let skipped = usize::from(stats.colon && value.len() > 7);
        rest.get(skipped..)?
    } else if stats.colon && stats.slash && value.len() > 7 {
        let host = value.strip_prefix(b"http://");
        let host = host.or_else(|| value.strip_prefix(b"https://"))?;
        let is_host = |byte: u8| byte.is_ascii_alphanumeric() || b".:@_-".contains(&byte);
        let rest = skip_while(host, is_host);
        rest.starts_with(b"/").then_some(rest)?
    } else {
        return None;
    };
    let end = rest.iter().position(|byte| matches!(byte, b'?' | 0))?;
    let query = rest.get(end..)?.strip_prefix(b"?")?;
    value.len().checked_sub(query.len())
}

/// Contains `%c0` in any case.
pub fn has_bare_utf8(value: &[u8]) -> bool {
    has_escape(value, b'0')
}

/// Contains `%c1` in any case.
pub fn has_bad_utf8(value: &[u8]) -> bool {
    has_escape(value, b'1')
}

/// Contains `%c` in any case and then `digit`.
fn has_escape(value: &[u8], digit: u8) -> bool {
    // Nearly always there is none, and to look at all bytes is faster than to stop at the first.
    value.windows(3).fold(false, |has, bytes| {
        has | matches!(bytes, [b'%', b'c' | b'C', last] if *last == digit)
    })
}

/// Contains `\w{1,48}\s*[\[\{\(]\s*\$\w{1,48}\s*[\]\}\)]`.
pub fn is_nosql_key(name: &[u8]) -> bool {
    let mut state = Operator::None;
    for &byte in name {
        state = match (state, byte) {
            (Operator::Dollar, byte) if is_word(byte) => Operator::Name(1),
            (Operator::Name(length), byte) if is_word(byte) && length < NOSQL_WORD_BYTES => {
                Operator::Name(length.saturating_add(1))
            }
            // Only the last 48 bytes of the first word count, so it can have any length.
            (_, byte) if is_word(byte) => Operator::Word,
            (Operator::Name(_) | Operator::NameEnd, b']' | b'}' | b')') => return true,
            // The operator can also be the first word of the next one.
            (Operator::Word | Operator::Name(_) | Operator::NameEnd, b'[' | b'{' | b'(') => {
                Operator::Open
            }
            (Operator::Open, b'$') => Operator::Dollar,
            (Operator::Name(_) | Operator::NameEnd, byte) if is_space(byte) => Operator::NameEnd,
            (Operator::Word | Operator::Open, byte) if is_space(byte) => state,
            _ => Operator::None,
        };
    }
    false
}

/// What `is_nosql_key` read last.
#[derive(Clone, Copy)]
enum Operator {
    None,
    /// A word, or white space after it.
    Word,
    /// The bracket, or white space after it.
    Open,
    Dollar,
    /// So many bytes after the `$`.
    Name(u8),
    /// White space after the name.
    NameEnd,
}

const HTML_TAGS: &str = "\
    a abbr acronym address applet embed object area article aside audio b base basefont bdi bdo big \
    blockquote body br button canvas caption center cite code col colgroup datalist dd del details dfn \
    dialog dir ul div dl dt em fieldset figcaption figure font footer form frame frameset h1 h6 head \
    header hr html i iframe img input ins kbd keygen label legend li link main map mark menu menuitem \
    meta meter nav noframes noscript ol optgroup option output p param pre progress q rp rt ruby s samp \
    script section select small source video span strike strong style sub summary sup table tbody td \
    textarea tfoot th thead time title tr track tt u var wbr event-source math svg h2 h3 h4 h5
";

/// `value` is the text after `<`.
pub fn starts_with_html_tag(value: &[u8]) -> bool {
    let is_tag_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    let rest = skip_while(value, is_tag_byte);
    let name = value.strip_suffix(rest).unwrap_or_default();
    rest.first()
        .is_some_and(|byte| is_space(*byte) || matches!(byte, b'>' | b'/'))
        && HTML_TAGS
            .split_ascii_whitespace()
            .any(|tag| tag.as_bytes().eq_ignore_ascii_case(name))
}

/// Whether version, public id, charset and length of the string table can be read.
pub fn is_wbxml(value: &[u8]) -> bool {
    let Some((1..=3, rest)) = value.split_first() else {
        return false;
    };
    let table = || {
        let (_, rest) = mb_u32(rest)?;
        let (charset, rest) = mb_u32(rest)?;
        matches!(charset, 0 | 3..=12 | 17 | 106 | 1000 | 1015 | 2026).then_some(())?;
        mb_u32(rest)
    };
    table().is_some_and(|(length, rest)| {
        usize::try_from(length).is_ok_and(|length| length <= rest.len())
    })
}

/// A number of up to 5 bytes with 7 bits each, and the bytes after it.
fn mb_u32(value: &[u8]) -> Option<(u32, &[u8])> {
    let last = value.iter().take(5).position(|byte| byte & 0x80 == 0)?;
    let (number, rest) = value.split_at_checked(last.saturating_add(1))?;
    // The highest bits are lost.
    let add = |sum: u32, byte: &u8| sum << 7 | u32::from(byte & 0x7F);
    Some((number.iter().fold(0, add), rest))
}

pub fn file_type(value: &[u8]) -> Option<FileType> {
    let types: [(FileType, &[u8]); 3] = [
        (FileType::Png, b"\x89PNG\r\n\x1a\n"),
        (FileType::Jpeg, b"\xff\xd8\xff"),
        (FileType::Pdf, PDF_START),
    ];
    let start = first_bytes(value);
    let (kind, at) = types.into_iter().find_map(|(kind, header)| {
        let at = start.windows(header.len()).position(|part| part == header);
        Some((kind, at?))
    })?;
    (value.len().saturating_sub(at) >= FILE_BYTES).then_some(kind)
}

pub fn has_pdf_header(value: &[u8]) -> bool {
    value.len() >= 10 && has(first_bytes(value), PDF_START)
}

/// The part of a value in which a file starts.
fn first_bytes(value: &[u8]) -> &[u8] {
    value.get(..FILE_START_BYTES).unwrap_or(value)
}

/// Names with their `;` and values in hexadecimal. Their order counts.
const ENTITIES: &str = "\
    Tab;9 NewLine;A nbsp;A0 NonBreakingSpace;A0 excl;21 num;23 dollar;24 percnt;25 lpar;28 rpar;29 ast;2A \
    midast;2A plus;2B comma;2C period;2E sol;2F colon;3A semi;3B iexcl;A1 cent;A2 pound;A3 curren;A4 yen;A5 \
    brvbar;A6 sect;A7 uml;A8 copy;A9 ordf;AA laquo;AB not;AC shy;AD reg;AE macr;AF deg;B0 plusmn;B1 sup2;B2 \
    sup3;B3 acute;B4 micro;B5 para;B6 middot;B7 cedil;B8 sup1;B9 ordm;BA raquo;BB frac14;BC frac12;BD frac34;BE \
    iquest;BF Agrave;C0 Aacute;C1 Acirc;C2 Atilde;C3 Auml;C4 Aring;C5 AElig;C6 Ccedil;C7 Egrave;C8 Eacute;C9 \
    Ecirc;CA Euml;CB Igrave;CC Iacute;CD Icirc;CE Iuml;CF ETH;D0 Ntilde;D1 Ograve;D2 Oacute;D3 Ocirc;D4 Otilde;D5 \
    Ouml;D6 times;D7 Oslash;D8 Ugrave;D9 Uacute;DA Ucirc;DB Uuml;DC Yacute;DD THORN;DE szlig;DF agrave;E0 \
    aacute;E1 acirc;E2 atilde;E3 auml;E4 aring;E5 aelig;E6 ccedil;E7 egrave;E8 eacute;E9 ecirc;EA euml;EB \
    igrave;EC iacute;ED icirc;EE iuml;EF eth;F0 ntilde;F1 ograve;F2 oacute;F3 ocirc;F4 otilde;F5 ouml;F6 divide;F7 \
    oslash;F8 ugrave;F9 uacute;FA ucirc;FB uuml;FC yacute;FD thorn;FE yuml;FF quot;22 amp;26 lt;3C LT;3C equals;3D \
    gt;3E GT;3E quest;3F commat;40 lsqb;5B lback;5B bsol;5C rsqb;5D rbrack;5D Hat;5E lowbar;5F grave;60 \
    DiacriticalGrave;60 lcub;7B lbrace;7B verbar;7C vert;7C VerticalLine;7C rcub;7D rbrace;7D apos;27 OElig;152 \
    oelig;153 Scaron;160 scaron;161 Yuml;178 circ;2C6 tilde;2DC ensp;2002 emsp;2003 emsp13;2004 emsp14;2005 \
    numsp;2007 puncsp;2008 thinsp;2009 ThinSpace;2009 hairsp;200A VeryThinSpace;200A ZeroWidthSpace;200B \
    NegativeVeryThinSpace;200B NegativeThinSpace;200B NegativeMediumSpace;200B NegativeThickSpace;200B zwnj;200C \
    zwj;200D lrm;200E rlm;200F hyphen;2010 dash;2010 ndash;2013 mdash;2014 horbar;2015 Verbar;2016 Vert;2016 \
    lsquo;2018 OpenCurlyQuote;2018 rsquo;2019 rsquor;2019 CloseCurlyQuote;2019 lsquor;201A sbquo;201A ldquo;201C \
    OpenCurlyDoubleQuote;201C rdquo;201D rdquor;201D CloseCurlyDoubleQuote;201D ldquor;201E bdquo;201E dagger;2020 \
    Dagger;2021 permil;2030 lsaquo;2039 rsaquo;203A euro;20AC fnof;192 Alpha;391 Beta;392 Gamma;393 Delta;394 \
    Epsilon;395 Zeta;396 Eta;397 Theta;398 Iota;399 Kappa;39A Lambda;39B Mu;39C Nu;39D Xi;39E Omicron;39F Pi;3A0 \
    Rho;3A1 Sigma;3A3 Tau;3A4 Upsilon;3A5 Phi;3A6 Chi;3A7 Psi;3A8 Omega;3A9 alpha;3B1 beta;3B2 gamma;3B3 delta;3B4 \
    epsilon;3B5 zeta;3B6 eta;3B7 theta;3B8 iota;3B9 kappa;3BA lambda;3BB mu;3BC nu;3BD xi;3BE omicron;3BF pi;3C0 \
    rho;3C1 sigmaf;3C2 sigma;3C3 tau;3C4 upsilon;3C5 phi;3C6 chi;3C7 psi;3C8 omega;3C9 thetasym;3D1 upsih;3D2 \
    piv;3D6 bull;2022 hellip;2026 prime;2032 Prime;2033 oline;203E frasl;2044 MediumSpace;205F NoBreak;2060 \
    ApplyFunction;80D af;80D it;2062 InvisibleTimes;2062 ic;2063 InvisibleComma;2063 weierp;2118 image;2111 \
    real;211C trade;2122 alefsym;2135 larr;2190 uarr;2191 rarr;2192 darr;2193 harr;2194 crarr;21B5 lArr;21D0 \
    uArr;21D1 rArr;21D2 dArr;21D3 hArr;21D4 forall;2200 part;2202 exist;2203 empty;2205 nabla;2207 isin;2208 \
    notin;2209 ni;220B prod;220F sum;2211 minus;2212 lowast;2217 radic;221A prop;221D infin;221E ang;2220 and;2227 \
    or;2228 cap;2229 cup;222A int;222B there4;2234 sim;223C cong;2245 asymp;2248 ne;2260 equiv;2261 le;2264 \
    ge;2265 sub;2282 sup;2283 nsub;2284 sube;2286 supe;2287 oplus;2295 otimes;2297 perp;22A5 sdot;22C5 lceil;2308 \
    rceil;2309 lfloor;230A rfloor;230B lang;2329 rang;232A loz;25CA spades;2660 clubs;2663 hearts;2665 diams;2666
";

#[derive(Clone, Copy)]
struct Entity {
    /// With its `;`.
    name: &'static [u8],
    code: u16,
}

/// The entities by the first letter of their names, each list in the order of the table.
static ENTITIES_BY_LETTER: LazyLock<BTreeMap<u8, Vec<Entity>>> = LazyLock::new(|| {
    let mut letters = BTreeMap::<u8, Vec<Entity>>::new();
    for entry in ENTITIES.split_ascii_whitespace() {
        let name_end = entry.find(';').map_or(0, |at| at.saturating_add(1));
        if let Some((name, code)) = entry.split_at_checked(name_end)
            && let Ok(code) = u16::from_str_radix(code, 16)
            && let Some(letter) = name.bytes().next()
        {
            let name = name.as_bytes();
            letters
                .entry(letter)
                .or_default()
                .push(Entity { name, code });
        }
    }
    letters
});

/// Where `decode_entities` stands. The input from the `&` on is not in the output yet.
#[derive(Clone, Copy)]
enum Reference {
    Outside,
    /// After `&`.
    Start,
    /// The candidates have the bytes after the `&`, which are so many. `last` was looked at last.
    Named {
        matched: usize,
        last: Entity,
    },
    /// After `&#`.
    Number,
    Digits {
        radix: u16,
        value: u16,
        /// Whether there was a digit.
        any: bool,
    },
}

/// Clears `out` first. The result is never longer than `value`.
///
/// A name does not have to be the one in the value: of the names that begin like it, the last one
/// of the table counts.
pub fn decode_entities(value: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(value.len());
    let mut state = Reference::Outside;
    // Where the `&` is.
    let mut mark = 0;
    let mut candidates = Vec::<Entity>::new();
    for (at, &byte) in value.iter().enumerate() {
        // Until and with this byte.
        let source = value.get(mark..=at).unwrap_or_default();
        let before = source.split_last().map_or(&[][..], |(_, before)| before);
        state = match state {
            Reference::Outside if byte == b'&' => Reference::Start,
            Reference::Outside => {
                out.push(byte);
                Reference::Outside
            }
            Reference::Start if byte == b'#' => Reference::Number,
            Reference::Start => {
                candidates.clear();
                candidates.extend(ENTITIES_BY_LETTER.get(&byte).into_iter().flatten());
                if let Some(last) = candidates.last() {
                    let (matched, last) = (1, *last);
                    Reference::Named { matched, last }
                } else {
                    out.extend_from_slice(source);
                    Reference::Outside
                }
            }
            Reference::Named { matched, last } => {
                let last = candidates.last().copied().unwrap_or(last);
                candidates.retain(|entity| entity.name.get(matched) == Some(&byte));
                if candidates.is_empty() {
                    out.extend_from_slice(source);
                    Reference::Outside
                } else if byte == b';' {
                    push_utf8(last.code, out);
                    Reference::Outside
                } else {
                    let matched = matched.saturating_add(1);
                    Reference::Named { matched, last }
                }
            }
            Reference::Number => match byte {
                b'x' | b'X' => Reference::Digits {
                    radix: 16,
                    value: 0,
                    any: false,
                },
                b'0'..=b'9' => Reference::Digits {
                    radix: 10,
                    value: u16::from(byte & 0x0F),
                    any: true,
                },
                b'&' => {
                    out.extend_from_slice(before);
                    Reference::Start
                }
                _ => {
                    out.extend_from_slice(source);
                    Reference::Outside
                }
            },
            Reference::Digits { radix, value, any } => {
                if let Some(digit) = char::from(byte).to_digit(radix.into()) {
                    let digit = u16::try_from(digit).unwrap_or_default();
                    Reference::Digits {
                        radix,
                        value: value.wrapping_mul(radix).wrapping_add(digit),
                        any: true,
                    }
                } else {
                    if any {
                        push_utf8(value, out);
                    } else {
                        out.extend_from_slice(before);
                    }
                    if byte == b'&' {
                        Reference::Start
                    } else {
                        if byte != b';' || !any {
                            out.push(byte);
                        }
                        Reference::Outside
                    }
                }
            }
        };
        if matches!(state, Reference::Start) {
            mark = at;
        }
    }
    match state {
        Reference::Outside => {}
        Reference::Named { matched, last } => {
            out.push(b'&');
            out.extend_from_slice(last.name.get(..matched).unwrap_or_default());
        }
        Reference::Digits {
            value, any: true, ..
        } => push_utf8(value, out),
        Reference::Start | Reference::Number | Reference::Digits { any: false, .. } => {
            out.extend_from_slice(value.get(mark..).unwrap_or_default());
        }
    }
}

/// Decodes `%XX`, and `+` if `plus` is set. Clears `out` first.
pub fn unquote(value: &[u8], plus: bool, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(value.len());
    let mut state = Escape::Outside;
    for &byte in value {
        state = match (state, byte) {
            (Escape::Outside, b'%') => Escape::First,
            (Escape::Outside, b'+') if plus => {
                out.push(b' ');
                Escape::Outside
            }
            (Escape::First, byte) if byte.is_ascii_hexdigit() => Escape::Second(byte),
            (Escape::Second(high), byte) if byte.is_ascii_hexdigit() => {
                out.push(hex(high) << 4 | hex(byte));
                Escape::Outside
            }
            // No escape: it stays, and a `%` begins the next one.
            (state, byte) => {
                push_escape(state, out);
                if byte == b'%' {
                    Escape::First
                } else {
                    out.push(byte);
                    Escape::Outside
                }
            }
        };
    }
    push_escape(state, out);
}

/// Writes the beginning of an escape as it was read.
fn push_escape(state: Escape, out: &mut Vec<u8>) {
    match state {
        Escape::Outside => {}
        Escape::First => out.push(b'%'),
        Escape::Second(high) => out.extend([b'%', high]),
    }
}

/// The value of a hexadecimal digit.
fn hex(digit: u8) -> u8 {
    let value = char::from(digit).to_digit(16);
    value
        .and_then(|value| u8::try_from(value).ok())
        .unwrap_or_default()
}

/// Leaves out the byte order mark. Surrogates are not joined, each one gives three bytes. If the
/// length is odd, the last byte is a unit of its own.
///
/// Counts the value as work and the text as output.
pub fn utf16_to_utf8(
    value: &[u8],
    endian: Endian,
    budget: &mut Budget,
) -> Result<Vec<u8>, LimitKind> {
    budget.work(value.len())?;
    let mark: &[u8] = match endian {
        Endian::Big => b"\xfe\xff",
        Endian::Little => b"\xff\xfe",
    };
    let mut out = Vec::with_capacity(value.len());
    for unit in value.strip_prefix(mark).unwrap_or(value).chunks(2) {
        let code = match (unit, endian) {
            ([high, low], Endian::Big) | ([low, high], Endian::Little) => {
                u16::from_be_bytes([*high, *low])
            }
            _ => unit.first().copied().map_or(0, u16::from),
        };
        push_utf8(code, &mut out);
    }
    budget.output(out.len())?;
    Ok(out)
}

/// Writes a code point with 1 to 3 bytes, also a surrogate.
fn push_utf8(code: u16, out: &mut Vec<u8>) {
    // The mask leaves 6 bits, the shifts leave at most 5 and 4.
    let tail = |bits: u16| (bits & 0x3F) as u8 | 0x80;
    match code {
        0..=0x7F => out.push(code as u8),
        0x80..=0x7FF => out.extend([(code >> 6) as u8 | 0xC0, tail(code)]),
        _ => out.extend([(code >> 12) as u8 | 0xE0, tail(code >> 6), tail(code)]),
    }
}
