//! Differences in HTML.
//!
//! The parser of C++ builds a tree. It adds elements that are missing, moves others, and can stop
//! before the end. That changes where a text ends and what an empty element gives, but not which
//! text there is. To say exactly what C++ reports, this module would need the same parser. So it
//! compares words, and not whole values as the other modules do.
//!
//! The difference is explained only if all of this holds:
//!
//! - The decoder found exactly what [`find`] finds, in the same order. `rules.rs` checks this for
//!   every module, before it asks for an explanation.
//! - Every word of every value of C++, cut at white space, occurs in a value of [`find`]. If one is
//!   missing, nothing is explained.
//! - If C++ reports an error, [`find`] does too.
//!
//! A word of the decoder that C++ does not have is no fault: it is in the input, as [`find`] says.

use std::collections::BTreeSet;

use crate::compare::fields::Found;
use crate::compare::{Allowed, Args, Compared, Field};

const STRUCTURE: &str = "html-structure";

pub(crate) const IDS: &[&str] = &[STRUCTURE];

const PATH: &[u8] = b"html";

pub(crate) fn explain(c: &Compared<'_>, allowed: &Allowed) -> BTreeSet<&'static str> {
    let is_explained = allowed.contains(STRUCTURE)
        && find(c.args, c.input).is_some_and(|found| {
            !(c.cpp_error && found.is_complete) && has_all_words(&found.fields, c.cpp)
        });
    is_explained.then_some(STRUCTURE).into_iter().collect()
}

/// Whether every word of `cpp` occurs in a value of `found`.
fn has_all_words(found: &[Field], cpp: &[Field]) -> bool {
    let words = |field: &'_ Field| -> Vec<Vec<u8>> {
        let words = field.1.split(is_space);
        words.map(<[u8]>::to_vec).collect()
    };
    // Nearly every word is a whole one on both sides, and this is faster than to look into all
    // values.
    let whole: BTreeSet<_> = found.iter().flat_map(words).collect();
    let occurs = |word: &Vec<u8>| {
        word.is_empty()
            || whole.contains(word)
            || whole
                .iter()
                .any(|w| w.windows(word.len()).any(|w| w == word))
    };
    cpp.iter()
        .all(|field| field.0 == PATH && words(field).iter().all(occurs))
}

fn is_space(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// What the decoder must find, found without it.
pub(crate) fn find(_args: &Args, input: &[u8]) -> Option<Found> {
    let mut page = Page {
        rest: input,
        fields: Vec::new(),
        is_complete: true,
        open: Vec::new(),
        loose: Vec::new(),
        had_tag: false,
    };
    if input.len() > 4 {
        // A `<` that begins nothing is text, but not as the first byte.
        if let [b'<', next, ..] = input
            && !next.is_ascii_alphabetic()
            && !b"/!?".contains(next)
        {
            page.wrong();
            page.take(1);
        }
        while !page.rest.is_empty() {
            page.next();
        }
        while !page.open.is_empty() {
            page.close();
        }
        if !page.loose.is_empty() {
            let text = page.loose.clone();
            page.report(text);
        }
    }
    Some(Found {
        fields: page.fields,
        is_complete: page.is_complete,
    })
}

struct Element {
    /// In lower case.
    name: Vec<u8>,
    text: Vec<u8>,
    is_parent: bool,
}

struct Page<'a> {
    rest: &'a [u8],
    fields: Vec<Field>,
    is_complete: bool,
    open: Vec<Element>,
    /// Text outside of all elements.
    loose: Vec<u8>,
    had_tag: bool,
}

impl<'a> Page<'a> {
    fn report(&mut self, value: Vec<u8>) {
        self.fields.push((PATH.to_vec(), value));
    }

    fn wrong(&mut self) {
        self.is_complete = false;
    }

    /// Takes the first `count` bytes.
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self
            .rest
            .split_at_checked(count)
            .unwrap_or((self.rest, &[]));
        self.rest = rest;
        taken
    }

    /// Takes everything before the first byte that ends it.
    fn until(&mut self, ends: impl Fn(u8) -> bool) -> &'a [u8] {
        let count = self.rest.iter().take_while(|byte| !ends(**byte)).count();
        self.take(count)
    }

    /// Takes `text` if it comes next.
    fn takes(&mut self, text: &[u8]) -> bool {
        let comes = self.rest.starts_with(text);
        if comes {
            self.take(text.len());
        }
        comes
    }

    /// Drops everything up to and with `end`.
    fn drop_past(&mut self, end: &[u8]) {
        while !self.takes(end) {
            if self.take(1).is_empty() {
                return self.wrong();
            }
        }
    }

    fn blanks(&mut self) {
        self.until(|byte| !b" \t\r\n".contains(&byte));
    }

    /// A name in lower case, empty if there is none.
    fn name(&mut self) -> Vec<u8> {
        if !self.rest.first().is_some_and(|byte| begins_name(*byte)) {
            return Vec::new();
        }
        self.until(|byte| !is_in_name(byte)).to_ascii_lowercase()
    }

    /// Reads the next tag, text or other part.
    fn next(&mut self) {
        let innermost = self.open.last().map(|element| element.name.clone());
        if let Some(name) = innermost.filter(|name| [&b"script"[..], b"style"].contains(&&name[..]))
        {
            return self.raw(&name);
        }
        match self.rest {
            [b'<', b'/', ..] => self.end_tag(),
            [b'<', b'!', b'-', b'-', ..] => {
                self.take(4);
                self.drop_past(b"-->");
            }
            [b'<', kind @ (b'!' | b'?'), after @ ..] => {
                let word = after.get(..7).unwrap_or_default().to_ascii_lowercase();
                if *kind == b'!' && word != b"doctype" {
                    self.wrong();
                }
                self.drop_past(b">");
            }
            [b'<', b'a'..=b'z' | b'A'..=b'Z', ..] => self.start_tag(),
            [b'<', ..] => {
                self.wrong();
                let sign = self.take(1).to_vec();
                self.text(&sign);
            }
            [b'&', ..] => {
                let decoded = self.reference();
                self.text(&decoded);
            }
            _ => {
                let text = self.until(|byte| b"<&".contains(&byte));
                self.plain(text);
            }
        }
    }

    /// The content of `script` or `style`.
    fn raw(&mut self, name: &[u8]) {
        let all = self.rest;
        loop {
            self.until(|byte| byte == b'<');
            let end = self.rest;
            if end.is_empty() {
                return self.plain(all);
            }
            let [b'<', b'/', after @ ..] = end else {
                self.take(1);
                continue;
            };
            let word = after.get(..name.len()).unwrap_or_default();
            if word.to_ascii_lowercase() == name {
                let before = all.len().saturating_sub(end.len());
                self.plain(all.get(..before).unwrap_or_default());
                return self.end_tag();
            }
            if after.first().is_some_and(u8::is_ascii_alphabetic) {
                self.wrong();
            }
            self.take(2);
        }
    }

    /// Text without references.
    fn plain(&mut self, text: &[u8]) {
        let mut kept = Vec::new();
        for &byte in text {
            match byte {
                b'\t' | b'\n' | b'\r' | b' '.. => kept.push(byte),
                _ => {
                    self.wrong();
                    kept.extend((byte == 0).then_some(b' '));
                }
            }
        }
        if String::from_utf8(text.to_vec()).is_err() {
            self.wrong();
        }
        self.text(&kept);
    }

    /// Adds a piece of text to the innermost element.
    fn text(&mut self, piece: &[u8]) {
        let mut piece: Vec<_> = piece.iter().copied().skip_while(is_space).collect();
        while piece.pop_if(|byte| is_space(byte)).is_some() {}
        if piece.is_empty() {
            return;
        }
        if !self.had_tag && self.open.is_empty() {
            self.open(b"p".to_vec());
        }
        match self.open.last_mut() {
            Some(element) => element.text.append(&mut piece),
            None => self.loose.append(&mut piece),
        }
    }

    fn open(&mut self, name: Vec<u8>) {
        if let Some(parent) = self.open.last_mut() {
            parent.is_parent = true;
        }
        self.open.push(Element {
            name,
            text: Vec::new(),
            is_parent: false,
        });
    }

    fn close(&mut self) {
        if let Some(element) = self.open.pop()
            && !(element.is_parent && element.text.is_empty())
        {
            self.report(element.text);
        }
    }

    fn start_tag(&mut self) {
        self.take(1);
        self.had_tag = true;
        let name = self.name();
        if !is_listed(HTML_4, &name) {
            self.wrong();
        }
        while let Some(innermost) = self.open.last()
            && CLOSED_BY
                .iter()
                .any(|(open, starts)| is_listed(open, &innermost.name) && is_listed(starts, &name))
        {
            self.close();
        }
        let is_second = [&b"html"[..], b"body"].contains(&&name[..])
            && self.open.iter().any(|element| element.name == name);
        let (values, is_whole) = self.attributes();
        if is_second {
            return self.wrong();
        }
        for value in values {
            self.report(value);
        }
        let is_empty = is_listed(EMPTY, &name);
        self.open(name);
        if is_empty || !is_whole {
            self.close();
        }
    }

    /// The values of the attributes, and whether a `>` without a slash ends the tag.
    fn attributes(&mut self) -> (Vec<Vec<u8>>, bool) {
        let mut names = BTreeSet::new();
        let mut values = Vec::new();
        loop {
            self.blanks();
            if self.takes(b">") {
                return (values, true);
            }
            if self.takes(b"/>") {
                return (values, false);
            }
            // The input ends here, or a NUL ends the tag.
            if let [] | [0, ..] = self.rest {
                self.wrong();
                return (values, false);
            }
            let name = self.name();
            if name.is_empty() {
                self.wrong();
                while !matches!(
                    self.rest,
                    [] | [0 | b' ' | b'\t' | b'\r' | b'\n' | b'>', ..] | [b'/', b'>', ..]
                ) {
                    self.take(1);
                }
                continue;
            }
            self.blanks();
            let value = if self.takes(b"=") {
                self.blanks();
                self.value()
            } else {
                Vec::new()
            };
            if names.insert(name) {
                values.push(value);
            } else {
                self.wrong();
            }
        }
    }

    fn value(&mut self) -> Vec<u8> {
        let ends: &[u8] = if self.takes(b"\"") {
            b"\""
        } else if self.takes(b"'") {
            b"'"
        } else {
            b" \t\r\n>"
        };
        let mut value = Vec::new();
        loop {
            match self.rest {
                // The tag sees the end or the NUL again.
                [] | [0, ..] => {
                    self.wrong();
                    return value;
                }
                [end, ..] if ends.contains(end) => {
                    if ends.len() == 1 {
                        self.take(1);
                    }
                    return value;
                }
                [b'&', ..] => value.extend(self.reference()),
                _ => {
                    let (char, bytes, is_valid) = self.char();
                    self.is_complete &= is_valid;
                    self.take(bytes);
                    value.extend(char.to_string().into_bytes());
                }
            }
        }
    }

    /// The next character and how many bytes it has. A byte that is not valid is the character with
    /// this number.
    fn char(&self) -> (char, usize, bool) {
        for count in 1..=4 {
            let start = self.rest.get(..count).unwrap_or_default();
            if let Some(char) = str::from_utf8(start).ok().and_then(|s| s.chars().next()) {
                return (char, count, true);
            }
        }
        let byte = self.rest.first().copied().unwrap_or_default();
        (char::from(byte), 1, false)
    }

    fn end_tag(&mut self) {
        self.take(2);
        let name = self.name();
        if name.is_empty() {
            return self.wrong();
        }
        self.had_tag = true;
        self.blanks();
        if !self.rest.starts_with(b">") {
            self.wrong();
            self.until(|byte| byte == 0 || byte == b'>');
        }
        self.takes(b">");
        let place = self.open.iter().rposition(|element| element.name == name);
        let Some(place) = place else {
            self.wrong();
            if name == b"p" {
                self.report(Vec::new());
            }
            return;
        };
        let inner = self.open.iter().skip(place).skip(1);
        if inner.clone().any(|e| rank(&e.name) > rank(&name)) {
            return self.wrong();
        }
        if inner.clone().any(|e| is_listed(NEEDS_END, &e.name)) {
            self.wrong();
        }
        while self.open.len() > place {
            self.close();
        }
    }

    /// Takes a reference and decodes it.
    fn reference(&mut self) -> Vec<u8> {
        let from = self.rest;
        self.take(1);
        if self.takes(b"#") {
            let radix = if self.rest.first().is_some_and(|x| b"xX".contains(x)) {
                16
            } else {
                10
            };
            let after_sign = self.rest;
            if radix == 16 {
                self.take(1);
            }
            let digits = self.until(|byte| !char::from(byte).is_digit(radix));
            if digits.is_empty() {
                self.wrong();
                self.rest = after_sign;
                return b"&#".to_vec();
            }
            let is_ended = self.takes(b";");
            let digits = String::from_utf8_lossy(digits);
            // A number that is too big gives an error, and is no character either.
            let char = u32::from_str_radix(&digits, radix)
                .ok()
                .and_then(char::from_u32);
            let char = char.filter(|char| match u32::from(*char) {
                9 | 10 | 13 => true,
                number => number >= 32 && number != 0xfffe && number != 0xffff,
            });
            self.is_complete &= is_ended && char.is_some();
            return char.map(String::from).unwrap_or_default().into_bytes();
        }
        let mut name = Vec::new();
        let mut is_valid = true;
        while !self.rest.is_empty() {
            let (char, bytes, is_whole) = self.char();
            let belongs = match u8::try_from(char) {
                Ok(byte) if byte.is_ascii() => {
                    begins_name(byte) || (!name.is_empty() && is_in_name(byte))
                }
                // Letters begin here, and the two signs among them are none.
                _ if char < '\u{c0}' => false,
                _ => char.is_alphabetic() || (!name.is_empty() && char.is_numeric()),
            };
            if !belongs {
                break;
            }
            is_valid &= is_whole;
            name.extend_from_slice(self.take(bytes));
        }
        if self.rest.starts_with(b";")
            && let Some(char) = named(&name)
        {
            self.take(1);
            return String::from(char).into_bytes();
        }
        self.is_complete &= !name.is_empty() && is_valid && self.rest.starts_with(b";");
        let count = name.len().saturating_add(1);
        from.get(..count).unwrap_or_default().to_vec()
    }
}

fn begins_name(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'_' | b':')
}

fn is_in_name(byte: u8) -> bool {
    begins_name(byte) || matches!(byte, b'0'..=b'9' | b'-' | b'.')
}

/// Whether the list, with spaces between its names, has this name.
fn is_listed(list: &str, name: &[u8]) -> bool {
    list.split(' ').any(|listed| listed.as_bytes() == name)
}

/// An end tag does not close an element with a higher rank than its own.
fn rank(name: &[u8]) -> usize {
    let ranks = [
        "div",
        "td th",
        "tr",
        "thead tbody tfoot",
        "table",
        "head body",
        "html",
    ];
    let place = ranks.iter().position(|names| is_listed(names, name));
    place.map_or(0, |place| place.saturating_add(1))
}

/// The character of a named reference.
fn named(name: &[u8]) -> Option<char> {
    REFERENCES.iter().find_map(|(first, names)| {
        let place = names.split(' ').position(|n| n.as_bytes() == name)?;
        char::from_u32(first.checked_add(u32::try_from(place).ok()?)?)
    })
}

/// Open elements, and the start tags that close them.
const CLOSED_BY: &[(&str, &str)] = &[
    (
        "a",
        "\
        a fieldset table td th",
    ),
    (
        "address",
        "\
        dd dl dt form li ul",
    ),
    (
        "b i",
        "\
        center p td th",
    ),
    (
        "big s small strike tt",
        "\
        p",
    ),
    (
        "caption col",
        "\
        col colgroup tbody tfoot thead tr",
    ),
    (
        "colgroup",
        "\
        colgroup tbody tfoot thead tr",
    ),
    (
        "dd",
        "\
        dt",
    ),
    (
        "dir menu",
        "\
        dd dl dt form ul",
    ),
    (
        "dl",
        "\
        form li",
    ),
    (
        "dt",
        "\
        dd dl",
    ),
    (
        "font",
        "\
        center td th",
    ),
    (
        "form hr ol",
        "\
        form",
    ),
    (
        "h1 h2 h3 h4 h5 h6",
        "\
        fieldset form li p table",
    ),
    (
        "head",
        "\
        a abbr acronym address b bdo big blockquote body br center cite code dd dfn dir div dl \
        dt em fieldset font form frameset h1 h2 h3 h4 h5 h6 hr i iframe img kbd li listing map \
        menu ol p pre q s samp small span strike strong sub sup table tt u ul var xmp",
    ),
    (
        "legend",
        "\
        fieldset",
    ),
    (
        "li",
        "\
        li",
    ),
    (
        "link style title",
        "\
        body frameset",
    ),
    (
        "listing pre xmp",
        "\
        dd dl dt fieldset form li table ul",
    ),
    (
        "option",
        "\
        optgroup option",
    ),
    (
        "p",
        "\
        address blockquote body caption center col colgroup dd dir div dl dt fieldset form \
        frameset h1 h2 h3 h4 h5 h6 head hr li listing menu ol p pre table tbody td tfoot th \
        title tr ul xmp",
    ),
    (
        "script",
        "\
        noscript",
    ),
    (
        "span",
        "\
        td th",
    ),
    (
        "tbody thead",
        "\
        tbody tfoot",
    ),
    (
        "td th",
        "\
        tbody td tfoot th tr",
    ),
    (
        "tfoot",
        "\
        tbody",
    ),
    (
        "tr",
        "\
        tbody tfoot tr",
    ),
    (
        "u",
        "\
        p td th",
    ),
    (
        "ul",
        "\
        address form menu pre",
    ),
];

const HTML_4: &str = "\
    a abbr acronym address applet area b base basefont bdo big blockquote body br button \
    caption center cite code col colgroup dd del dfn dir div dl dt em embed fieldset font form \
    frame frameset h1 h2 h3 h4 h5 h6 head hr html i iframe img input ins isindex kbd label \
    legend li link map menu meta noframes noscript object ol optgroup option p param pre q s \
    samp script select small span strike strong style sub sup table tbody td textarea tfoot th \
    thead title tr tt u ul var";

const NEEDS_END: &str = "b big center em font i s small strike strong sub sup tt u";

const EMPTY: &str = "\
    area base basefont br col frame hr img input isindex link meta param";

/// The named references by the number of the character. The names of a run follow each other.
#[rustfmt::skip]
const REFERENCES: &[(u32, &str)] = &[
    (34, "quot"), (38, "amp apos"), (60, "lt"), (62, "gt"),
    (160, "\
        nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg \
        plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 \
        iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml \
        Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave \
        Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil \
        egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde \
        ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml"),
    (338, "OElig oelig"), (352, "Scaron scaron"), (376, "Yuml"), (402, "fnof"), (710, "circ"),
    (732, "tilde"),
    (913, "\
        Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho"),
    (931, "Sigma Tau Upsilon Phi Chi Psi Omega"),
    (945, "\
        alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho \
        sigmaf sigma tau upsilon phi chi psi omega"),
    (977, "thetasym upsih"), (982, "piv"), (8194, "ensp emsp"), (8201, "thinsp"),
    (8204, "zwnj zwj lrm rlm"), (8211, "ndash mdash"), (8216, "lsquo rsquo sbquo"),
    (8220, "ldquo rdquo bdquo"), (8224, "dagger Dagger bull"), (8230, "hellip"), (8240, "permil"),
    (8242, "prime Prime"), (8249, "lsaquo rsaquo"), (8254, "oline"), (8260, "frasl"),
    (8364, "euro"), (8465, "image"), (8472, "weierp"), (8476, "real"), (8482, "trade"),
    (8501, "alefsym"), (8592, "larr uarr rarr darr harr"), (8629, "crarr"),
    (8656, "lArr uArr rArr dArr hArr"), (8704, "forall"), (8706, "part exist"), (8709, "empty"),
    (8711, "nabla isin notin"), (8715, "ni"), (8719, "prod"), (8721, "sum minus"),
    (8727, "lowast"), (8730, "radic"), (8733, "prop infin"), (8736, "ang"),
    (8743, "and or cap cup int"), (8756, "there4"), (8764, "sim"), (8773, "cong"),
    (8776, "asymp"), (8800, "ne equiv"), (8804, "le ge"), (8834, "sub sup nsub"),
    (8838, "sube supe"), (8853, "oplus"), (8855, "otimes"), (8869, "perp"), (8901, "sdot"),
    (8968, "lceil rceil lfloor rfloor"), (9001, "lang rang"), (9674, "loz"), (9824, "spades"),
    (9827, "clubs"), (9829, "hearts diams"),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use oas_decode::Outcome;

    use super::*;
    use crate::compare::{Consent, Decoded, Parser, decode, rules};

    fn decoded(input: &[u8]) -> Decoded {
        decode(Parser::Html, &Args::default(), &[input])
    }

    fn check(input: &[u8]) {
        let found = find(&Args::default(), input).unwrap();
        let decoded = decoded(input);
        let is_complete = decoded.outcome == Outcome::Complete;
        let text = input.escape_ascii();
        assert_eq!(found.fields, decoded.fields, "{text}");
        assert_eq!(found.is_complete, is_complete, "{text}");
    }

    /// Both must agree on every row of these pieces, whether it is well-formed or not.
    #[test]
    fn the_decoder_finds_the_same() {
        let pieces: [&[u8]; 44] = [
            b"<p>",
            b"</p>",
            b"<b>",
            b"</b>",
            b"<div>",
            b"</div>",
            b"<td k=v>",
            b"</td",
            b"<x:y",
            b"<br",
            b"<body>",
            b"</body>",
            b"<script>",
            b"</script>",
            b"</",
            b"<",
            b">",
            b"/>",
            b"/",
            b"=",
            b"\"",
            b"'",
            b"a",
            b" k",
            b" ",
            b"\n",
            b"&",
            b"&lt",
            b"&#",
            b"#x",
            b"4",
            b";",
            b"<!--",
            b"-->",
            b"<!",
            b"doctype",
            b"<?",
            b"\0",
            b"\x01",
            b"\x0c",
            b"\xc3",
            b"\xa4",
            b"_",
            b"-",
        ];
        for start in [&b""[..], b"<b k", b"<b k='a", b"x<style>", b"<td>a<b>&"] {
            for a in pieces {
                for b in pieces {
                    for c in pieces {
                        check(&[start, a, b, c].concat());
                    }
                }
            }
        }
        // Longer rows, chosen by a simple generator with a fixed start.
        let mut state = 1_u32;
        for _ in 0..100_000 {
            let row: Vec<_> = (0..12)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    pieces[(state >> 16) as usize % pieces.len()]
                })
                .collect();
            check(&row.concat());
        }
    }

    #[test]
    fn the_decoder_has_the_same_tables() {
        let elements = || HTML_4.split(' ').chain(["listing", "xmp", "nobr"]);
        assert_eq!(elements().count(), 95);
        for open in elements() {
            for next in elements() {
                check(format!("<{open}>a<{next}>b</{open}>c</{next}>d").as_bytes());
                check(format!("<{open}><{next}></{open}>").as_bytes());
            }
        }
        let names = REFERENCES.iter().flat_map(|(_, names)| names.split(' '));
        assert_eq!(names.clone().count(), 253);
        for name in names {
            let input = format!("<b k='&{name};&{name}'>&{name};&{name}x;</b>");
            check(input.as_bytes());
            assert!(!decoded(input.as_bytes()).fields[0].1.starts_with(b"&") || name == "amp");
        }
    }

    fn explained(input: &[u8], values: &[&[u8]], cpp_error: bool, is_listed: bool) -> bool {
        let list = is_listed.then_some((STRUCTURE, Consent::NotNeeded));
        let cpp = values.iter().map(|value| (PATH.to_vec(), value.to_vec()));
        let compared = Compared {
            parser: Parser::Html,
            input,
            chunks: &[input.to_vec()],
            args: &Args::default(),
            cpp: &cpp.collect::<Vec<_>>(),
            cpp_error,
            ours: &decoded(input),
        };
        let rules = rules::explain(&compared, &Allowed(list.into_iter().collect()));
        assert!(rules.is_subset(&BTreeSet::from([STRUCTURE])));
        !rules.is_empty()
    }

    #[test]
    fn no_word_of_cpp_may_be_missing() {
        let input = b"<p k='v w'>ab cd<b>e</b></p></p>";
        for (values, is_explained) in [
            (&[&b"v w"[..], b"e", b"ab cd"][..], true),
            // Cut in another way, also inside a word.
            (&[b"w", b"cd\x0bab", b"", b"d"], true),
            (&[], true),
            (&[b"v w", b"e", b"ab cd x"], false),
            (&[b"abcd"], false),
            (&[b"vw"], false),
        ] {
            assert_eq!(explained(input, values, true, true), is_explained);
            assert!(!explained(input, values, true, false));
        }
    }

    #[test]
    fn an_error_of_cpp_needs_one_of_the_decoder() {
        for (input, is_complete) in [(&b"<p>a</p>"[..], true), (b"<p>a</p>&", false)] {
            assert!(explained(input, &[b"a", b""], false, true));
            assert_eq!(explained(input, &[b"a", b""], true, true), !is_complete);
        }
    }

    #[test]
    fn another_path_is_not_explained() {
        assert!(has_all_words(&[], &[(PATH.to_vec(), Vec::new())]));
        assert!(!has_all_words(&[], &[(b"b".to_vec(), Vec::new())]));
    }
}
