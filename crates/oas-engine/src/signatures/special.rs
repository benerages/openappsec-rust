//! Patterns that need a translation by hand. The key is the exact text for PCRE2, so a changed
//! pattern is an error until somebody looks at it. The reasons are in `docs/behaviour/signatures.md`.

use std::collections::VecDeque;

/// What stands for a pattern.
#[derive(Clone, Copy, Debug)]
pub(super) enum Hand {
    Text(&'static str),
    /// `$` is the end of the text only.
    EndOfText,
    /// After `$` there are only items that match nothing or a LF, and another `$`.
    EndInside,
    /// The condition on the byte after it, [`AHEAD`], becomes [`FOLLOWS`] after the named group.
    Follows,
    Function(Function),
}

pub(super) const AHEAD: &str = r"(?=[^\w?<>:]|$)";
pub(super) const FOLLOWS: &str = r"(?:[^\w?<>:]|\z)";

pub(super) fn by_hand(pcre2: &str) -> Option<Hand> {
    let mut all = PATTERNS.iter();
    all.find(|(key, _)| *key == pcre2).map(|(_, hand)| *hand)
}

/// A pattern that no regex of this syntax can replace, or only a slow one. It says only yes or no.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    Accept,
    AdministrationConfig,
    EvasionHex,
    HtmlInput,
    HtmlRegex,
}

impl Function {
    pub fn is_match(self, value: &[u8]) -> bool {
        match self {
            Self::Accept => accept(value),
            Self::AdministrationConfig => six_words(value),
            Self::EvasionHex => evasion_hex(value),
            Self::HtmlInput => two_tags(value, |rest| {
                starts_with_name(skip_one(rest, b'/'), INPUT_TAGS)
            }),
            Self::HtmlRegex => {
                value.windows(5).any(|text| text == b"<html")
                    || two_tags(value, |rest| starts_with_name(rest, &[b"body", b"head"]))
            }
        }
    }
}

/// Every step takes the longest choice and never goes back.
fn accept(value: &[u8]) -> bool {
    let next = |rest| {
        group(rest).or_else(|| match rest {
            [b',' | b';', after @ ..] => group(after),
            _ => None,
        })
    };
    let Some(mut rest) = next(value) else {
        return false;
    };
    while let Some(after) = next(rest) {
        rest = after;
    }
    matches!(rest, [] | [b'\n'])
}

/// Up to three tokens, each with a `/` if there is one, then `=` and a token. Gets the rest.
fn group(value: &[u8]) -> Option<&[u8]> {
    let slash = |rest| skip_one(rest, b'/');
    let mut rest = slash(token(value)?);
    for _ in 0..2 {
        match token(rest) {
            Some(next) => rest = slash(next),
            None => break,
        }
    }
    let assigned = rest.strip_prefix(b"=").and_then(token);
    Some(assigned.unwrap_or(rest))
}

/// `*`, a word or a number, with white space around it. Gets the rest.
fn token(value: &[u8]) -> Option<&[u8]> {
    let value = skip(value, is_space);
    let rest = match value {
        [b'*', rest @ ..] => rest,
        [b'A'..=b'Z' | b'a'..=b'z' | b'_' | b'+' | b'-', rest @ ..] => skip(rest, |byte| {
            byte.is_ascii_alphanumeric() || b"_+.-".contains(&byte)
        }),
        [b'0'..=b'9', rest @ ..] => {
            let rest = skip(rest, |byte| byte.is_ascii_digit());
            fraction(rest).unwrap_or(rest)
        }
        _ => fraction(value)?,
    };
    Some(skip(rest, is_space))
}

fn fraction(value: &[u8]) -> Option<&[u8]> {
    match value {
        [b'.', b'0'..=b'9', rest @ ..] => Some(skip(rest, |byte| byte.is_ascii_digit())),
        _ => None,
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | 9..=13)
}

fn skip(value: &[u8], test: impl Fn(u8) -> bool) -> &[u8] {
    let end = value.iter().position(|byte| !test(*byte));
    end.and_then(|end| value.get(end..)).unwrap_or_default()
}

fn skip_one(value: &[u8], byte: u8) -> &[u8] {
    value.strip_prefix(&[byte]).unwrap_or(value)
}

/// `0x` and two hex digits next to a byte of a path. Two hex digits before it need a prefix.
fn evasion_hex(value: &[u8]) -> bool {
    let in_path = |byte: &u8| byte.is_ascii_alphanumeric() || b"_.%?*/\\".contains(byte);
    let mut places = value.windows(4).enumerate();
    places.any(|(place, number)| {
        let [b'0', b'x', high, low] = number else {
            return false;
        };
        let (before, from) = value.split_at_checked(place).unwrap_or_default();
        is_hex(*high)
            && is_hex(*low)
            && (from.get(4).is_some_and(in_path) || before.last().is_some_and(in_path))
            && match before {
                [prefix @ .., high, low] if is_hex(*high) && is_hex(*low) => {
                    let prefixes: [&[u8]; 3] = [b"0x", b"%u", b"%"];
                    prefixes.iter().any(|end| prefix.ends_with(end))
                }
                _ => true,
            }
    })
}

const CONFIG_WORDS: &[&[u8]] = &[
    b"error", b"server", b"boot", b"local", b"code", b"conf", b"admin", b"enable", b"disable",
    b"log", b"echo", b"py", b"ls", b"dir", b"cat",
];

/// The most bytes between two words, none of them a LF.
const WORD_GAP: usize = 100;

/// Six words of [`word_length`] in a row. They do not overlap.
fn six_words(value: &[u8]) -> bool {
    // Where the last chain of one word ended, of two words and so on, on this line.
    let mut ends: [Option<usize>; 5] = [None; 5];
    // The ends of words that are still ahead, each with the length of its longest chain. No word
    // ends before one that starts earlier, so they are in order. At most a few overlap.
    let mut ahead: VecDeque<(usize, usize)> = VecDeque::new();
    let mut after_word = false;
    let mut rest = value;
    let mut place: usize = 0;
    while let [byte, after @ ..] = rest {
        while let Some((end, words)) = ahead.pop_front_if(|(end, _)| *end <= place) {
            ends.iter_mut()
                .take(words)
                .for_each(|last| *last = Some(end));
        }
        if *byte == b'\n' {
            ends = [None; 5];
        } else if !after_word && let Some(length) = word_length(rest) {
            let is_near = |end: usize| place.saturating_sub(end) <= WORD_GAP;
            let before = ends.iter().take_while(|end| end.is_some_and(is_near));
            let words = before.count().saturating_add(1);
            if words > ends.len() {
                return true;
            }
            ahead.push_back((place.saturating_add(length), words));
        }
        after_word = is_word(*byte);
        place = place.saturating_add(1);
        rest = after;
    }
    false
}

/// The length of the word at the start, if no word character follows it. There is at most one.
fn word_length(value: &[u8]) -> Option<usize> {
    let rest = match value {
        [b'.', name @ ..] => {
            let (name, rest) = word(name);
            [&b"exe"[..], b"sh", b"bin"]
                .contains(&name)
                .then_some(rest)?
        }
        [b'$', name @ ..] => {
            let (name, rest) = word(name);
            (!name.is_empty()).then_some(rest)?
        }
        [b' ', b'>', b'>', b' ', rest @ ..] => rest,
        [b'0'..=b'9', ..] => {
            let mut rest = value;
            for _ in 0..3 {
                rest = short_number(rest)?.strip_prefix(b".")?;
            }
            short_number(rest)?
        }
        [b'a'..=b'z', ..] => {
            let (name, rest) = word(value);
            CONFIG_WORDS.contains(&name).then_some(rest)?
        }
        _ => return None,
    };
    let is_whole = !rest.first().is_some_and(|byte| is_word(*byte));
    is_whole.then_some(value.len().saturating_sub(rest.len()))
}

/// All word characters at the start, and the rest.
fn word(value: &[u8]) -> (&[u8], &[u8]) {
    let end = value.iter().position(|byte| !is_word(*byte));
    end.and_then(|end| value.split_at_checked(end))
        .unwrap_or((value, &[]))
}

/// One to three digits. Gets the rest.
fn short_number(value: &[u8]) -> Option<&[u8]> {
    let digits = value
        .iter()
        .take(3)
        .take_while(|byte| byte.is_ascii_digit());
    let count = digits.count();
    value.get(count..).filter(|_| count > 0)
}

const INPUT_TAGS: &[&[u8]] = &[
    b"div", b"li", b"ul", b"tr", b"th", b"p", b"table", b"body", b"html", b"title", b"h1", b"h2",
    b"h3", b"h4", b"h5", b"h6", b"input", b"img", b"head", b"label", b"button", b"br", b"hr", b"a",
];

/// The most bytes between two tags.
const TAG_GAP: usize = 400;

/// Two tags with a `>` on their line. The second one starts at most [`TAG_GAP`] bytes after a `>`
/// of the first one. `is_tag` gets what follows a `<`.
fn two_tags(value: &[u8], is_tag: impl Fn(&[u8]) -> bool) -> bool {
    // Both are about the line so far: whether it has a tag, and one that can be the second.
    let (mut has_tag, mut has_second) = (false, false);
    // The number of bytes since the last ">" of a tag.
    let mut gap = None;
    let mut rest = value;
    while let [byte, after @ ..] = rest {
        match byte {
            b'<' if is_tag(after) => {
                has_tag = true;
                has_second |= gap.is_some_and(|gap| gap <= TAG_GAP);
            }
            b'>' if has_second => return true,
            b'\n' => (has_tag, has_second) = (false, false),
            _ => {}
        }
        gap = if *byte == b'>' && has_tag {
            Some(0)
        } else {
            gap.map(|gap: usize| gap.saturating_add(1))
        };
        rest = after;
    }
    false
}

/// Whether one of the names is there as a whole word.
fn starts_with_name(value: &[u8], names: &[&[u8]]) -> bool {
    names.contains(&word(value).0)
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

const PATTERNS: &[(&str, Hand)] = &[
    // words_regex_list 1005. Capture 4 is the letter, because C++ puts parentheses around a list pattern.
    (
        r"(?P<os_cmd_ev_fast_reg642a>(\[([a-z])(\4)\]))",
        Hand::Text(
            r"(?-u)(?P<os_cmd_ev_fast_reg642a>\[(?:aa|bb|cc|dd|ee|ff|gg|hh|ii|jj|kk|ll|mm|nn|oo|pp|qq|rr|ss|tt|uu|vv|ww|xx|yy|zz)\])",
        ),
    ),
    // pattern_regex_list 58 to 67. LF is in the class, so the end of the text is enough.
    (
        r"(?P<evasion_wildcard_regex_0>[\/\\](?:[?p][?s]|[?i][?d]|[?l][?s]|[?l][?l]|[?l][?a]|[?t][?r]|[?s][?h]|[?w][?c])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_1>[\/\\](?:[?w][?m][?l]|[?w][?e][?b]|[?o][?p][?t]|[?b][?i][?n]|[?l][?o][?g]|[?c][?a][?t]|[?p][?w][?d]|[?a][?w][?k]|[?c][?g][?i]|[?e][?t][?c]|[?s][?e][?d]|[?v][?a][?r]|[?t][?m][?p]|[?l][?i][?b]|[?u][?s][?r]|[?d][?i][?r])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_2>[\/\\](?:[?s][?o][?r][?t]|[?h][?t][?t][?p]|[?l][?e][?s][?s]|[?s][?e][?l][?f]|[?c][?u][?r][?l]|[?c][?o][?n][?f]|[?l][?o][?g][?s]|[?d][?a][?s][?h]|[?p][?r][?o][?c]|[?.][?e][?x][?e]|[?p][?a][?t][?h]|[?b][?a][?s][?h]|[?.][?d][?l][?l]|[?p][?i][?n][?g]|[?m][?a][?i][?l]|[?e][?c][?h][?o]|[?w][?g][?e][?t])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_3>[\/\\](?:[?p][?i][?n][?g][?6]|[?l][?o][?c][?a][?l]|[?s][?h][?a][?r][?e]|[?u][?n][?a][?m][?e]|[?w][?i][?n][?n][?t]|[?h][?o][?s][?t][?s]|[?n][?e][?t][?s][?h])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_4>[\/\\](?:[?s][?h][?a][?d][?o][?w]|[?b][?a][?c][?k][?u][?p]|[?w][?e][?b][?a][?c][?c]|[?w][?h][?o][?a][?m][?i]|[?m][?a][?s][?t][?e][?r]|[?e][?x][?p][?o][?r][?t]|[?$][?s][?h][?e][?l][?l]|[?p][?a][?s][?s][?w][?d]|[?s][?y][?s][?t][?e][?m])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_5>[\/\\](?:[?w][?i][?n][?.][?i][?n][?i]|[?t][?r][?a][?c][?e][?r][?t]|[?w][?w][?w][?r][?o][?o][?t]|[?n][?e][?t][?s][?t][?a][?t]|[?w][?i][?n][?d][?o][?w][?s]|[?i][?n][?e][?t][?p][?u][?b]|[?e][?n][?v][?i][?r][?o][?n]|[?o][?p][?e][?n][?s][?s][?l])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_6>[\/\\](?:[?n][?e][?t][? ][?v][?i][?e][?w]|[?n][?s][?l][?o][?o][?k][?u][?p]|[?i][?p][?c][?o][?n][?f][?i][?g]|[?i][?f][?c][?o][?n][?f][?i][?g]|[?p][?a][?s][?s][?w][?o][?r][?d]|[?h][?o][?s][?t][?n][?a][?m][?e]|[?b][?o][?o][?t][?.][?i][?n][?i]|[?n][?e][?t][? ][?u][?s][?e][?r])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_7>[\/\\](?:[?a][?l][?l][?c][?f][?g][?c][?o][?n][?v]|[?t][?r][?a][?c][?e][?r][?o][?u][?t][?e]|[?l][?o][?c][?a][?l][?g][?r][?o][?u][?p])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_8>[\/\\](?:[?d][?e][?s][?k][?t][?o][?p][?.][?i][?n][?i]|[?t][?r][?a][?c][?e][?r][?o][?u][?t][?e][?6])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    (
        r"(?P<evasion_wildcard_regex_9>[\/\\](?:[?n][?e][?t][?s][?h][? ][?f][?i][?r][?e][?w][?a][?l][?l])(?=[^\w?<>:]|$))",
        Hand::Follows,
    ),
    // Something before the "$" already takes a LF at the end.
    (
        r"(?P<os_cmd_high_acuracy_fast_reg_4>(\w+\s+-+[a-z]+(\s|$)))",
        Hand::EndOfText,
    ),
    (
        r"(?P<os_cmd_high_acuracy_fast_reg_9>((;|&|\||&)\s*?\s?(curl|wc|hostname|export|date|$php_md5|ll|la|ls|less|bash|ping|wget|cat|pwd|tail|echo|systeminfo|net|netsh|netstat|type|ipconfig|ifconfig|id|cd|vol)(?!\w)))",
        Hand::EndOfText,
    ),
    (
        r"(?P<regex_sqli_15>^\s*(and|\||\&|\|\||\&\&|or|having)(\s*not\s*)?\s*\d+\s*([^\w\s]+|$))",
        Hand::EndOfText,
    ),
    // headers_re user-agent, via and x-operamini-phone-ua. After the "$" inside only a LF can follow.
    (
        r#"^(([\w\/\@\-\,\s\/;\+]|(\.[^\.])|(\.$)|(:[\/\\]{2})|(:[^\/\\]));?|\s|\((\*\s*\d+|[\w@;:~"\{\}#\=\+\s\(\)\/\.\,\-?])+\)|\[[\(\)\w\/;\.,\&\-\.\#\s{=}:]+\])*$"#,
        Hand::EndInside,
    ),
    // Two rounds are enough for yes or no.
    (
        r"^(?>.{1,100}?&){2,}",
        Hand::Text(r"(?-u)\A(?:[^\n][^\n&]{0,99}&){2}"),
    ),
    (
        r"^(?>.{1,100}?\*){2,}",
        Hand::Text(r"(?-u)\A(?:[^\n][^\n\x2A]{0,99}\x2A){2}"),
    ),
    (
        r"^(?>.{1,100}?,){2,}",
        Hand::Text(r"(?-u)\A(?:[^\n][^\n,]{0,99},){2}"),
    ),
    (
        r"^(?>.{1,100}?\|){2,}",
        Hand::Text(r"(?-u)\A(?:[^\n][^\n\x7C]{0,99}\x7C){2}"),
    ),
    (
        r"^(?>.{1,100}?;){2,}",
        Hand::Text(r"(?-u)\A(?:[^\n][^\n;]{0,99};){2}"),
    ),
    // Atomic lists of words. Words that an earlier word hides are left out.
    (
        r"((?<=^|\s)(?>the|be|to|of|an|your|that|have|had|i(?>'m)?|it(?>'s)?|on|he(?>'s)?|you(?>'re)?|we(>?'re)|at|but|his|they|we|she(?>'s)|says?|will|my|one|would|there|was|were|are|what|how|when)(?>\s|$)[\w\s\.,:'!\?]*?){2,}",
        Hand::Text(
            r"(?-u)(?:\A|\s)(?:the|be|to|of|an|your|that|have|had|i(?:'m)?|on|he(?:'s)?|you(?:'re)?|we>?'re|at|but|his|we|she's|says?|will|my|would|was|are|what|how|when)\s(?:[\w\s.,:'!?]*?\s)?(?:the|be|to|of|an|your|that|have|had|i(?:'m)?|on|he(?:'s)?|you(?:'re)?|we>?'re|at|but|his|we|she's|says?|will|my|would|was|are|what|how|when)(?:\s|\z)",
        ),
    ),
    (
        r"(<\/?(?>div|li|ul|tr|th|p|table|body|html|title|h[1-6]|input|img|head|label|button|br|hr|a)\b.*?>(?>.|[\r\n]){0,400}?){2}",
        Hand::Function(Function::HtmlInput),
    ),
    (
        r"(<(?>body|head)\b.*>(?>.|[\r\n]){0,400}){2}|<html",
        Hand::Function(Function::HtmlRegex),
    ),
    (
        r"((?<!\w)(error|server|boot|local|code|conf|admin|enable|disable|log|echo|py|ls|dir|cat|\.(exe|sh|bin)|\$\w+| >> |(\d{1,3}\.){3}\d{1,3})(?!\w).{0,100}?){6}",
        Hand::Function(Function::AdministrationConfig),
    ),
    // A confluence macro. "." includes LF.
    (
        r#"{[^"]+:(?>.+\|)+.+}"#,
        Hand::Text(r#"(?s-u)\A\{[^"]+:.+\|[^\|]+\}\z"#),
    ),
    // binary_data_kw_filter
    (
        r"encoded.*|.*ev_fast_reg.*|.*fast_reg_evasion.*|ldap_injection_regex.*|code_execution_fast_reg.*|xpath_injeciton_regex.*|xpath_injection_regex.*|regex_code_execution.*|os_cmd_sep_medium_acuracy.*|high_acuracy_fast_reg_xss.*|regex_high_acuracy_crlf_inj.*|regex_postfix.*|url_scanning.*|ssti_fast_reg.*|os_cmd_high_acuracy_fast_reg.*|regex_xss.*|general_injection_regex.*|regex_sqli.*|vuln_os_dirs.*|sqli_medium_acuracy.*|sqli_fast_reg_0",
        Hand::Text(
            r"(?s-u)\A(?:encoded.*|.*ev_fast_reg.*|.*fast_reg_evasion.*|ldap_injection_regex.*|code_execution_fast_reg.*|xpath_injeciton_regex.*|xpath_injection_regex.*|regex_code_execution.*|os_cmd_sep_medium_acuracy.*|high_acuracy_fast_reg_xss.*|regex_high_acuracy_crlf_inj.*|regex_postfix.*|url_scanning.*|ssti_fast_reg.*|os_cmd_high_acuracy_fast_reg.*|regex_xss.*|general_injection_regex.*|regex_sqli.*|vuln_os_dirs.*|sqli_medium_acuracy.*|sqli_fast_reg_0)\z",
        ),
    ),
    // wbxml_data_kw_filter. There "\'" means the end of the text.
    (
        r#"^\s*(all|and|or|from|from:|function|href=|style|subject:|to:|cc:|where|--|;|=|\'|\"|\*|base64|id|ls|ll|la|ps|sort|count|ldap_injection_regex_5|regex_code_execution_2|regex_postfix_1|repetition|fn_name_pass_regex_0|wc|sh|tr|ll|create|table|curl|text/html;?|>|<|<(!|\w+)|<!--)\s*$"#,
        Hand::Text(
            r#"(?-u)\A(?:^\s*(all|and|or|from|from:|function|href=|style|subject:|to:|cc:|where|--|;|=|\z|\"|\*|base64|id|ls|ll|la|ps|sort|count|ldap_injection_regex_5|regex_code_execution_2|regex_postfix_1|repetition|fn_name_pass_regex_0|wc|sh|tr|ll|create|table|curl|text/html;?|>|<|<(!|\w+)|<!--)\s*$)\z"#,
        ),
    ),
    // user_agent_prefix_re
    (
        r"^pip\/\d+\.\d+\.\d+\s*",
        Hand::Text(r"(?-u)\Apip/\d+\.\d+\.\d+\s*"),
    ),
    // The four accept headers.
    (
        r"^(?>((?>\s*(?>\*|[A-Za-z\-_+][\w\-_+.]*|\d+(?>\.\d+)?|\.\d+)\s*)\/?){1,3}(?>=(?>\s*(?>\*|[A-Za-z\-_+][\w\-_+.]*|\d+(?>\.\d+)?|\.\d+)\s*))?|(?>[,;]((?>\s*(?>\*|[A-Za-z\-_+][\w\-_+.]*|\d+(?>\.\d+)?|\.\d+)\s*)\/?){1,3}(?>=(?>\s*(?>\*|[A-Za-z\-_+][\w\-_+.]*|\d+(?>\.\d+)?|\.\d+)\s*))?))+$",
        Hand::Function(Function::Accept),
    ),
    // evasion_hex_regex
    (
        r"(?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])[\w.%?*\/\\]|[\w.%?*\/\\](?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])",
        Hand::Function(Function::EvasionHex),
    ),
];
