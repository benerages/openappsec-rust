# Signatures

How the patterns of `waap.data` are loaded and translated, which of them run, and what a match adds. In Rust this is the module `signatures`. The C++ sources are `Signatures.cc`, `Signatures.h`, `Waf2Regex.cc`, `WaapRegexPreconditions.cc`, `WaapSampleValue.cc` and, for clean headers, `Waf2Engine.cc`, in `components/security_apps/waap/waap_clib`.

`testdata/waap.data.gz` is the model. `testdata/patterns.tsv.gz` has all 2005 patterns with their translation, see `testdata/README.md`.

## Loading

The file is JSON. The object `waap_signatures` has these entries:

| Entry | Size | Use | With gate |
|---|---|---|---|
| `specific_acuracy_keywords_regex_list` | 306 | request, result in `keywords` | yes |
| `words_regex_list` | 1177 | request, `keywords` | yes |
| `pattern_regex_list` | 93 | request, `regexes`; not in the first scan of a value; again on the normalised value if the first scans found enough | yes |
| `resp_body_words_regex_list` | 328 | response body and response headers, `keywords` | **no** |
| `resp_body_pattern_regex_list` | 36 | response body and response headers, `keywords` | **no** |
| `preconditions` | 1957 words | which patterns run |  |
| `precondition_keys` | 1625, one of them empty | words of the Aho-Corasick run |  |
| `un_escape_pattern` | 1 | replaced by nothing and by a space |  |
| `quotes_ev_pattern`, `comment_ev_pattern`, `quotes_space_ev_fast_reg` | 3 | removed from the value |  |
| `longtext_re` | 1 | long text check |  |
| `ignored_for_nospace_long_value` | 5 | keyword filter |  |
| `global_ignored`, `ignored_for_url`, `ignored_for_headers` | 3 | keyword filters: `keys`, `patterns`, `regex` |  |
| `filter_parameters`, `remove_keywords_always` | 7, 20 | keyword filters |  |
| `good_header_name_re` | 1 | names that need no scan |  |
| `headers_re` | 34 | clean header values |  |
| `format_magic_binary_re` | 1 | binary file start |  |
| `format_types_regex_list` | 11 | sample types |  |
| `attack_types_map` | 1516 | pattern name to attack types; unknown name: `General` |  |
| `binary_data_kw_filter`, `wbxml_data_kw_filter` | 2 | must match the whole text |  |
| `user_agent_prefix_re` | 1 | removed from the value |  |

- An entry that is missing, a pattern that cannot be translated, a pattern under two words and a number that is not valid are load errors. There is no partial model.
- A list pattern has the form `(?P<name>...)` with exactly one named group around the whole pattern. Anything else is an error. The match is the text of this group.
- Each alternative of a list pattern must take at least one byte. The translator checks this from the items of the pattern and not with values: `^`, `$` and the conditions on a boundary take no byte, an item with `*`, `?` or `{0,…}` can take none, and a group takes one only if all its alternatives do. So a pattern such as `(?P<x>a|\b)` or `(?P<x>a*$)` is an error. A text written by hand is not checked again.
- Names are not unique: `xss_html_special` stands at `words_regex_list` 56 to 60. A pattern is identified by its list and its index from 0.
- An empty list of patterns is a load error. The same holds for `precondition_keys`, `headers_re`, `format_types_regex_list` and `attack_types_map`.
- A name in `format_types_regex_list` that is not in the table of "Types of a sample" is a load error, because nothing would use its pattern.
- Every request pattern has an entry in `preconditions`. Its word must be able to become active: as the empty word or a form of a key, by a `set` of such a word, or by an `and_condition` with enough of these words. Anything else is a load error.
- There are 1576 patterns for requests, 364 for responses and 65 single ones.

These patterns are in the code and not in the model:

```text
pipe split             ([^|]*)\||([^|]+)|\|()
semicolon split        ([\w\=\-\_\.\,\(\)\%]+?);|([\w\=\-\_\.\,\(\)\%]+)|;()
long value, no space   ^[^\s]{16,}$
PHP serialize start    ^(N;)|^([ibdsOoCcRra]:\d+)
URI parser             (http|https)://([^/ :]+):?([^/ ]*)(/?[^ #?]*)
confluence macro       {[^"]+:(?>.+\|)+.+}
evasion_hex_regex      (?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])[\w.%?*\/\\]|[\w.%?*\/\\](?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])
evasion_bad_hex_regex  (%[cC]1%(([19][cC])|([pP][cC])|(8[sS])))[\w.%?*\/\\]|[\w.%?*\/\\](%[cC]1%(([19][cC])|([pP][cC])|(8[sS])))
utf_evasion_for_dot    (%[cC]0%[562aAfFeE][eE])[\w.%?*\/\\]|[\w.%?*\/\\](%[cC]0%[562aAfFeE][eE])
```

The confluence macro must match the whole text. Its `.` includes LF.

## Translation

The patterns are written for PCRE2 without options: bytes, case-sensitive, ASCII classes, `.` is any byte but LF, `^` is the start of the value, `$` is its end or the place before a LF at its end. Rust uses `regex::bytes`. **No pattern is passed on unchanged.** The translator reads a pattern from left to right. Anything that the table does not have is a load error, so a new construct cannot pass unnoticed.

| PCRE2 | Rust |
|---|---|
| start of pattern | `(?-u)`. A single pattern that is used only for yes or no also gets `(?:` and `)` around it |
| `(?<!\w)` | `\b{start-half}` |
| `(?!\w)` | `\b{end-half}` |
| `(?>\b)` | `\b` |
| `(?>.\|[\r\n])` | `(?s:.)` |
| `(?P<name>`, `(?:`, `(`, `)`, `\|`, `*`, `+`, `?` | unchanged. A possessive `+` after another quantifier only at the end of a pattern for yes or no, because nothing follows there that could take a part back. Elsewhere it is an error |
| `{n}`, `{n,}`, `{n,m}` | unchanged |
| `{,m}` and the forms above with blanks | error, because the versions of PCRE2 read them differently |
| other `{`, `}` | `\x7B`, `\x7D` |
| `.` | `[^\n]` |
| `^` | `\A` |
| `\w \W \d \D \s \S \b \B`, `\r \n \t`, `\xHH` | unchanged |
| `\` + other letter or digit | error |
| `\` + other character, or any literal | `_`, letters and digits as they are, others `\xHH` |
| in a class | members as above; ranges stay; `-` after `\w \d \s` or a range = `\x2D`; `[` = `\x5B`; `[:`, `[.`, `[=` and a `]` at the start = error |
| `$` | see below |

`\<` and `\>` are the characters `<` and `>` in PCRE2. They fall under "other character". `\b{start-half}` is true if the byte before is no word character, `\b{end-half}` if the byte after is none.

| Place of `$` | Rust | Which |
|---|---|---|
| Last item of an alternative in a pattern that is used only for yes or no. Nothing may follow the groups around it | `(?:\n?\z)` in place | single patterns, `headers_re`, `format_types_regex_list` |
| Last item of a list pattern, also inside closing brackets | removed, and `(?:\n?\z)` is added **after** the named group. The match is the named group | `words_regex_list` 1003; `pattern_regex_list` 12, 13, 46, 85, 90 |
| Last item in an alternative of a list pattern | `\z` | `specific_acuracy_keywords_regex_list` 60, 111; `pattern_regex_list` 77 |

`(?:\n?\z)` takes the LF, so a `$` that something follows is an error. One text is allowed by hand: `user-agent`, `via` and `x-operamini-phone-ua` in `headers_re` have a `$` inside of a repeated group. After it only a LF and the `$` at the end can match, so the answer is the same.

The third row is right only for these three patterns, because something before the `$` already takes the LF. The loader allows it only for a fixed list.

These patterns are rewritten by hand. The key is the exact text for PCRE2, so a changed pattern is an error until somebody looks at it:

| Pattern | Rewrite | Why it is equal |
|---|---|---|
| `words` 1005 `os_cmd_ev_fast_reg642a` | `\[(?:aa\|bb\|…\|zz)\]` | 26 cases; capture 4 is the letter |
| `pattern` 58 to 67 `evasion_wildcard_regex_0` to `_9` | look-ahead becomes `(?:[^\w?<>:]\|\z)` after the named group | LF is in the class, so `\z` is enough; the next search starts at the end of the group |
| `specific` 280, 281, 282 | `\b` | atomic around a zero-width test changes nothing |
| 5 delimiter types `^(?>.{1,100}?C){2,}` | `\A(?:[^\n][^\nC]{0,99}C){2}` | the first byte may be C, then up to the next C; two rounds are enough for yes/no |
| `html_input`, `html_regex` | the function below | the atomic groups stand before `\b` or have one byte in each round, so they change nothing; two tags are enough for yes/no |
| `free_text` | see `testdata/patterns.tsv.gz` | the atomic list removes words |
| `administration_config` | the function below | only yes or no counts, and each place has at most one word |
| `evasion_hex_regex` | the function below |  |
| 4 accept headers in `headers_re` | the function below | atomicity matters: `a=12=c` is refused |
| confluence macro | `(?s-u)\A\{[^"]+:.+\|[^\|]+\}\z` | `.` includes LF; it must match the whole text |
| `binary_data_kw_filter` | `(?s-u)\A(?:…)\z` | it must match the whole text |
| `wbxml_data_kw_filter` | `(?-u)\A(?:…)\z`, and `\'` becomes `\z` | `\'` means the end of the text there |
| `user_agent_prefix_re` | `(?-u)\Apip/\d+\.\d+\.\d+\s*`, removed once |  |

The patterns with text after the named group are searched with `captures_at(value, start)`. The match is the range of the named group, and the next search starts at **its** end.

### `evasion_hex_regex`

A function. True if there is a position `i` for which all of this holds, with `H` = `[0-9a-f]` and `C` = `[\w.%?*/\\]`:

1. The bytes `i` to `i+3` are `0`, `x`, `H`, `H`.
2. The two bytes before `i` are not both `H`; **or** they are, and the text before those two ends with `0x`, `%u` or `%`.
3. Byte `i+4` exists and is in `C`, **or** byte `i-1` exists and is in `C`.

### `html_input` and `html_regex`

One function with two lists of names. It reads the value once.

```text
tag:       "<", for html_input also "/" if present, then a name of the list and no word character after it
end:       a ">" that has a tag before it on its line
true if:   a tag starts at most 400 bytes after an end, and has a ">" after it on its line
```

`html_regex` is also true if `<html` is anywhere. Any byte may stand between an end and the next tag, also LF. For the distance only the last end before a tag matters.

### `administration_config`

A function. It reads the value once and keeps no states between calls. The word characters are `[A-Za-z0-9_]`.

```text
word:      one of:  error server boot local code conf admin enable disable log echo py ls dir cat
                    .exe .sh .bin
                    "$" then all following word characters, at least 1
                    " >> "
                    four numbers of 1 to 3 digits with "." between them
           no word character directly before it and none directly after it
true if:   six words in a row do not overlap, with at most 100 bytes and no LF between two of them
```

Words can overlap, as in `1.1.1.1.1`. So the function keeps for each number of words where the last chain of that length ended.

### Accept headers

One function for `accept`, `accept-charset`, `accept-encoding` and `accept-language`. `ws` is space and the bytes 9 to 13.

```text
token(i):  skip ws
           one of:  *
                    [A-Za-z_+-] then all following [A-Za-z0-9_+.-]
                    digits, then "." digits if a digit follows the dot
                    "." digits
           skip ws;  none of these: fail
group(i):  up to 3 times: token, then one "/" if present;  at least 1
           if "=" and a token follow: take both
           return the new position
accept:    repeat:  group(i);  if that fails and the byte is "," or ";": group(i+1)
           at least 1;  true if the rest is empty or exactly one LF
```

Every step takes the longest choice and never goes back, so `a=12=c` is refused.

## Which patterns run

The gate finds words in the value and runs only the patterns tied to them. It decides results. It runs once for a value and serves the three request lists. For responses there is no gate: all patterns run.

`preconditions` maps a word to a list of actions:

| Action | Form | Meaning |
|---|---|---|
| `regex` | `["regex", pattern, flag]` | the pattern runs if the word is active. A pattern under two words is a load error. Flag `_noregex` marks the pattern **and** the word as "literal" |
| `set` | `["set", name]` | active word makes `name` active too |
| `and_condition` | `["and_condition", "N_a,b,…"]` | the group becomes active when N different member words are active. N = leading number; the text after it is only a name |

Several equal `set` or `and_condition` entries of one word count once.

The form of a word, checked in this order:

| Suffix | Belongs to base word | Active when an occurrence has |
|---|---|---|
| `_napost_napre` | word without suffix | no word character before **and** none after |
| `_napost` | same | no word character after |
| `_napre` | same | no word character before |
| none |  | any occurrence |

A word character is `[A-Za-z0-9_]`. The start and the end of the value count as no word character. The empty word is always active.

The words to search for are `precondition_keys` without the empty one: 1624 words in lower case. The search ignores the case of ASCII letters and reports all occurrences, also overlapping ones. A key is *literal* if one of its three words with a suffix is marked `_noregex`. For each occurrence, with a counter for each key:

| Case | Counts | `match_all` |
|---|---|---|
| literal key | always | false |
| other key, 1 byte long | first occurrence only | true |
| other key, occurrence 1 or 2 | yes | false |
| other key, occurrence 3 | yes | true |
| other key, later | no |  |

One occurrence never counts more than once. Entry `gate-repeated-word`.

For each occurrence that counts:

```text
before = !match_all and the byte before the occurrence is a word character
after  = !match_all and the byte after it is a word character
add(base)
if !before:            add(napre)
if !after:             add(napost)
if !before && !after:  add(napost_napre)
```

`add(w)` makes `w` active if it has an entry in `preconditions` or stands in `precondition_keys`, and also each `set` name of `w`, one level deep.

After that, for each active word and each of its `and_condition` groups, the group gets one more. A group that has reached N becomes active. Groups do not count for other groups.

## Running the patterns

| Rule | Behaviour |
|---|---|
| Which | With the gate, all patterns of the list that are tied to an active word. Without it, all |
| Order | The order of the list |
| Maximum | **5 matches for a pattern** |
| Next search | It starts at the end of the last match, on the whole value, so conditions on the text before see it |
| Literal pattern (`_noregex`) | The pattern itself does not run. There is one match with the name of its group, and its value is the word in lower case without suffix |
| Lists for responses | They ignore a gate |
| Literal pattern without a gate | It matches if its word is active. The search finds the words itself |
| Work | A pass is one run of the gate, or one search of a list without a gate. Each counts the length of the value once, whatever the number of patterns. A search with a gate counts nothing more |
| Limit | If the limit was hit before or in the pass, the search finds nothing and is `Incomplete`. The same holds for a gate that has seen no value or did not get through |

There are 433 literal patterns, 412 of them in the request lists. A literal pattern matches in any case, and its value is the word in lower case.

For single patterns that replace text, all matches are replaced, from left to right and without overlap.

## From a match to a keyword

`record` handles each match. `word` and `value` are the text of the match, `name` is the name of the group. "Long" and "binary" are described in `scan.md`.

| # | Condition | Action |
|---|---|---|
| 1 | binary data and `len(word) <= 2` | skip the match |
| 2 | name contains `fast_reg`, not `evasion` | `word = name` |
| 3 | name contains `fast_reg` and `evasion` | `word = "encoded_" + repr_uniq(value)`; if nothing was added, `word = "character_encoding"` |
| 4 | as 3, and long text | `name = "longtext"` |
| 5 | (long text or binary) and (`word` = `character_encoding`, or begins with `\` or `encoded_`) | add no keyword, go to 8 |
| 6 | binary and (`len(word) <= 2`, or `word` has at most 4 bytes and is `<…>`, or the whole `name` matches `binary_data_kw_filter`) | stop, 8 is skipped too |
| 7 | else | append `word` to the keyword list unless it is there |
| 8 |  | append `value` to `patterns[name]` unless it is there. The key is created in any case |

The rows are done one after the other. `name` in rows 6 and 8 is the name after row 4.

`repr_uniq(value)` has each ASCII byte that is no letter or digit once, in the order of their first occurrence. Bytes from 128 are ignored.

| Byte | Output |
|---|---|
| 7, 8, 9, 10, 11, 12, 13 | `\a \b \t \n \v \f \r` |
| `\ ' " ?` | the same with `\` before it |
| other below 32 | `\xHH`, uppercase |
| others, also 0x7F | the byte |

For example, the bytes `a'`, LF, `\x01'` give the text `\'\n\x01`, where each `\` is a real backslash.

The order of keywords does not reach the score. Lists are compared as sets.

## Clean headers

`header_is_clean(name, value, rules)` decides whether a header value needs no scan. `headers_re` has patterns for these names:

`accept` `accept-charset` `accept-encoding` `accept-language` `cache-control` `content-type` `forwarded` `from` `host` `if-match` `if-modified-since` `if-none-match` `if-range` `if-unmodified-since` `intervention` `last-modified` `origin` `range` `referer` `sec-ch-ua` `sec-ch-ua-full-version` `singularityheader` `surrogate-capability` `te` `unless-modified-since` `user-agent` `via` `x-fb-flow-capture` `x-forwarded-for` `x-logsourceip` `x-operamini-features` `x-operamini-phone` `x-operamini-phone-ua` `x-ucbrowser-ua`

- The name is in the list and the value matches the pattern: clean.
- The name is in the list and there is no match: not clean.
- The name is not in the list: no answer. `request.md` has the rule for two more names.
- A value counts as clean only up to 200 bytes. Entry `clean-header-length`.

`rules` is the switch `CleanHeaders`:

| Value | Rule |
|---|---|
| `Model` | the patterns of the model, as in C++ |
| `Strict` | the patterns below for three headers, those of the model for all others |
| `None` | no value is clean. A name that is not in the list still has no answer |

In the model, the patterns of these three headers accept every text without LF. The strict patterns are compiled when the model is loaded. With `Strict`, `P` is `\w[\w.-]*/\d[\d.]*`:

| Header | Pattern | Clean | Not clean |
|---|---|---|---|
| `forwarded` | `(?-u)\A[\w-]+=(?:"[\w.:\[\]-]*"\|[\w.:\[\]-]+)(?:\s*[;,]\s*[\w-]+=(?:"[\w.:\[\]-]*"\|[\w.:\[\]-]+))*\z` | `for=192.0.2.1;proto=https` | `for=1;x`, `for=../x` |
| `surrogate-capability` | `(?-u)\A\w[\w.-]*=(?:"P(?: P)*"\|P)(?:\s*,\s*\w[\w.-]*=(?:"P(?: P)*"\|P))*\z` | `abc="ESI/1.0"` | `abc=../1.0`, `...=ESI/1.0` |
| `x-operamini-phone` | `(?-u)\A[\w?.+-]*(?: [\w?.+-]+)? ?# ?[\w?.+-]*(?: [\w?.+-]+)*\z` | `Sony Ericsson # W810i` | more than two words before the `#` |

`name_is_harmless(name)` is `good_header_name_re`. `without_agent_prefix` removes the match of `user_agent_prefix_re` once from the start of the value: for `pip/21.0.1 x` the rest is `x`.

## Types of a sample

`Samples::types(value)` gives all types that fit, or none. It works on the value as it is.

| Type | True if |
|---|---|
| `ampersand_delimiter`, `asterisk_delimiter`, `comma_delimiter`, `pipes`, `semicolon_delimiter` | `^(?>.{1,100}?D){2,}` with `D` = `& * , \| ;` |
| `long_random_text` | `[^\s]{40,}+` |
| `urls` | `https?://([\w\.\\\-_~\%=?,]*/){3,}` |
| `local_file_path` | the pattern in the model matches |
| `html_input` | two tags from a fixed list, at most 400 bytes apart |
| `administration_config` | six words with `(?<!\w)` and `(?!\w)`, at most 100 bytes without LF between them |
| `free_text` | two of a list of English words with only word characters, blanks and `.,:'!?` between them |
| `binary_input` | `is_binary(value)` |

For the first row by hand: twice in a row, starting at 0, the nearest `D` at a distance of 1 to 100 bytes with no LF before it. A `D` directly at the start of a piece belongs to the text.

`is_binary(value)`: at least **two** NUL bytes anywhere, or a match of `format_magic_binary_re`: `^%PDF|^PK\x03\x04|^FORM\x00|^PACK|^RIFF|^GIF8[79]a|^\xFF\xD8\xFF|^\x89PNG\x0D\x0A\x1A\x0A`. This has nothing to do with the test for binary text in `normalise.md`.

## Attack types

`attack_types(name)` looks up the name of a pattern in `attack_types_map`. An unknown name has the type `General`. `request.md` says how the types of a finding are built.
