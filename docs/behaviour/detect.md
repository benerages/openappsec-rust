# Recognising formats

Tests that say what a value looks like. The choice of a decoder (`select.md`) uses them, and so do the deep decoder and the scan. In Rust they are in the modules `stats`, `detect` and `content_type`. The C++ sources are `WaapValueStatsAnalyzer.cc`, `Waf2Util.cc`, `Waf2Util.h`, `Waf2Util2.cc`, `DeepParser.cc`, `ParserBinaryFile.cc` and `WaapAssetState.cc` in `components/security_apps/waap/waap_clib`.

In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. Bytes are compared as bytes, and "in any case" means ASCII letters. "Space character" means space, tab, LF, VT, FF and CR.

`Base64` has its own file, `base64.md`. `unquote` (percent escapes) and `decode_entities` (HTML entities) are described in `normalise.md`, which uses the same functions.

## Statistics of a value

`Stats::of(value)`. For an empty value, and for one that starts with the bytes `1f 8b`, everything is false.

| Field | True if the value |
|---|---|
| `slash` `colon` `amp` `semicolon` `pipe` `less` `quote` `percent` | has `/`, `:`, `&`, `;`, `\|`, `<`, `"`, `%` |
| `equal`, `two_equal` | has at least one, at least two `=` |
| `space` | has a space character |
| `can_split_semicolon` | has only the bytes `A-Z a-z 0-9 . - _ = , ( ) ;` |
| `can_split_pipe` | has only the bytes `A-Z a-z 0-9 : ? . - _ = , [ ] / ( ) \| +` and space characters |
| `url_encoded` | passes `is_url_encoded`, see below |
| `utf16` | looks like UTF-16, see below. It holds the byte order |

The deep decoder computes them over a copy of the value in which HTML entities are decoded.

## Percent escapes: `is_url_encoded`

True if there is at least one `%` and no byte is rejected:

| Position | Allowed |
|---|---|
| outside an escape | letters, digits, `%`, and ``. - _ ~ ! * ' ( ) ; : @ & = + $ , / ? # [ ]`` |
| directly after `%` | hex digit, or another `%` (which is skipped) |
| after `%` and one hex digit | hex digit |
| end inside an escape | allowed |

So space, `"`, `<`, `>`, `{`, `}`, `\`, `|`, `^`, `` ` `` and bytes from 0x80 give false.

```text
"" => false
"abc" => false
"%41" => true
"a b%41" => false
"%4" => true
"%" => true
"%%41" => true
"%4%41" => false
"%zz" => false
"%41\"" => false
"%41{" => false
"-._~!*'();:@&=+$,/?#[]%20" => true
"\xc3%41" => false
"%41%" => true
```

`has_bare_utf8` is true if the value contains `%c0` or `%C0`, `has_bad_utf8` if it contains `%c1` or `%C1`.

## UTF-16

`utf16` is set if all of this holds:

| Condition |
|---|
| length is above 2 and even |
| no pair of NUL bytes at positions (even, odd), except at the very end |
| the longest zero run at even **or** at odd positions is above 2 |

For the runs, there is a counter for even and one for odd positions. A NUL at a position after a byte that is not NUL adds 1 to the counter of its kind of position, and the highest count is kept. A NUL directly after a NUL sets both counters to 0. Any other byte sets the counter of its kind of position to 0.

The byte order is big endian if the value starts with `fe ff`, little endian if it starts with `ff fe`. Otherwise it is big endian if the highest count at even positions is larger than the one at odd positions, else little endian.

`utf16_to_utf8` leaves out the byte order mark and writes each unit of 16 bits as UTF-8 with 1 to 3 bytes. Surrogates are not joined, each one gives three bytes. Bytes from 0x80 are read as unsigned numbers. Entry `utf16-high-byte`.

```text
"a\x00b\x00c\x00" => "abc"
"\x00a\x00b\x00c" => "abc"
"\xff\xfea\x00b\x00c\x00" => "abc"
"\xfe\xff\x00a\x00b\x00c" => "abc"
"a\x00b\x00c" => not UTF-16
"a\x00b\x00" => not UTF-16
"a\x00\xe9\x00c\x00d\x00" => "a\xc3\xa9cd"  [utf16-high-byte]
"a\x00\xac c\x00d\x00e\x00" => "a\xe2\x82\xaccde"  [utf16-high-byte]
"\xe9\x00a\x00b\x00c\x00" => "\xc3\xa9abc"  [utf16-high-byte]
"a\x00b\x00c\x00\x00\x00d\x00" => not UTF-16
"a\x00b\x00c\x00\x00\x00" => "abc\x00"
```

## JSON: `looks_like_json`

A quick check of the first 16 bytes, not a validator. Whatever comes after them is not looked at. A value of less than 2 bytes gives false. NUL bytes are skipped, because of UTF-16. The result is true if no error occurred and neither of the two counters is below 0 at the end. Open brackets are fine.

- The counters are for `{ }` and `[ ]`: +1 and -1 for each such byte that is accepted. They are not matched against each other.
- Quote `Q` means `"`, or `%22`, or `%2` or `%` at the end of the value. Once `%22` or a beginning of it was a quote, the value counts as encoded. Inside strings and names, `%22` is a quote only if the value is encoded; else `%` is a normal byte there.
- Word `B` means `true`, `false`, `null`, or the beginning of one at the end of the value.
- Number `N` means a digit, or `-` at the end of the value, or `-` and a digit.

| State | Accepted | Next |
|---|---|---|
| Start | `{` / `[` | ObjStart / ArrStart |
| ObjStart | `}` / Q / space | ObjEnd / Name / same |
| ArrStart | `{` / `[` / `]` / N / Q / B / space | ObjStart / same / ArrEnd / Number / String / Word / same |
| ObjEnd, ArrEnd | `,` / `]` / `}` / `[` / `{` / space | Comma / ArrEnd / ObjEnd / ArrStart / ObjStart / same |
| Number | digit; `.` at the end of the value; `.` and a digit; exponent | same |
|  | space / `,` / `]` / `}` | NumberEnd / Comma / ArrEnd / ObjEnd |
| NumberEnd | space / `,` / `]` / `}` | same / Comma / ArrEnd / ObjEnd |
| Word | space / `,` / `]` / `}` | same / Comma / ArrEnd / ObjEnd |
| String | the first byte: Q gives StringEnd. Later `"`: stays if the byte before is `\` and the one before that is not, else StringEnd. Later `%22` if the value is encoded: StringEnd. Everything else: same |  |
| StringEnd | space / `,` / `]` / `}` / `:` | same / Comma / ArrEnd / ObjEnd / Colon |
| Name | as String, but the end goes to NameEnd |  |
| NameEnd | space / `:` | same / Colon |
| Comma | `{` / `[` / N / Q / B / space | ObjStart / ArrStart / Number / String / Word / same |
| Colon | as Comma, and `]` | ArrEnd |
| any | anything else | return false |

An exponent is `e` or `E` as the last byte. Otherwise a digit, `+` or `-` follows, and after it a digit. So `1e10` and `1e+5` are accepted, `1e5` is not.

The bytes "before" in String and Name are bytes of the value, also NULs that were skipped. At the end of the value, the next byte counts as NUL.

```text
"{" => false
"{}" => true
"[]" => true
"{\"a\":1}" => true
"[1e5]" => false
"[1e5,2]" => false
"[1e10]" => true
"[1e+5]" => true
"[1e" => true
"[1.5]" => true
"[1.]" => false
"[1." => true
"[-1]" => true
"[-a]" => false
"[-" => true
"[01]" => true
"[true]" => true
"[tru" => true
"[truex]" => false
"[t]" => false
"[nul" => true
"{a:1}" => false
"{\"a\" 1}" => false
"{%22a%22:1}" => true
"{%2" => true
"{%" => true
"[%22a%22]" => true
"[%22a\"]" => true
"[\"a\\\"b\"]" => true
"[\"a\\\\\"b\"]" => false
"{}}" => false
"[]]" => false
"{} {}" => true
"[1 2]" => false
"{\"a\":}" => false
"{\"a\":]" => false
"[\"a\":1]" => true
"[1,]" => false
"[,1]" => false
" {}" => false
"{\"abcdefghijklmnopq !! not json" => true
"[1,2,3,4,5,6,7,8 garbage" => true
"{\"a\":1}x" => false
"{," => false
"[1][2]" => true
"[1}" => false
"{\x00\"\x00a\x00\"\x00:\x001\x00}\x00" => true
"\x00{" => true
```

## Other forms of JSON

| Function | Rule |
|---|---|
| `is_screened_json(v)` | `v` matches `^"{\s*\\"\w+\\"\s*:\s*\\"["\w]` |
| `is_sensor_data(v)` | `v` starts with `{"sensor_data":"` |
| `prefixed_json(v)` | `v` has at least 4 bytes, and `-{` stands at a position `i` below `min(length, 32) - 2`. The result is `i + 1` for the smallest `i`. A `-{` at the very end is not found |
| `json_param(v)` | for text such as `name={...`, see below |

`json_param` needs a match of `\A[^<>{};,&\?\|=\s]+=[{\[][^;",}\]]*[,:"].+[\s\S]`, where `.` is any byte except LF. Then:

- The value has a `{`, and at least 8 bytes are left from the first one on: the name is everything before the byte in front of this `{`, the value is everything from the `{` on. For `a=[{"b":1}]` the name is `a=`.
- The value has a `{` with less than 8 bytes: no match.
- The value has no `{`: a match with an empty name and an empty value.

The examples show 0 or 1 for a match, then name and value. For `prefixed_json`, -1 means none.

```text
json_param "a={\"b\":1}" => 0 "" ""
json_param "a={\"b\":1}x" => 1 "a" "{\"b\":1}x"
json_param "a=[1,2,3]" => 1 "" ""
json_param "a=[{\"b\":1}]" => 1 "a=" "{\"b\":1}]"
json_param "a={b}" => 0 "" ""
json_param "a={b:1}" => 0 "" ""
json_param "a={\"\":1" => 0 "" ""
json_param "a&b={\"x\":1}" => 0 "" ""
json_param "a= {\"b\":1}" => 0 "" ""
json_param "={\"b\":1}" => 0 "" ""
json_param "a={\"b\":\n1}" => 1 "a" "{\"b\":\n1}"
json_param "a={\"b\":1}&c=2" => 1 "a" "{\"b\":1}&c=2"
json_param "a={bcdef:12}" => 1 "a" "{bcdef:12}"
is_screened_json "\"{\\\"a\\\":\\\"b\\\"}\"" => 1
is_screened_json "\"{ \\\"a\\\" : \\\"b" => 1
is_screened_json "\"{\\\"a\\\":1" => 0
is_screened_json "\"{\\\"a\\\":\\\"" => 0
is_screened_json "\"{\\\"a-b\\\":\\\"b" => 0
is_screened_json "\"{\\\"a\\\":\\\"-" => 0
is_sensor_data "{\"sensor_data\":\"x" => 1
is_sensor_data "{ \"sensor_data\":\"x" => 0
is_sensor_data "{\"sensor_data\": \"x" => 0
prefixed_json "1-{\"a\":1}" => 2
prefixed_json "-{ab" => 1
prefixed_json "abc" => -1
prefixed_json "-{a" => -1
prefixed_json "1234-{" => -1
prefixed_json "12-{" => -1
prefixed_json "-{}x" => 1
prefixed_json "0123456789012345678901234567--{" => -1
prefixed_json "01234567890123456789012345678-{x" => 30
prefixed_json "012345678901234567890123456789-{x" => -1
```

## PHP, Confluence and operators in names

| Function | True if |
|---|---|
| `is_php(v)` | `v` matches `^(N;)\|^([ibdsOoCcRra]:\d+)` |
| `is_confluence(v)` | the whole of `v` has the form `{[^"]+:.+\|[^\|]+}`: `{`, at least one byte that is no `"`, `:`, at least one byte, `\|`, at least one byte that is no `\|`, `}`. Here `.` includes LF |
| `is_nosql_key(name)` | `name` contains `\w{1,48}\s*[\[\{\(]\s*\$\w{1,48}\s*[\]\}\)]` |

```text
is_nosql_key "a[$ne]" => true
is_nosql_key "a[ $ne ]" => true
is_nosql_key "[$ne]" => false
is_nosql_key "a{$ne)" => true
is_nosql_key "a[ne]" => false
is_nosql_key "a[$]" => false
```

## Content type

`ContentType::detect` gets the first key of the header value, see `header.md`. It ends at the first NUL. The first row that fits decides, in any case:

| Condition | Result |
|---|---|
| the text after the last `+` is exactly `xml` | Xml |
| no `/` | Unknown |
| the text after the last `/` is `xml` | Xml |
| the text after the last `/` is `json`, or the text starts with `application/json` | Json |
| starts with `application/graphql` | GraphQl |
| starts with `text/html` | Html |
| starts with `multipart/form-data` | Multipart |
| starts with `application/x-www-form-urlencoded` | UrlEncoded |
| starts with `application/vnd.ms-sync.wbxml` | Wbxml |
| else, also for `application/vnd.api+json` | Unknown |

```text
"application/json" => Json
"application/json;x" => Json
"text/json" => Json
"application/vnd.api+json" => Unknown
"image/svg+xml" => Xml
"text/XML" => Xml
"application/graphql" => GraphQl
"application/graphql-x" => GraphQl
"text/html" => Html
"multipart/form-data" => Multipart
"application/x-www-form-urlencoded" => UrlEncoded
"application/vnd.ms-sync.wbxml" => Wbxml
"json" => Unknown
"text/plain" => Unknown
"application/json-patch+xml" => Xml
```

## HTML tags: `starts_with_html_tag`

The caller gives the text after a `<`. The result is true if it starts with one of these names, in any case, and the next byte is a space character, `>` or `/`. The end of the text does not count, so `b` alone gives false.

```text
a abbr acronym address applet embed object area article aside audio b base basefont bdi bdo big
blockquote body br button canvas caption center cite code col colgroup datalist dd del details dfn
dialog dir ul div dl dt em fieldset figcaption figure font footer form frame frameset h1 h6 head
header hr html i iframe img input ins kbd keygen label legend li link main map mark menu menuitem
meta meter nav noframes noscript ol optgroup option output p param pre progress q rp rt ruby s samp
script section select small source video span strike strong style sub summary sup table tbody td
textarea tfoot th thead time title tr track tt u var wbr event-source math svg h2 h3 h4 h5
```

```text
"b>" => true
"B >" => true
"br/" => true
"bx>" => false
"b" => false
"script\t" => true
"html" => false
"article>" => true
"h6>" => true
```

## Binary data and files

| Function | True if |
|---|---|
| `Samples::is_binary(v)` | `v` has at least two NUL bytes anywhere, or matches the pattern `format_magic_binary_re` of the model, see `signatures.md` |
| `has_pdf_header(v)` | `v` has at least 10 bytes, and `%PDF-` stands completely in the first 64 bytes |
| `file_type(v)` | see `skipped.md` |
| `is_wbxml(v)` | the fields below can be read one after the other |

| Field | Coding | Condition |
|---|---|---|
| version | 1 byte | 1, 2 or 3 |
| public id | `mb_u32` | any |
| charset | `mb_u32` | one of 0, 3-12, 17, 106, 1000, 1015, 2026 |
| length of the string table | `mb_u32` | not more than the bytes that are left |

`mb_u32` has up to 5 bytes with 7 bits each, the highest first. The bit 0x80 says that another byte follows; in the fifth byte it is an error. The value wraps at 32 bits. Four bytes such as `\x01\x00\x00\x00` are enough.

## Query of a URL: `query_offset`

For a value that is a URL. The result is the place where its query starts, or none. In the steps, "has" means the statistics of the value (`slash`, `equal`, `colon`), as in `select.md`. They come from the text in which HTML entities are decoded, so a character that is written as an entity counts. Everything else, such as "starts with", the length and the bytes that are skipped, is about the value as it is.

1. The value has `/` and `=`, more than 1 byte and starts with `/`: skip this byte and `[A-Za-z0-9._-]*` after it. If the value also has a `:` and more than 7 bytes, skip one more byte.
2. Otherwise the value has `:` and `/`, more than 7 bytes and starts with `http://` or `https://` in lower case: skip that and `[A-Za-z0-9.:@_-]*`. The next byte must be a `/`, else there is no query.
3. Otherwise there is no query.
4. The query starts after the first `?` at or after this place. The search ends at a NUL. Without a `?` there is no query.

The result can be the length of the value, if the `?` is its last byte.

```text
"/a/b?c=1" => 5
"/p?a=1&b=2" => 3
"/a/b?u=http://h/x" => 5
"/a=1" => none
"a/b?c=1" => none
"http://h/p?a=1" => 11
"https://u@h:80/p/q?a=1" => 19
"http://h?a=1" => none
"HTTP://h/p?a=1" => none
"/a/b=1?" => 7
"/p?a&#61;1" => 3
"/p?a" => none
```
