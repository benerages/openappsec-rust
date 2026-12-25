# Choosing a decoder

`select` says which decoder takes a value apart, or none. The C++ source is `DeepParser::createInternalParser` in `components/security_apps/waap/waap_clib/DeepParser.cc`.

It gets the value `v`, the statistics of the value, its place and the context of the request. The tests that the table names are in `detect.md`. The deep decoder calls it once for a value, with the first part of it, and gives later parts to the same decoder; see `deep.md`.

- **The first row that fits decides.** There is one decoder at most.
- The offset says how many bytes at the start of the value the decoder does not get. It is 0 unless the row gives another one.
- "`v`" is the value as it is. "Has" and `url_encoded` come from the statistics, and so from the text in which HTML entities are decoded.
- "Depth" is the number of values around this one plus 1, so it is 1 for a value of the request itself. "Key depth" is the number of names in the path, without the location, plus 1 for the location.

## Terms

| Term | Meaning |
|---|---|
| top data | depth 1, or depth 2 inside a multipart body |
| whole | the value is complete, it is not one part of a long value |
| GraphQL place | whole, and one of: the own name (`deep.md`) is `query`, depth 1, `url_param` or `referer_param`; depth 1, `body`, content type GraphQL; the own name is `query`, depth 2, `body`, content type JSON |
| learned types | the types of the parameter that were learned, for the key from `filter_key` (`score.md`) with the full name (`deep.md`). Without learned types, none of the "learned" rows fits |
| of a type | `Samples::types(v)` has the type, see `signatures.md` |
| learned delimiter | At most one is picked, before rows 17 to 22 are looked at: the first of ampersand, pipes, semicolon, asterisk, comma that was learned, in this order. The order of the rows does not matter for it. If `v` is not of the picked type itself, there is no learned delimiter and none of the rows 17 to 22 fits, also if another one was learned |
| pair text | every piece between the delimiters has a `=`. An empty last piece is fine |
| ampersand pairs | `v` has a `&` and two `=`, no decoder `Binary` is open, and `v` has no space character or is the value of a cookie (location `cookie`, key depth 2) |
| binary | `Samples::is_binary(v)` |
| group A | has `/`, has `:` or `=`, has no `<` |
| group B | not group A |

## The table

In the column "Decoder", `UrlEncoded` has the separator, then what it decodes: `%` for `%XX` and `+` for the plus sign.

| No. | Condition | Decoder |
|---|---|---|
| 1 | `is_screened_json(v)` | `ScreenedJson` |
| 2 | depth 1, `body`, `is_sensor_data(v)` | `SensorData` |
| 3 | depth 2, `cookie`, `prefixed_json(v)` has a result | `Json`, with this result as the offset |
| 4 | `html_input` was learned and `v` is of that type; not `referer`, not `url` | `Html` |
| 5 | `body`, `v` starts with the bytes `1f 8b` | `Gzip` |
| 6 | `is_php(v)` | `Php` |
| 7 | GraphQL place, `v` is not empty, and the JSON decoder reports an error in it | `GraphQl` |
| 8 | `v` starts with `[` or `{`, `is_confluence(v)` | `Confluence` |
| 9 | `v` starts with `[` or `{`, `looks_like_json(v)`, `v` contains `%22`, has no `"` | `Percent` |
| 10 | `v` starts with `[` or `{`, `looks_like_json(v)` | `Json` |
| 11 | `v` has more than 4 bytes and starts with `<`; not `referer`, `referer_param`, `url` or `url_param`; not `starts_with_html_tag` for the text after the `<` | `Xml` |
| 12 | depth 1, `body`, there is a boundary | `Multipart` |
| 13 | top data and (`binary_input` was learned and `v` is of that type, or binary), `has_pdf_header(v)` | `Pdf` |
| 14 | as 13, but no PDF header; `file_type(v)` has a result | `File` with this type |
| 15 | as 13, but neither | `Binary` |
| 16 | the Base64 test found a file type | `File` with this type |
| 17 | learned delimiter pipes, pair text | `UrlEncoded` `\|`, `%` and `+` |
| 18 | learned delimiter pipes | `Delimited` `\|`, name `pipe` |
| 19 | learned delimiter semicolon, pair text / not | `UrlEncoded` `;`, `%` and `+` / `Delimited` `;`, name `sem` |
| 20 | learned delimiter asterisk, pair text / not | `UrlEncoded` `*`, `%` and `+` / `Delimited` `*`, name `asterisk` |
| 21 | learned delimiter comma, pair text / not | `UrlEncoded` `,`, `%` and `+` / `Delimited` `,`, name `comma` |
| 22 | learned delimiter ampersand, pair text / not | `UrlEncoded` `&`, `%` and `+` / `Delimited` `&`, name `amp` |
| 23 | group A, `query_offset(v)` has a result | `UrlEncoded` `&`, `+`, and `%` if `url_encoded` and not `has_bad_utf8(v)`; the result is the offset |
| 24 | group A, not `has_bare_utf8(v)`, ampersand pairs | `UrlEncoded` `&`, `+`, and `%` if `url_encoded` and not `has_bad_utf8(v)` |
| 25 | group A, not `has_bare_utf8(v)`, `url_encoded`, not `has_bad_utf8(v)` | `Percent` |
| 26 | group B, not `has_bare_utf8(v)`, ampersand pairs | `UrlEncoded` `&`, `+`, and `%` if `url_encoded` |
| 27 | group B, not `has_bare_utf8(v)`, `url_encoded`, not `has_bad_utf8(v)` | `Percent` |
| 28 | `json_param(v)` has a match | `Pairs` |
| 29 | else | none |

If row 23 fits, rows 24 to 27 are not looked at. A value of group A never gets to rows 26 and 27.

Row 7 runs the JSON decoder over the value without its end, so JSON that stops early is no error there. Several JSON values one after the other are no error either.

Before row 4, the deep decoder also notes whether a body is WBXML: depth 1, location `body`, not UTF-16, and `is_wbxml(v)`. This does not change the choice.

The content types JSON, XML, HTML and `application/x-www-form-urlencoded` do not choose a decoder.

## Examples

| Value | Place | Choice |
|---|---|---|
| `{"a":1}` | `body`, depth 1 | `Json` |
| `{"a":1}` | `body`, depth 1, with a boundary | `Json`, because row 10 comes before row 12 |
| `5-{"a":1}` | `cookie`, depth 2 | `Json`, offset 2 |
| `/p?a=1&b=2` | `url_param`, depth 1 | `UrlEncoded`, `&`, offset 3 |
| `a=1&b=2` | `body`, depth 1 | `UrlEncoded`, `&` |
| `a%20b` | `url_param`, depth 1 | `Percent` |
| `<abcd>x</abcd>` | `body`, depth 1 | `Xml` |
| `<abcd>x</abcd>` | `url_param`, depth 1 | none |
| `a={"b":1}x` | `url_param`, depth 1 | `Pairs` |
| `plain` | anywhere | none |
