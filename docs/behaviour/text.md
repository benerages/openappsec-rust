# Percent encoding, pairs, delimited lists and screened JSON

Four small decoders for text. The C++ sources are `ParserPercentEncode.cc`, `ParserPairs.cc`, `ParserDelimiter.cc` and `ParserScreenedJson.cc` in `components/security_apps/waap/waap_clib`.

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

All of them give the same result for every way of cutting the input into pieces.

## Percent encoding

It reports one field with an empty path, also for empty input. `%XX` becomes a byte, with hex digits of both cases. Everything else stays as it is:

- `+` is a plus sign, not a space.
- A `%` that begins no escape stays, and the bytes after it are read as usual: `%%41` is `%A`, `%4%41` is `%4A`.
- An escape that is cut off by the end stays: `%41%4` is `A%4`. Entry `percent-cut-escape`.

A raw byte from 0x00 to 0x1F or from 0x80 makes the input `Malformed` from there on. It is decoded like any other byte, and so is the rest. Entry `percent-raw-byte`. Bytes that come from an escape are not tested.

```text
"" => "" ""
"abc" => "" "abc"
"a%41b" => "" "aAb"
"%41%42" => "" "AB"
"a%4" => "" "a%4"  [percent-cut-escape]
"%41%4" => "" "A%4"  [percent-cut-escape]
"%41%" => "" "A%"  [percent-cut-escape]
"a%" => "" "a%"  [percent-cut-escape]
"%zz" => "" "%zz"
"%%41" => "" "%A"
"%4%41" => "" "%4A"
"%4g" => "" "%4g"
"a+b" => "" "a+b"
"a%20b" => "" "a b"
"abcd" => "" "abcd"
"a\nb" => "" "a\nb"; Malformed  [percent-raw-byte]
"\xc3\xa9" => "" "\xc3\xa9"; Malformed  [percent-raw-byte]
"a\x00b" => "" "a\x00b"; Malformed  [percent-raw-byte]
"%00%ff" => "" "\x00\xff"
"a b" => "" "a b"
"%41%zz" => "" "A%zz"
"a%0ab" => "" "a\nb"
"ok\x7f" => "" "ok\x7f"
```

## Pairs

Text of the form `name=value&name=value`, in which brackets protect the `&`. Nothing is decoded. The deep decoder uses it for a value with the form `name={...}`.

| Part | Byte | Meaning |
|---|---|---|
| name | `=` | the name ends, the value begins |
| name | `&` | reports the name with an empty value, a new name begins |
| name | other | belongs to the name |
| value | `{`, `[` | counter + 1; belongs to the value |
| value | `}`, `]` | counter - 1; belongs to the value |
| value | `&` and the counter is 0 | reports the field, a new name begins |
| value | other, also `=`, and `&` if the counter is not 0 | belongs to the value |

- The counter starts at 0 and is kept for the whole input. It can be negative. It looks neither at quotes nor at the kind of bracket.
- The end of the input reports a field too, also an empty one: `a=1&` gives a second field with an empty name and an empty value.
- Names keep all their spaces. Entry `pairs-name-space`.
- A control character other than tab, line feed, vertical tab, form feed and carriage return makes the input `Malformed` from there on. It belongs to the text like any other byte, and reading goes on. Entry `pairs-control-byte`.

```text
"" => "" ""
"a=1&b=2" => "a" "1", "b" "2"
"a=1" => "a" "1"
"a" => "a" ""
"a&b=1" => "a" "", "b" "1"
"a=1&" => "a" "1", "" ""
"&a=1" => "" "", "a" "1"
"a=1&&b=2" => "a" "1", "" "", "b" "2"
"=v" => "" "v"
"a=b=c" => "a" "b=c"
"a b=1" => "a b" "1"  [pairs-name-space]
" a=1" => " a" "1"  [pairs-name-space]
"a =1" => "a " "1"  [pairs-name-space]
"ab=1" => "ab" "1"
"a= 1 " => "a" " 1 "
"a={\"x\":1&2}&b=3" => "a" "{\"x\":1&2}", "b" "3"
"a=[1&b=2" => "a" "[1&b=2"
"a=]&b=2" => "a" "]&b=2"
"a=%41+x" => "a" "%41+x"
"a=x\ny" => "a" "x\ny"
"a=x\x01y&b=2" => "a" "x\x01y", "b" "2"; Malformed  [pairs-control-byte]
"a=\xc3\xa9" => "a" "\xc3\xa9"
"{=1&b=2" => "{" "1", "b" "2"
"a={}&b={&}" => "a" "{}", "b" "{&}"
"a\x00=1" => "a\x00" "1"; Malformed  [pairs-control-byte]
"a=[&" => "a" "[&"
"a\nb=1" => "a\nb" "1"  [pairs-name-space]
"a=%41+x&%62+c=1" => "a" "%41+x", "%62+c" "1"
"a=%4" => "a" "%4"
"a=%" => "a" "%"
"a=%&b=1" => "a" "%", "b" "1"
"a=%zz" => "a" "%zz"
"a=%7b&b=1" => "a" "%7b", "b" "1"
"a%20b=1" => "a%20b" "1"
```

## Delimited lists

The parts of a text between two delimiters. All parts have the same path:

| Delimiter | Key of every part |
|---|---|
| `\|` | `pipe` |
| `;` | `sem` |
| `*` | `asterisk` |
| `,` | `comma` |
| `&` | `amp` |
| `/` | name of the stage, such as `url` |

- Every delimiter ends a part, except one at the very start: `|a` has one part.
- The end of the input ends a part too, also an empty one: `a|` has the parts `a` and an empty one.
- An input without a delimiter gives no field and is `Malformed`, with its length as the offset. This includes empty input.
- Nothing is decoded, and every byte is allowed.

With the delimiter `|` and the path `pipe`:

```text
"" => no field; Malformed
"a|b" => "pipe" "a", "pipe" "b"
"abc" => no field; Malformed
"|a" => "pipe" "a"
"a|" => "pipe" "a", "pipe" ""
"|" => "pipe" ""
"||" => "pipe" "", "pipe" ""
"a||b" => "pipe" "a", "pipe" "", "pipe" "b"
"|a|" => "pipe" "a", "pipe" ""
"ab|c" => "pipe" "ab", "pipe" "c"
"ab" => no field; Malformed
"a\x00|b" => "pipe" "a\x00", "pipe" "b"
```

With the delimiter `/` and the path `url`, `/a/b/` gives `a`, `b` and an empty part, and `//a` gives an empty part and `a`.

## Screened JSON

JSON that was written into a JSON string, such as `"{\"a\":\"b\"}"`. It reports one field with the path `json_unscreened`.

| Position | Byte | Output |
|---|---|---|
| first byte | any | nothing, it is taken as the opening quote |
| after that | `"` | nothing |
| | `\` and then `\` or `"` | the second byte |
| | `\` and another byte | both |
| | other | the byte |

- If the input ends directly after the `\` of an escape, there is no field and the input is `Malformed`, with its length as the offset.
- The path is `json_unscreened` once, however long the value is. Entry `screened-name`.

```text
"" => "json_unscreened" ""
"\"{\\\"a\\\":\\\"b\\\"}\"" => "json_unscreened" "{\"a\":\"b\"}"
"\"{\\\"a\\\":1}" => "json_unscreened" "{\"a\":1}"
"xab" => "json_unscreened" "ab"
"\"a\\\\b" => "json_unscreened" "a\\b"
"\"a\\nb" => "json_unscreened" "a\\nb"
"\"a\\" => no field; Malformed
"\"a\"b" => "json_unscreened" "ab"
"\"" => "json_unscreened" ""
"\"a\\\"b" => "json_unscreened" "a\"b"
"\"\\u0041" => "json_unscreened" "\\u0041"
"\"\\\\\\\"" => "json_unscreened" "\\\""
```
