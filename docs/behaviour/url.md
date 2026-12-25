# URL-encoded fields

The decoder for queries, forms and cookies: `name=value&name=value`. In Rust it is `UrlEncoded`, the C++ source is `components/security_apps/waap/waap_clib/ParserUrlEncode.cc`.

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

## Options

| Option | Default | Meaning |
|---|---|---|
| separator | `&` | the byte between two fields. The deep decoder also uses `;`, `\|`, `*` and `,` |
| percent | on | `%XX` becomes a byte |
| plus | on | `+` becomes a space |

## Rules

- The first `=` ends the name. Every other `=` belongs to the value.
- A field without `=` has an empty value.
- Nothing between two separators is a field too, with an empty name and an empty value. So is the end of the input after a separator, and an empty input.
- The options act on names and values in the same way. Separators and `=` are found before anything is decoded, so `%26` and `%3D` are plain text.
- Hex digits have both cases.
- A `%` that begins no escape stays, and the byte after it is read as usual. Entry `url-percent-sign`.
- An escape that is cut off by the end of the input stays as it is. Entry `url-cut-escape`. If a limit cuts the input, it is left out.
- Names keep all their spaces. Entry `url-name-space`.
- A raw byte below 0x20 or above 0x7E makes the input `Malformed` from there on. It is decoded like any other byte, and so is the rest. Entry `url-raw-byte`. Bytes that come from an escape are not tested.
- The result is the same for every way of cutting the input into pieces.

## Examples

```text
"" => "" ""
"a=1&b=x%20y+z" => "a" "1", "b" "x y z"
"a=%2f%2F" => "a" "//"
"%61+b%zz=1" => "a b%zz" "1"
"a=1&a=2" => "a" "1", "a" "2"
"=v&k&&" => "" "v", "k" "", "" "", "" ""
"=&k=" => "" "", "k" ""
"&a=1" => "" "", "a" "1"
"a=1&" => "a" "1", "" ""
"a=%zz%4" => "a" "%zz%4"  [url-cut-escape]
"a=%" => "a" "%"  [url-cut-escape]
"a=%&b=%4&c%=%+%%41" => "a" "%", "b" "%4", "c%" "% %A"  [url-percent-sign, url-cut-escape]
"a%3Db=%26c%2541" => "a=b" "&c%41"
"a=b=c" => "a" "b=c"
"a=%00%ff" => "a" "\x00\xff"
" \x00\xff=\n\xc3" => " \x00\xff" "\n\xc3"; Malformed  [url-raw-byte]
"a+ b=1" => "a  b" "1"  [url-name-space]
```

With the separator `;`, `a=1&2;b=3` has the fields `a` = `1&2` and `b` = `3`. Without the option plus, `a+b=1+2` has the name `a+b` and the value `1+2`.
