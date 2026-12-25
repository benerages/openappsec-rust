# Confluence macros

Text of the form `{name:attribute=value|attribute=value}`. The C++ source is `ParserConfluence.cc` in `components/security_apps/waap/waap_clib`.

| State | Byte | Action | Next |
|---|---|---|---|
| start | `{` | - | name |
| start | other | error | |
| name | `:` | the path begins with the name and a dot | attribute start |
| name | `"` | error | |
| name | other, also `}` | belongs to the name | name |
| attribute start | any | the same byte again | attribute name |
| attribute name | `=` | the path is complete | value |
| attribute name | `\|` | a field with an empty value | attribute start |
| attribute name | `}` | a field with an empty value | end |
| value | `\|` | the field is complete | attribute start |
| value | `}` | the field is complete | end |
| value | other, also `=`, `:` and `"` | belongs to the value | value |
| end | any | error. Entry `confluence-trailing-byte` | |

- After an error nothing more is read. The input is `Malformed` with the offset of the byte.
- Input that ends in another state than "end" is `Malformed`. A field that is not complete is not reported.
- Every byte is allowed, and nothing is decoded.

## Examples

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

```text
"" => no field; Malformed
"{a:b=c|d=e}" => "a.b" "c", "a.d" "e"
"{a:b=c|d}" => "a.b" "c", "a.d" ""
"{a:b}" => "a.b" ""
"{a:|}" => "a." "", "a." ""
"{a:b=c=d}" => "a.b" "c=d"
"{a:b=c}x" => "a.b" "c"; Malformed
"{a:b=c}xy" => "a.b" "c"; Malformed
"{a:b=c}}" => "a.b" "c"; Malformed
"{a\"b:c=d}" => no field; Malformed
"{a:b=c" => no field; Malformed
"x" => no field; Malformed
"{}" => no field; Malformed
"{a:b=\"c\"|x=1}" => "a.b" "\"c\"", "a.x" "1"
"{a:b=c:d}" => "a.b" "c:d"
"{a:=c}" => "a." "c"
"{a:b=}" => "a.b" ""
"{a:}" => "a." ""
"{abc:de=f|x=1}" => "abc.de" "f", "abc.x" "1"
"{abc:de=f}" => "abc.de" "f"
"{abc:de=fg|h=i}" => "abc.de" "fg", "abc.h" "i"
"{abc:de=g}" => "abc.de" "g"
"{abc:de=g}xx" => "abc.de" "g"; Malformed
"{abc:de=g}x" => "abc.de" "g"; Malformed
"{a:b=\x00}" => "a.b" "\x00"
"{a:b}x" => "a.b" ""; Malformed  [confluence-trailing-byte]
"{a:b}xy" => "a.b" ""; Malformed
```
