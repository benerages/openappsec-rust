# Text in binary data

The C++ source is `ParserBinary.cc` in `components/security_apps/waap/waap_clib`.

- The decoder reports one field with the path `text`.
- The value consists of all runs of at least 10 bytes from 0x20 to 0x7E, joined without anything between them. All other bytes end a run, also tab and LF. Shorter runs are left out.
- The field is reported at the end in every case, also with an empty value. For empty input, path and value are empty.
- The input is always `Complete`.

## Examples

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

```text
"" => "" ""
"0123456789" => "text" "0123456789"
"012345678" => "text" ""
"012345678\x00" => "text" ""
"\x00abcdefghij\x00short\x00klmnopqrst\x00" => "text" "abcdefghijklmnopqrst"
"abcdefghij" => "text" "abcdefghij"
"abcdefghi" => "text" ""
"abcdefghijkl\x00" => "text" "abcdefghijkl"
"abc\x00defghijklm" => "text" "defghijklm"
"abcdefghijklmn\x00op" => "text" "abcdefghijklmn"
"abcdefghijkl\x00xyz" => "text" "abcdefghijkl"
"\x00\x01" => "text" ""
"line one text\nline two text\ttabbed text here" => "text" "line one textline two texttabbed text here"
"\xc3\xa4\xc3\xb6\xc3\xbcabcdefghij" => "text" "abcdefghij"
"abcde\x00fghijklmnop\x00" => "text" "fghijklmnop"
```

`x` 16384 times gives the same value.
