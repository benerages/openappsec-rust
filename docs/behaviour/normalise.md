# Normalising a value

`unescape` and the single steps that the scan (`scan.md`) uses. In Rust they are in the module `normalise`; `unquote` and `decode_entities` are in `oas_decode::detect`. The C++ sources are `Waf2Util.cc`, `Waf2Util.h` and `WaapAssetState.cc` in `components/security_apps/waap/waap_clib`.

Values are byte strings and never text: NUL and bytes from 0x80 are ordinary bytes. All classes of characters are ASCII only. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote.

## `unescape`

One pass over all steps. It is not repeated until nothing changes.

| No. | Step |
|---|---|
| 1 | `fix_nbsp` |
| 2 | `filter_unicode` |
| 3 | `filter_utf7` |
| 4 | `unquote` with `+` as a space |
| 5 | `fix_nbsp` |
| 6 | `filter_unicode` |
| 7 | `decode_entities` |
| 8 | `backslashes` |
| 9 | `filter_unicode` |
| 10 | `unquote` with `+` as a space |
| 11 | `unescape_unicode` |
| 12 | `filter_unicode` |
| 14 | `trim_spaces` |
| 15 | `A`-`Z` to lower case |

The numbers are those of the C++ source, where step 13 does nothing.

- The result has only the bytes 0x00 to 0x7F and is never longer than the input. NUL bytes stay.
- Percent escapes are decoded twice (steps 4 and 10), entities once (7), backslashes twice with different rules (8 and 11).
- After step 7 there is no `fix_nbsp`, so `&nbsp;` disappears and does not become a space.
- A call counts the length of the value once as work.

## `fix_nbsp`

Each byte 0xA0 becomes a space, unless the byte before it **in the input** is 0xC3, 0xC4 or 0xC5. At the start of the value, the byte before counts as 0. A lead byte 0xC2 stays; `filter_unicode` drops it.

## `filter_unicode`

State: `acc: u32 = 0`, `left = 0`. For each byte `b`:

| Condition | Action |
|---|---|
| `b < 0x80` | output `b`; `left = 0`; **`acc` stays as it is** |
| `left == 0`, `b & 0xE0 == 0xC0` | if `b & 0x1E != 0` then `acc = b & 0x1F`, else `acc` stays; `left = 1` |
| `left == 0`, `b & 0xF0 == 0xE0` | `acc = b & 0x0F`; `left = 2` |
| `left == 0`, `b & 0xF8 == 0xF0` | `acc = b & 7`; `left = 3` |
| `left == 0`, `b & 0xFC == 0xF8` | `acc = b & 3`; `left = 4` |
| `left == 0`, `b & 0xFE == 0xFC` | `acc = b & 1`; `left = 5` |
| `left == 0`, any other byte (0x80-0xBF, 0xFE, 0xFF) | drop |
| `left > 0`, any byte from 0x80, also one that is no continuation byte | `acc = (acc << 6) \| (b & 0x3F)` (wrapping); `left -= 1`; if now 0: output `ascii_of(acc)` if there is one, then `acc = 0` |

A sequence that is not complete at the end gives nothing.

`ascii_of(code)`, also used by `unescape_unicode`:

| Code | Result |
|---|---|
| 0x00-0x7F | the byte itself |
| 0xFF01-0xFF5E | `code - 0xFF01 + 0x21` |
| 0x2028, 0x2029 | LF |
| 0x2215 | `/` |
| 0x2216, 0xEFC8, 0xF025 | `\` |
| 0x00C0-0x017F without 0xD7 and 0xF7 | character number `code - 0xC0` of the table below |
| anything else | nothing |

```text
AAAAAAACEEEEIIIIDNOOOOO?OUUUUYTsaaaaaaaceeeeiiiidnooooo?ouuuuyty
AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlL
lLlNnNnNnnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs
```

These are three lines with 64 characters each, joined without anything between them. The two `?` are never used.

## `filter_utf7`

At each `+`:

| What follows | Output | Continue at |
|---|---|---|
| end of value | `+` | end |
| `-` | `+` | after the `-` |
| a chunk that decodes (see below) | the decoded bytes | after the closing `-` |
| anything else | `+` **and the next byte unchanged**, also if that is another `+` | after that byte |

Decoding a chunk starts after the `+`. `A-Z a-z 0-9 + /` stand for 0 to 63.

| Event | Action |
|---|---|
| byte of the alphabet | `acc = acc << 6 \| v`; `bits += 6`; if `bits >= 16`, take a code (see below) |
| `-` | success if at least one byte was decoded, else failure. Bits that are left over are ignored |
| any other byte, or end of value | failure, everything decoded so far is dropped |

Take a code: `code = (acc >> (bits - 16)) & 0xFFFF`. If it is one of 0xFF01-0xFF5E, 0x2028, 0x2029, 0x2215, 0x2216, 0xEFC8 and 0xF025, `ascii_of` replaces it. Latin letters are **not** replaced here. If the code is then neither 0 nor in 0x20-0x7E, the chunk fails. Otherwise it is written as one byte. After that `bits -= 16` and `acc = acc & (1 - (1 << bits))`, in `u32` with wrapping subtraction. Keep this formula as it is.

## `unquote`

| State | Byte | Output | Next state |
|---|---|---|---|
| copy | `+` | space (`+` if `plus` is false) | copy |
| copy | `%` | nothing | first |
| copy | other | the byte | copy |
| first | hex digit `h` | nothing | second |
| first | `%` | `%` | first |
| first | other | `%`, the byte (`+` stays `+`) | copy |
| second | hex digit | the decoded byte | copy |
| second | `%` | `%`, `h` | first |
| second | other | `%`, `h`, the byte (`+` stays `+`) | copy |
| first, at the end |  | `%` |  |
| second, at the end |  | `%`, `h` |  |

Hex digits have both cases. `h` is written as it was read. The decoder `UrlEncoded` has another rule for an invalid escape (`url.md`), so the two functions stay separate.

## `decode_entities`

The names are looked up in the table at the end of this file, **in its order**, and their case counts. `emit(code)` writes a code point as UTF-8 with 1 to 3 bytes. Surrogates are written like any other code.

| State | Byte | Action |
|---|---|---|
| copy | `&` | remember the position as `mark`; go to escape |
| copy | other | output |
| escape | letter | candidates = entities whose name begins with this letter. None: output `&` and the letter, go to copy. Else `n = 1`, go to named |
| escape | `#` | go to number start |
| escape | other, also `&` | output `&` and the byte, go to copy |
| named | any byte `b` | see below |
| number start | `x`, `X` | value = 0, no digits yet; go to hex |
| number start | digit | value = digit; go to decimal |
| number start | `&` | output the input from `mark` up to here; set `mark`; go to escape |
| number start | other | output the input from `mark` up to and with this byte; go to copy |
| decimal, hex | digit of that base | `value = value * base + digit` in `u16`, wrapping |
| decimal, hex | other byte `b` | first: if there were digits, `emit(value)`, else output the input from `mark` up to `b`. Then: if `b` is `&`, set `mark` and go to escape. Else go to copy, and output `b` unless it is `;` and there were digits |

"Named", with the byte `b`: go through the candidates in the order of the table. `last` is the candidate that was looked at last, **also if it is removed now**. Keep those whose character number `n` is `b`. If any are left, `n += 1`.

| After that | Action |
|---|---|
| none left | output `&`, the `n` characters matched so far, and `b` (also if `b` is `&`); go to copy |
| some left and `b` is `;` | `emit(value of last)`; go to copy |
| some left | stay |

Because of this rule, `last` can be another name than the one in the value. These names give the character in the second column:

| Name | Character |
|---|---|
| `num;` | 0x2007 |
| `ldquo;` | 0x201E |
| `plus;` | 0xB1 |
| `theta;` | 0x3D1 |
| `comma;` | 0x40 |
| `pi;` | 0x3D6 |
| `not;` | 0x2209 |
| `sub;` | 0x2286 |
| `emsp;` | 0x2005 |
| `sup;` | 0x2287 |
| `lsquo;` | 0x201A |

At the end of the value:

| State | Output |
|---|---|
| escape | `&` |
| named | `&` and the first `n` characters **of the name of `last`**, which can be another name than the one in the value: `&lt` gives `&lo`, `&gt` gives `&ge` |
| number start, or decimal/hex without digits | the input from `mark` |
| decimal, hex with digits | `emit(value)`; the `;` is not needed |

## `backslashes`

| After `\` | Result |
|---|---|
| `a b e t n v f r` | 7, 8, 27, 9, 10, 11, 12, 13 |
| `? \ " '` | that character |
| `0`-`7` | up to three octal digits; value modulo 256 |
| `x` and exactly two hex digits | the byte |
| `x` and fewer than two hex digits | unchanged from the `\`; the byte that ended it is handled anew (a `\` begins the next escape) |
| other byte | unchanged, both bytes |
| end of value | `\` |

A byte that ends an octal number early is copied, or begins the next escape if it is a `\`. An octal number at the end is written.

## `unescape_unicode`

| Form | Result |
|---|---|
| `\u` + 4 hex digits, `\U` + 8 hex digits | `ascii_of(code)`, nothing if there is none |
| `\x` + hex digits | leading zeros are skipped; then up to two digits, beginning with the first that is not zero. The result is one byte, **not** limited to 0x7F. All zeros give one NUL |
| `\u`, `\U` cut off by the end of the value | unchanged |
| `\u`, `\U` with too few digits, then another byte | unchanged including that byte. If it is a `\`, it does not begin an escape |
| `\x` followed by a byte that is no hex digit | unchanged including that byte, same as above |
| `\` + other byte | unchanged, both bytes. So `\\` is passed as a pair |
| `\` at the end | unchanged |

A `\` directly after the digits of `\x` begins the next escape. After the last digit of `\u`, the next byte is handled as usual. `%u` is not decoded here.

## `trim_spaces`

Every run of whitespace becomes at most two bytes. The states are `text` (start), `space`, `cr`, `lf`, `crlf` and `lfcr`.

| Byte | text | space | cr | lf | crlf, lfcr |
|---|---|---|---|---|---|
| tab, space, FF, VT | output; space | drop | drop | drop | drop |
| CR | output; cr | **replace the last output byte**; cr | drop | output; lfcr | drop |
| LF | output; lf | **replace the last output byte**; lf | output; crlf | drop | drop |
| other | output; text | output; text | output; text | output; text | output; text |

The first of several blanks wins, so a tab stays only if it comes first in its run.

## Single steps of the scan

| Function | Rule |
|---|---|
| `contains_invalid_hex(s)` | contains `%([g-zG-Z][0-9a-zA-Z]\|[0-9a-zA-Z][g-zG-Z])` |
| `fix_invalid_hex(s)` | for each match, left to right, not overlapping: the two characters `a`, `b` become `format!("{:02x}", ((v(a) << 4) + v(b)) & 0xff)`, with `v` = digit value, or 10 + position in the alphabet, case ignored (`g` = 16, `z` = 35). The `%` stays, so the length does not change |
| `find_broken_utf8(s, unquoted)` | the first of `unquoted`, `s` that contains `(?:^\|[^%])(%[0-9a-f]%[0-9a-f])`. **Lower case only** |
| `fix_broken_utf8(s)` | see below |
| `has_percent_encoding(s)` | at least two matches of `%[A-Fa-f0-9]{2}`, not overlapping |
| `has_bare_utf8(s)` | contains `%c0` or `%C0` |
| `replace_all(s, from, to)` | left to right, without overlap. The replacement is not searched again |
| `sub(pattern, s, r)` | replaces all matches, the leftmost first, without overlap, by the text `r` |

`fix_broken_utf8`: `last` is the position of the marked `%`, at first there is none. For each byte at `i`:

| Byte | Condition | Action |
|---|---|---|
| `%` | `last` = `i - 2`, `s[i-1]` and `s[i+1]` are hex digits (any case) | `last` = none; drop the byte |
| `%` | else, `last` is none or `i - last > 1` | `last` = `i`; copy |
| `%` | else (directly after the marked `%`) | copy, `last` stays |
| other |  | copy |

In the examples, `invalid` and `broken` are the test and then the fix.

```text
invalid "%1u" => yes "%2e"
invalid "%c0" => no "%c0"
invalid "%gg" => yes "%10"
invalid "%zz" => yes "%53"
invalid "%u0027" => yes "%e0027"
invalid "%2G" => yes "%30"
invalid "%G1" => yes "%01"
invalid "a%1ub%1U" => yes "a%2eb%2e"
invalid "%%zz" => yes "%%53"
invalid "%zzz" => yes "%53z"
invalid "%xn" => yes "%27"
broken "%2%7" => yes "%27"
broken "a%2%7b" => yes "a%27b"
broken "%%2%7" => no "%%2%7"
broken "%2%7%2%f" => yes "%27%2f"
broken "%A%B" => no "%AB"
broken "%2%G" => no "%2%G"
broken "%27" => no "%27"
broken "%2%" => no "%2%"
broken "%%27" => no "%%27"
broken "%2%7%2%7" => yes "%27%27"
has_percent_encoding "%41" => no
has_percent_encoding "%41%42" => yes
has_percent_encoding "%41 x %4a" => yes
has_percent_encoding "%4%41" => no
```

## Binary text

`is_binary_text(s)`, for more than 25 bytes: count the bytes that are not 0x20-0x7E and not tab, LF or CR. The result is true if `count * 32 >= len * 10`. Bytes from 0x80 count. Shorter values are never binary. 

## Examples

One table for all functions:

| Function | Input | Output |
|---|---|---|
| fix_nbsp + filter_unicode | `a\xc3\xa4o` | `aao` |
| fix_nbsp + filter_unicode | `\xc0\xaf` | `/` |
| fix_nbsp + filter_unicode | `\xc1\x9c` | `\x1c` |
| fix_nbsp + filter_unicode | `a\xc2\xa0b` | `a b` |
| fix_nbsp + filter_unicode | `\xe2a\xc0\xaf` | `a` |
| fix_nbsp + filter_unicode | `\xef\xbc\x9c` | `<` |
| fix_nbsp + filter_unicode | `\xe4\xb8\xad` | empty |
| fix_nbsp + filter_unicode | `\xc4\xa0` | `G` |
| fix_nbsp + filter_unicode | `\xc3\xff` | `y` |
| filter_utf7 | `+ADw-x+AD4-` | `<x>` |
| filter_utf7 | `+ADwAPg-` | `<>` |
| filter_utf7 | `+-a` | `+a` |
| filter_utf7 | `++ADw-` | `++ADw-` |
| filter_utf7 | `+ADw` | `+ADw` |
| filter_utf7 | `+/xw-` | `<` |
| filter_utf7 | `+/xz/Hg-` | `+/xz/Hg-` |
| filter_utf7 | `+AAA-` | `\x00` |
| unquote | `a+b%20c` | `a b c` |
| unquote | `%%41` | `%A` |
| unquote | `%4%41` | `%4A` |
| unquote | `%4+` | `%4+` |
| unquote | `%+` | `%+` |
| decode_entities | `&num;` | `\xe2\x80\x87` |
| decode_entities | `&comma;` | `@` |
| decode_entities | `&l&lt;` | `&l&lt;` |
| decode_entities | `&&lt;` | `&&lt;` |
| decode_entities | `&lt` | `&lo` |
| decode_entities | `&#60` | `<` |
| decode_entities | `&#65596;` | `<` |
| decode_entities | `&#x;` | `&#x;` |
| decode_entities | `&#x3cz` | `<z` |
| decode_entities | `&#x&lt;` | `&#x<` |
| decode_entities | `&amp;lt;` | `&lt;` |
| backslashes | `\\x4\\n` | `\\x4\x0a` |
| backslashes | `\\18` | `\x018` |
| backslashes | `\\400` | `\x00` |
| backslashes | `\\1\\2` | `\x01\x02` |
| backslashes | `\\q` | `\\q` |
| unescape_unicode | `\\u00e4` | `a` |
| unescape_unicode | `\\u4e2d` | empty |
| unescape_unicode | `\\u00\\u0041` | `\\u00\\u0041` |
| unescape_unicode | `\\x0041B` | `AB` |
| unescape_unicode | `\\x411` | `A1` |
| unescape_unicode | `\\xff!` | `\xff!` |
| unescape_unicode | `\\x\\x41` | `\\x\\x41` |
| trim_spaces | `a \x0d\x0a b` | `a\x0d\x0ab` |
| trim_spaces | `a\x0a \x0db` | `a\x0a\x0db` |
| trim_spaces | `a\x09 b` | `a\x09b` |
| trim_spaces | `a \x09 b` | `a b` |
| fix_broken_utf8 | `a%2%fb%2%e` | `a%2fb%2e` |
| fix_broken_utf8 | `%%2%f` | `%%2%f` |
| fix_broken_utf8 | `%2%2%f` | `%22%f` |
| unescape | `%253Cb%253E` | `<b>` |
| unescape | `%25253C` | `%3c` |
| unescape | `A&nbsp;B` | `ab` |
| unescape | `A%C2%A0B` | `a b` |
| unescape | `L\xc3\xa4s` | `las` |
| unescape | `%u003c` | `%u003c` |
| unescape | `\\r\\n\\t` | `\x0d\x0a` |
| unescape | `\\xe4` | empty |
| repeat and words, see `scan.md` | `ls -la` | 0, 2 |
| repeat and words, see `scan.md` | `aaaa` | 3, 1 |
| repeat and words, see `scan.md` | `abab` | 2, 1 |
| repeat and words, see `scan.md` | `a.b_c1d` | 0, 4 |
| is_binary_text | 26 bytes, 8 / 9 of them 0xE4 | no / yes |

More for `decode_entities`:

```text
"&lt;" => "<"
"&LT;" => "<"
"&Lt;" => "&Lt;"
"&lt" => "&lo"
"&lt x" => "&lt x"
"&ltx;" => "&ltx;"
"&#60;" => "<"
"&#60" => "<"
"&#60x" => "<x"
"&#x3c;" => "<"
"&#X3C" => "<"
"&#x3cg" => "<g"
"&#;" => "&#;"
"&#x;" => "&#x;"
"&#x" => "&#x"
"&#" => "&#"
"&#a" => "&#a"
"&" => "&"
"&&lt;" => "&&lt;"
"&a&lt;" => "&a&lt;"
"&#60&lt;" => "<<"
"&#x&lt;" => "&#x<"
"&#&lt;" => "&#<"
"&jx;" => "&jx;"
"&1;" => "&1;"
"&#65601;" => "A"
"&#x10041;" => "A"
"&#233;" => "\xc3\xa9"
"&#8364;" => "\xe2\x82\xac"
"&#0;" => "\x00"
"&sub;" => "\xe2\x8a\x86"
"&not;" => "\xe2\x88\x89"
"&notin;" => "\xe2\x88\x89"
"&ApplyFunction;" => "\xe0\xa0\x8d"
"&nbsp;" => "\xc2\xa0"
"&amp;lt;" => "&lt;"
"&unknown;" => "&unknown;"
"&colon;" => ":"
"&lsqb;" => "["
"&rsqb;" => "]"
"&NewLine;" => "\n"
"&l" => "&l"
"&Tab;x" => "\tx"
"&#00000060;" => "<"
"&;" => "&;"
"a&b=c" => "a&b=c"
"&sup1;" => "\xc2\xb9"
"a&copy" => "a&copy"
"x&amp" => "x&amp"
"&am" => "&as"
"&gt" => "&ge"
"&quot" => "&quot"
"&nbsp" => "&nbsp"
"&lt&gt;" => "&lt&gt;"
"&ampx" => "&ampx"
"&g" => "&g"
"&lt;&gt" => "<&ge"
"&a" => "&a"
"&quo" => "&que"
"&AMP;" => "&AMP;"
"&#x3c&#x3e" => "<>"
"&#60;x&lt" => "<x&lo"
```

For `backslashes`:

```text
"a\\nb" => "a\nb"
"\\a\\b\\e\\t\\n\\v\\f\\r" => "\x07\x08\x1b\t\n\x0b\x0c\r"
"\\?\\\\\\\"\\'" => "?\\\"'"
"\\q" => "\\q"
"\\x41" => "A"
"\\x4" => "\\x4"
"\\x4g" => "\\x4g"
"\\xg" => "\\xg"
"\\x" => "\\x"
"\\x414" => "A4"
"\\101" => "A"
"\\1" => "\x01"
"\\12" => "\n"
"\\18" => "\x018"
"\\8" => "\\8"
"\\777" => "\xff"
"\\400" => "\x00"
"\\1011" => "A1"
"\\" => "\\"
"a\\" => "a\\"
"\\x\\n" => "\\x\n"
"\\x4\\n" => "\\x4\n"
"\\1\\n" => "\x01\n"
"\\q\\n" => "\\q\n"
"\\0" => "\x00"
"\\u0041" => "\\u0041"
"\\\\n" => "\\n"
"\\X41" => "\\X41"
"/\\b\\i\\n" => "/\x08\\i\n"
"\\q\\" => "\\q\\"
"\\xg1" => "\\xg1"
"\\xA9" => "\xa9"
"\\1\\2" => "\x01\x02"
```

For `unescape_unicode`:

```text
"\\u0041" => "A"
"\\U00000041" => "A"
"\\u004" => "\\u004"
"\\u0041b" => "Ab"
"a\\u00e4b" => "aab"
"\\u00e9" => "e"
"\\u00d7x" => "x"
"\\u0142" => "l"
"\\u20acx" => "x"
"\\uff1c" => "<"
"\\u2028" => "\n"
"\\u2215\\u2216" => "/\\"
"\\uefc8\\uf025" => "\\\\"
"\\u0000" => "\x00"
"\\x41" => "A"
"\\x4" => "\x04"
"\\x414" => "A4"
"\\x00000041" => "A"
"\\x100" => "\x100"
"\\x0g" => "\x00g"
"\\xg" => "\\xg"
"\\x" => "\\x"
"\\x41\\x42" => "AB"
"\\x\\x41" => "\\x\\x41"
"\\u00\\u0041" => "\\u00\\u0041"
"\\q" => "\\q"
"\\\\u0041" => "\\\\u0041"
"\\" => "\\"
"a\\" => "a\\"
"\\u" => "\\u"
"\\u00g1" => "\\u00g1"
"\\n" => "\\n"
"\\xe4" => "\xe4"
"\\xff" => "\xff"
"\\U0001F600x" => "x"
"\\u0041\\u0042" => "AB"
"\\x4 1" => "\x04 1"
"\\\\\\u0041" => "\\\\A"
"\\U0041" => "\\U0041"
```

For `filter_utf7`:

```text
"+ADw-script+AD4-" => "<script>"
"a+b" => "a+b"
"+-" => "+"
"+" => "+"
"a+" => "a+"
"+AD" => "+AD"
"+ADw" => "+ADw"
"+ADwx" => "+ADwx"
"+ADwAPg-" => "<>"
"+ADwAPgA8-" => "<><"
"+/xw-" => "<"
"+ADz/HA-" => "+ADz/HA-"
"+AAAAAA-" => "\x00\x00"
"++-" => "++-"
"+AGE-+AGI-" => "ab"
"+A-" => "+A-"
"+AOk-" => "+AOk-"
"1+1=2" => "1+1=2"
"+ADw- x" => "< x"
"+-+-" => "++"
"+ADwAPg" => "+ADwAPg"
"+ADwAPgA8AD4-" => "<><>"
"+IBg-" => "+IBg-"
"++ADw-" => "++ADw-"
"+/xz/Hg-" => "+/xz/Hg-"
"+/xz/Hv8e-" => "+/xz/Hv8e-"
"+AGH/HA-" => "+AGH/HA-"
"+AFz/PA-" => "+AFz/PA-"
"a+ADw-b+" => "a<b+"
"+ADw+AD4-" => "+ADw>"
"+ +ADw-" => "+ <"
```

For `unquote`, with `plus` = true:

```text
"a+b" => "a b"
"%41" => "A"
"%4" => "%4"
"%" => "%"
"%zz" => "%zz"
"%%41" => "%A"
"%4%41" => "%4A"
"%4g" => "%4g"
"%00" => "\x00"
"%u0041" => "%u0041"
"%c3%A9" => "\xc3\xa9"
"a%2" => "a%2"
"%%" => "%%"
"%2525" => "%25"
```

## Named entities

324 entries in the order of the table. The name has its `;`, and the value follows directly in hexadecimal: `Tab;9` is `Tab;` with 0x09.

```text
Tab;9 NewLine;A nbsp;A0 NonBreakingSpace;A0 excl;21 num;23 dollar;24 percnt;25 lpar;28 rpar;29 ast;2A
midast;2A plus;2B comma;2C period;2E sol;2F colon;3A semi;3B iexcl;A1 cent;A2 pound;A3 curren;A4 yen;A5
brvbar;A6 sect;A7 uml;A8 copy;A9 ordf;AA laquo;AB not;AC shy;AD reg;AE macr;AF deg;B0 plusmn;B1 sup2;B2
sup3;B3 acute;B4 micro;B5 para;B6 middot;B7 cedil;B8 sup1;B9 ordm;BA raquo;BB frac14;BC frac12;BD frac34;BE
iquest;BF Agrave;C0 Aacute;C1 Acirc;C2 Atilde;C3 Auml;C4 Aring;C5 AElig;C6 Ccedil;C7 Egrave;C8 Eacute;C9
Ecirc;CA Euml;CB Igrave;CC Iacute;CD Icirc;CE Iuml;CF ETH;D0 Ntilde;D1 Ograve;D2 Oacute;D3 Ocirc;D4 Otilde;D5
Ouml;D6 times;D7 Oslash;D8 Ugrave;D9 Uacute;DA Ucirc;DB Uuml;DC Yacute;DD THORN;DE szlig;DF agrave;E0
aacute;E1 acirc;E2 atilde;E3 auml;E4 aring;E5 aelig;E6 ccedil;E7 egrave;E8 eacute;E9 ecirc;EA euml;EB
igrave;EC iacute;ED icirc;EE iuml;EF eth;F0 ntilde;F1 ograve;F2 oacute;F3 ocirc;F4 otilde;F5 ouml;F6 divide;F7
oslash;F8 ugrave;F9 uacute;FA ucirc;FB uuml;FC yacute;FD thorn;FE yuml;FF quot;22 amp;26 lt;3C LT;3C equals;3D
gt;3E GT;3E quest;3F commat;40 lsqb;5B lback;5B bsol;5C rsqb;5D rbrack;5D Hat;5E lowbar;5F grave;60
DiacriticalGrave;60 lcub;7B lbrace;7B verbar;7C vert;7C VerticalLine;7C rcub;7D rbrace;7D apos;27 OElig;152
oelig;153 Scaron;160 scaron;161 Yuml;178 circ;2C6 tilde;2DC ensp;2002 emsp;2003 emsp13;2004 emsp14;2005
numsp;2007 puncsp;2008 thinsp;2009 ThinSpace;2009 hairsp;200A VeryThinSpace;200A ZeroWidthSpace;200B
NegativeVeryThinSpace;200B NegativeThinSpace;200B NegativeMediumSpace;200B NegativeThickSpace;200B zwnj;200C
zwj;200D lrm;200E rlm;200F hyphen;2010 dash;2010 ndash;2013 mdash;2014 horbar;2015 Verbar;2016 Vert;2016
lsquo;2018 OpenCurlyQuote;2018 rsquo;2019 rsquor;2019 CloseCurlyQuote;2019 lsquor;201A sbquo;201A ldquo;201C
OpenCurlyDoubleQuote;201C rdquo;201D rdquor;201D CloseCurlyDoubleQuote;201D ldquor;201E bdquo;201E dagger;2020
Dagger;2021 permil;2030 lsaquo;2039 rsaquo;203A euro;20AC fnof;192 Alpha;391 Beta;392 Gamma;393 Delta;394
Epsilon;395 Zeta;396 Eta;397 Theta;398 Iota;399 Kappa;39A Lambda;39B Mu;39C Nu;39D Xi;39E Omicron;39F Pi;3A0
Rho;3A1 Sigma;3A3 Tau;3A4 Upsilon;3A5 Phi;3A6 Chi;3A7 Psi;3A8 Omega;3A9 alpha;3B1 beta;3B2 gamma;3B3 delta;3B4
epsilon;3B5 zeta;3B6 eta;3B7 theta;3B8 iota;3B9 kappa;3BA lambda;3BB mu;3BC nu;3BD xi;3BE omicron;3BF pi;3C0
rho;3C1 sigmaf;3C2 sigma;3C3 tau;3C4 upsilon;3C5 phi;3C6 chi;3C7 psi;3C8 omega;3C9 thetasym;3D1 upsih;3D2
piv;3D6 bull;2022 hellip;2026 prime;2032 Prime;2033 oline;203E frasl;2044 MediumSpace;205F NoBreak;2060
ApplyFunction;80D af;80D it;2062 InvisibleTimes;2062 ic;2063 InvisibleComma;2063 weierp;2118 image;2111
real;211C trade;2122 alefsym;2135 larr;2190 uarr;2191 rarr;2192 darr;2193 harr;2194 crarr;21B5 lArr;21D0
uArr;21D1 rArr;21D2 dArr;21D3 hArr;21D4 forall;2200 part;2202 exist;2203 empty;2205 nabla;2207 isin;2208
notin;2209 ni;220B prod;220F sum;2211 minus;2212 lowast;2217 radic;221A prop;221D infin;221E ang;2220 and;2227
or;2228 cap;2229 cup;222A int;222B there4;2234 sim;223C cong;2245 asymp;2248 ne;2260 equiv;2261 le;2264
ge;2265 sub;2282 sup;2283 nsub;2284 sube;2286 supe;2287 oplus;2295 otimes;2297 perp;22A5 sdot;22C5 lceil;2308
rceil;2309 lfloor;230A rfloor;230B lang;2329 rang;232A loz;25CA spades;2660 clubs;2663 hearts;2665 diams;2666
```
