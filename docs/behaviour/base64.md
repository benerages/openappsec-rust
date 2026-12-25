# Base64

The tests for Base64 in a value. In Rust they are in the module `base64`. The C++ source is `Waf2Util.cc` in `components/security_apps/waap/waap_clib`.

In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote.

The alphabet is everywhere `A-Z a-z 0-9 + /`, with the padding `=`.

## One chunk

`decode_chunk(chunk, clear, prefix)` gives a status and the decoded text. `clear` and `prefix` are set by the callers below.

| Step | Rule |
|---|---|
| 1 | The length of the whole chunk, with every `=`, is 1 modulo 4: Invalid. No other length is an error, with or without padding |
| 2 | The chunk has bytes of the alphabet, the data, and then 0, 1 or 2 `=`, the padding. Anything else is Invalid. The number of `=` does not have to fit the length of the data |
| 3 | Decode the data only: 6 bits for each byte, and each full 8 bits give a byte. The 2, 4 or 6 bits that are left over at the end are ignored, whatever their value. So 27 bytes, 25 of data and `==`, give 18 bytes |
| 4 | Count `np` = decoded bytes that are not 0x20-0x7E, LF or tab. Count `cr` = decoded CR (they are in `np` too) |
| 5 | `E` = entropy of the chunk including `=`; `D` = entropy of the decoded bytes; `pad` = number of `=` |
| 6 | decide, below |

The entropy is `-sum(p * log2(p))` over the byte values 0 to 255 in this order, with `p = count as f64 / length as f64`, in `f64`, starting at 0.0. Keep the order and the operations, because the result is compared with fixed limits.

The decision: `n` is the decoded length. If `n < 5`, the chunk is Invalid. If `cr > 1`, `np -= cr - 1`. Then:

```text
garbage   = np * 10 >= n
suspected = E - D + pad < 0.25
odd       = E < D && E > 5.0 && D > 5.4 && !prefix && n > 16 && n < 1024
```

The first row that fits decides. An empty condition always fits:

| garbage | suspected | Condition | Status | Decoded text |
|---|---|---|---|---|
| no | no |  | Ok | kept |
| no | yes | `odd` and `np` ≠ 0 | Invalid | cleared |
| no | yes | else | Suspected | kept |
| yes | yes | `n < 16` and `np * 4 > n` | Invalid | cleared |
| yes | yes | `odd` | Ok | cleared if `clear` |
| yes | yes | else | Suspected | cleared if `clear` |
| yes | no | `n < 16` and `np * 2 > n` and `pad` = 0 | Invalid | cleared |
| yes | no | else | Incomplete | cleared if `clear` |

The callers take "Ok" with an empty text for binary data. For Invalid, no caller reads the text.

In the examples, the first result is for `clear` = true and `prefix` = false, the second one for `clear` = false and `prefix` = true. `randomN` are N random bytes, encoded.

```text
"aGVsbG8gd29ybGQ=" => Ok "hello world" ; second Ok "hello world"
"aGVsbG8gd29ybGQ" => Ok "hello world" ; second Ok "hello world"
"aGVsbG8gd29ybG" => Ok "hello worl" ; second Ok "hello worl"
"PHNjcmlwdD4=" => Ok "<script>" ; second Ok "<script>"
"YWJjZA==" => Invalid ; second Invalid
"YWJjZGU=" => Ok "abcde" ; second Ok "abcde"
"abcdefgh" => Incomplete "" ; second Incomplete "i\xb7\x1dy\xf8!"
"admin123" => Invalid ; second Invalid
"password" => Invalid ; second Invalid
"AAAAAAAA" => Invalid ; second Invalid
"AAECAwQFBgcICQ==" => Incomplete "" ; second Incomplete "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t"
"aGVs=bG8" => Invalid ; second Invalid
"aGVsbG8===" => Invalid ; second Invalid
"aGVsbG8gd=" => Ok "hello " ; second Ok "hello "
"aGVsbG8gd29ybA=" => Ok "hello worl" ; second Ok "hello worl"
"a" => Invalid ; second Invalid
"aGVsb" => Invalid ; second Invalid
"aGVsbG8gd29ybGQ=x" => Invalid ; second Invalid
"aGVs bG8=" => Invalid ; second Invalid
"aGVs-bG8" => Invalid ; second Invalid
"" => Invalid ; second Invalid
"U0VMRUNUICogRlJPTSB1c2VycyBXSEVSRSBpZD0xIE9SIDE9MQ==" => Ok "SELECT * FROM users WHERE id=1 OR 1=1" ; second Ok "SELECT * FROM users WHERE id=1 OR 1=1"
"bGluZTENCmxpbmUyDQpsaW5lMw==" => Ok "line1\r\nline2\r\nline3" ; second Ok "line1\r\nline2\r\nline3"
"AAECAwQFBgdhYmNkZWZnaA==" => Incomplete "" ; second Incomplete "\x00\x01\x02\x03\x04\x05\x06\x07abcdefgh"
"Mozilla/5" => Invalid ; second Invalid
"Content/Type" => Invalid ; second Invalid
"eyJhbGciOiJub25lIn0=" => Ok "{\"alg\":\"none\"}" ; second Ok "{\"alg\":\"none\"}"
"====" => Invalid ; second Invalid
"ab==" => Invalid ; second Invalid
"abcdefghijklmnop" => Incomplete "" ; second Incomplete "i\xb7\x1dy\xf8!\x8a9%\x9az)"
random20 => Incomplete size 0 ; second Incomplete size 20
random60 => Ok size 0 ; second Suspected size 60
random120 => Ok size 0 ; second Suspected size 120
random300 => Ok size 0 ; second Suspected size 300
```

## A value: `test`

`test(value, offset)` is used for every value. `offset` is 1 for a URL that starts with `/`, else 0.

1. The value is shorter than `8 + offset` bytes: `AsIs`.
2. **Key.** The value needs a match of `^[^<>{};,&\?|=\s]+=\s*.+`, where `.` is any byte except LF. The search begins at byte 0, also with `offset` 1. The key is everything from `offset` up to and with the first `=`. The place after it, without the spaces (0x20 only) that follow, is the start. If the byte at the start is `=`, or if it is the last byte of the value or behind it, there is no key and the start is `offset`. Without a match, there is no key and the start is `offset`.
3. **Prefix.** The value has a match of `P`, see below. The chunk is everything after the first `base64,`. If its first byte is in the alphabet, it is decoded with `clear` = false and `prefix` = true. If the status is not Invalid:
   - If the text is not empty, `file` is its file type, see `skipped.md`.
   - If the status is Incomplete, the text becomes empty.
   - The result is `Single` with the text, or `KeyValue` with the key without its `=` if there is a key.

   If the status is Invalid, go on with step 4.
4. The byte at the start is not in the alphabet: `AsIs`.
5. There is a key, but it is empty without its `=`: `AsIs`.
6. Everything from the start on is decoded with `clear` = true and `prefix` = false:

| Status | Result |
|---|---|
| Invalid | `AsIs` |
| Suspected | `Dual` with the text, which can be empty, and the key |
| Incomplete | the text becomes empty, then as Ok |
| Ok | `Single`, or `KeyValue` if there is a key |

`P` in one line, with `T` = `[a-zA-Z0-9.+-]+` and `D` = `[A-Za-z0-9+/]+={0,2}`. The spaces around `|` are only for reading:

```text
^data:T/T(?:;T=T)*;base64,D | ^base64,D | =\s*data:T/T(?:;T=T)*;base64,D | =\s*base64,D
```

What the deep decoder does with the result is in `deep.md`.

In the examples, `offset` is 0 unless the line begins with `offset 1`.

```text
"bGluZTENmxpbmUyDQpsaW5lMw==" => Single ""
"aGVsbG8gd29ybGQ=" => Single "hello world"
"key=aGVsbG8gd29ybGQ=" => KeyValue "key" "hello world"
"key==aGVsbG8gd29ybGQ" => AsIs
"key= aGVsbG8gd29ybGQ=" => KeyValue "key" "hello world"
"key=\taGVsbG8gd29ybGQ=" => AsIs
"base64,aGVsbG8gd29ybGQ=" => Single "hello world"
"data:text/plain;base64,aGVsbG8gd29ybGQ=" => Single "hello world"
"k=data:text/plain;base64,aGVsbG8gd29ybGQ=" => KeyValue "k" "hello world"
"k=base64,aGVsbG8gd29ybGQ=" => KeyValue "k" "hello world"
"xbase64,aGVsbG8gd29ybGQ=" => AsIs
"base64,aGVsbG8gd29ybGQ=;x" => AsIs
"aGVsbG8" => AsIs
"short" => AsIs
"abcdefgh" => Single ""
"password" => AsIs
"key=password" => AsIs
"abcdefg=x" => AsIs
"<b>aGVsbG8gd29ybGQ=" => AsIs
"a&b=aGVsbG8gd29ybGQ=" => AsIs
"base64,-GVsbG8gd29ybGQ=" => AsIs
"key=%20abcdefgh" => AsIs
"username" => AsIs
"image/png" => AsIs
"1234567890" => AsIs
"text/html" => AsIs
"=aGVsbG8gd29ybGQ=" => AsIs
offset 1 "/aGVsbG8gd29ybGQ=" => Single "hello world"
offset 1 "/key=aGVsbG8gd29ybGQ=" => KeyValue "key" "hello world"
"base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ" => Single "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89", file Png
"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ" => Dual "" ""
```

## Runs in a text: `replace`

`replace(text)` looks for runs of the alphabet and gives the new text and two counts. It is used for the header `authorization` and for two headers with a fixed form, see `request.md`.

| Step | Rule |
|---|---|
| Length below 8 | empty text, both counts 0 |
| Outside a run | a byte of the alphabet starts a run; other bytes are copied |
| In a run, `,` directly after exactly `base64` | the run goes on; from now on the 7 bytes of `base64,` do not count for its length |
| In a run, `=` while length % 4 is 2 or 3 | the run goes on. The length includes `=` that came before, so at most two |
| In a run, other byte | the run ends; handle it; copy this byte |
| End of the text | the run ends; handle it |

At the end of a run:

1. If it begins with `base64,`, this is removed. Otherwise, if the run is not **the whole text**, it is copied as it is and nothing else happens.
2. The run is decoded with `clear` = true and `prefix` = false.
3. Invalid: the run is copied. A text that is not empty: it is written, and `decoded` + 1. An empty text: nothing is written, and `deleted` + 1.

```text
"aGVsbG8gd29ybGQ=" => "hello world", decoded 1, deleted 0
"x aGVsbG8gd29ybGQ= y" => "x aGVsbG8gd29ybGQ= y", decoded 0, deleted 0
"base64,aGVsbG8gd29ybGQ=" => "hello world", decoded 1, deleted 0
"x base64,aGVsbG8gd29ybGQ= y" => "x hello world y", decoded 1, deleted 0
"short" => "", decoded 0, deleted 0
"aGVs" => "", decoded 0, deleted 0
"aGVsbG8===" => "aGVsbG8===", decoded 0, deleted 0
"AAAAAAAAAAAAAAAA" => "AAAAAAAAAAAAAAAA", decoded 0, deleted 0
"eyJhbGciOiJub25lIn0=" => "{\"alg\":\"none\"}", decoded 1, deleted 0
"eyJhbGciOiJub25lIn0" => "{\"alg\":\"none\"}", decoded 1, deleted 0
"ab=cdefghi" => "ab=cdefghi", decoded 0, deleted 0
",base64," => ",base64,", decoded 0, deleted 0
```

## Padding: `align`

If the length modulo 4 is 2 or 3, `=` are added up to the next multiple of 4. All other texts stay as they are.

```text
"abcd" => "abcd"
"abc" => "abc="
"ab" => "ab=="
"a" => "a"
"abcde" => "abcde"
```
