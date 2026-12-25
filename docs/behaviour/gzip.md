# Gzip and zlib

The C++ sources are `ParserGzip.cc` in `components/security_apps/waap/waap_clib` and `core/compression/compression_utils.cc`, which uses zlib.

`select.md` chooses this decoder only for a body that starts with `1f 8b`, so a request never brings zlib data here. The decoder itself reads both formats.

- The decoder reports one field with the path `gzip`. The value is the unpacked data.
- Input of at least one byte always gives this field, with an empty value if nothing could be unpacked. Empty input gives no field and is `Malformed`.
- The result does not depend on how the input is cut into pieces.

## Which format

| Input | Read as |
|---|---|
| The first two bytes are `1f 8b` | gzip |
| Anything else of at least two bytes | zlib |
| One byte | `Malformed`, empty value |

There is no third format: Deflate data without a header is read as zlib and fails at its header, except if its first two bytes are a zlib header by chance.

## The header of a gzip member

As in RFC 1952. The numbers have the low byte first.

| Part | Rule |
|---|---|
| Bytes 0 and 1 | `1f 8b` |
| Byte 2, method | 8, else `Malformed` |
| Byte 3, flags | 0x01 text (has no effect), 0x02 checksum of the header, 0x04 extra data, 0x08 name, 0x10 comment. One of the bits 0x20, 0x40 and 0x80 is set: `Malformed` |
| Bytes 4 to 9 | time, extra flags, system. Any value |
| Extra data, if 0x04 | two bytes with the length, then so many bytes |
| Name, if 0x08 | up to and with the first NUL |
| Comment, if 0x10 | up to and with the first NUL |
| Checksum of the header, if 0x02 | two bytes: the low 16 bits of the CRC-32 of all bytes of the header before them. It is **tested**; a wrong one is `Malformed` |

Extra data, name and comment are skipped. After the header come the Deflate data (RFC 1951), then the CRC-32 of the unpacked data and its length modulo 2^32, 4 bytes each.

## The header of zlib data

As in RFC 1950. `b0` and `b1` are the first two bytes. All of these hold, else the input is `Malformed`:

| Part | Rule |
|---|---|
| Method | `b0 & 0x0f` is 8 |
| Window | `b0 >> 4` is at most 7. A smaller window than the data needs is no error: distances up to 32768 are always allowed |
| Check | `b0 * 256 + b1` is a multiple of 31 |
| Dictionary (FDICT) | `b1 & 0x20` is 0. Data that needs a dictionary is `Malformed` with an empty value |

The top two bits of `b1` have no effect. After the header come the Deflate data, then the Adler-32 of the unpacked data, 4 bytes with the high byte first.

## After the end

| Format | What follows the end | Result |
|---|---|---|
| gzip | nothing | `Complete` |
| gzip | `1f 8b` | another member. Its data is joined to the data before it, and an error in it is an error of the input |
| gzip | anything else, also zlib data, a NUL or the single byte `1f` | `Malformed`. The value is the data of the members |
| zlib | nothing | `Complete` |
| zlib | any byte at all, also a second zlib stream or a gzip member | `Malformed`. The value is the data of the first stream, and the rest is not read |

C++ stops at the first end. For whole input it reports no error and only the data of the first member or stream. So every input with bytes after the first end is an entry, for gzip and for zlib: `gzip-members`.

## Errors

- Reading ends at the first error, and the input is `Malformed`.
- The value has everything that was unpacked before the error, also from the members before. See the table.
- Entry `gzip-damaged`: after an error in the Deflate data, or a wrong checksum or length at the end, C++ reports an empty value for whole input. If the data is cut, C++ can report less at the end: it unpacks in blocks of 4096 bytes, and what the last bytes of the input give beyond the end of a block is missing. For the other errors, both give the same.
- The checksum at the end is tested as soon as its 4 bytes are there. So if it is wrong and the length after it is cut off, the error is the wrong checksum.

| Error | Value |
|---|---|
| in a header, or the header is cut | nothing from this member or stream |
| in the Deflate data, or the data is cut | what all complete codes and the bytes of stored blocks before this place give. A match of which only a part is there gives nothing |
| wrong checksum or length at the end, or some of these bytes are missing | all of the data |

- A block with its own codes can have none for the end of the block. For C++ this is an error before the first code of the block. The decoder reads on, and the data of the block is in the value. The input is always `Malformed`, because the block cannot end.
- The checksum and the length at the end are always tested, those of every gzip member and the Adler-32 of zlib.
- Input that ends too early is `Malformed`, also if only the last byte is missing.
- Data of length 0 without an error is `Complete` with an empty value.
- The output counts for the limits `output_bytes` and `ratio` before it is kept. If one of them is hit, the result is `Incomplete`, and the field has the data up to there. The path counts for `output_bytes` before the data. If there is no room for it, there is no field.
- The input counts for `ratio` in blocks of 1024 bytes from its start, each before its output. So the result does not depend on the pieces.
- Each Deflate block after the first of its member, and each gzip member after the first, counts 4096 bytes for `work_bytes`, also if it is empty. Its data counts as usual.

## Examples

`hello` packed in different ways:

| Input | Value | Outcome |
|---|---|---|
| gzip | `hello` | `Complete` |
| zlib | `hello` | `Complete` |
| Deflate without a header | empty | `Malformed` |
| gzip and more bytes that are no member | `hello` | `Malformed` [`gzip-members`] |
| zlib and one more byte | `hello` | `Malformed` [`gzip-members`] |
| two zlib streams | `hello` | `Malformed` [`gzip-members`] |
| two gzip members | `hellohello` | `Complete` [`gzip-members`] |
| gzip without its last byte | `hello` | `Malformed` |
| gzip without its last 8 bytes | `hello` | `Malformed` |
| gzip cut in its header | empty | `Malformed` |
| gzip with a wrong checksum | `hello` | `Malformed` [`gzip-damaged`] |
| gzip with a wrong checksum of the header | empty | `Malformed` |
| zlib with a wrong checksum | `hello` | `Malformed` [`gzip-damaged`] |
| zlib that needs a dictionary | empty | `Malformed` |
| the byte `1f` alone | empty | `Malformed` |
| gzip with a wrong length | `hello` | `Malformed` [`gzip-damaged`] |
| gzip of nothing | empty | `Complete` |
| 100,000 times `a` | the text | `Complete`, or `Incomplete` if the ratio is above the limit |
| other bytes | empty | `Malformed` |
| nothing | no field | `Malformed` |
