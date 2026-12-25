# Gzip and zlib

Used for a body that starts with `1f 8b`. The C++ sources are `ParserGzip.cc` in `components/security_apps/waap/waap_clib` and `core/compression/compression_utils.cc`.

- The decoder reports one field with the path `gzip`. The value is the unpacked data.
- It reads gzip and zlib. The first bytes decide which. Data without a header is `Malformed`.
- The header of a gzip member can have a name, a comment, extra data and a checksum.
- All members of a gzip file are read, and their data is joined. Other data after the end is `Malformed`. Entry `gzip-members`.
- Checksum and length at the end are tested. If one is wrong, the input is `Malformed`.
- In every case of `Malformed`, the field has the data that was unpacked up to there. Entry `gzip-damaged`.
- Input that ends too early is `Malformed`, also if only the last byte is missing.
- Empty input gives no field and is `Malformed`. Data of length 0 gives a field with an empty value.
- The output counts for the limits `output_bytes` and `ratio` before it is kept. If one of them is hit, the field has the data up to there.

## Examples

`hello` packed in different ways:

| Input | Value | Outcome |
|---|---|---|
| gzip | `hello` | `Complete` |
| zlib | `hello` | `Complete` |
| Deflate without a header | empty | `Malformed` |
| gzip and more bytes that are no member | `hello` | `Malformed` [`gzip-members`] |
| two gzip members | `hellohello` | `Complete` [`gzip-members`] |
| gzip without its last byte | `hello` | `Malformed` |
| gzip without its last 8 bytes | `hello` | `Malformed` |
| gzip cut in its header | empty | `Malformed` |
| gzip with a wrong checksum | `hello` | `Malformed` [`gzip-damaged`] |
| gzip with a wrong length | `hello` | `Malformed` [`gzip-damaged`] |
| gzip of nothing | empty | `Complete` |
| 100,000 times `a` | the text | `Complete`, or `Incomplete` if the ratio is above the limit |
| other bytes | empty | `Malformed` |
| nothing | no field | `Malformed` |
