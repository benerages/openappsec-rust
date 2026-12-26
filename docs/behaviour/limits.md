# Limits

One `Budget` counts what decoding and scanning a request uses. It is in `crates/oas-decode/src/limits.rs`. The C++ agent has no common budget, so there is no source file for it there.

| Limit | Default | Counts |
|---|---|---|
| `body_bytes` | 1 MiB | bytes that the decoders of the first layer get, for the head (URI and headers) and for the body each |
| `depth` | 40 | objects, arrays and elements that are open at the same time, over all layers |
| `fields` | 10,000 | fields that decoders report |
| `layers` | 7 | encodings inside each other, also the pieces of a split and Base64 pairs. A value that only repeats the one around it does not count, see step 1 in `deep.md` |
| `output_bytes` | 8 MiB | bytes that decoders produce |
| `ratio` | 32 | output bytes for each byte of its base, once there are more than 64 KiB of output |
| `work_bytes` | 64 MiB | bytes that are looked at, counted again each time |

## Rules

- A count that is equal to its limit is still allowed.
- `begin_body` starts a new count for `body_bytes`. So the head and the body can each have up to `body_bytes`. All other limits count both together, and the base of `ratio` is taken from both.
- The base of `ratio` is the larger of two counts: the bytes that the decoders of the first layer get, and the bytes of the values that `Deep` gets, counted for each part before it is examined. The second count matters for a value that no decoder gets, such as a long Base64 text. It does not count for `body_bytes`.
- If an input goes over `body_bytes`, the part up to the limit is still accepted and decoded.
- A limit that was hit stays hit, `body_bytes` until the body begins. The others go on counting.
- What was found before the limit stays, and the value that was not taken apart completely is examined as it is.
- The result of a decoder is then `Incomplete` with the name of the limit. This never means "nothing found". Of `Complete`, `Malformed` and `Incomplete`, only `Complete` says that everything was read without an error.
- `Malformed` goes with reading on where the text of the decoder says so. If a limit is hit too, the result is `Incomplete`.
- Paths that a decoder repeats for each field count for `output_bytes`, but not for `ratio`.
- From two open layers on, input counts only as work, not for `body_bytes` and not for the base of `ratio`.

## Work

| Counts the length of its text | Times |
|---|---|
| a decoder, for the bytes it gets | once |
| a further block or member of compressed data | 4096 bytes each, see `gzip.md` |
| statistics, Base64 test, choice of a decoder, decoding of entities | once each |
| a call of `unescape` | once, whatever the number of steps |
| a pass of the scan | once, whatever the number of patterns |
| the search for keywords inside others | the joined text once for each keyword |
