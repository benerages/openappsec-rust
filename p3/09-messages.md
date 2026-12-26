Task 9: read and write the messages of the nginx module, and the digest of a request. Repository openappsec-rust, branch p3/09-messages.
Files: crates/oas-agent/src/{message,encode,digest}.rs; new crates/oas-agent/tests/message.rs; fuzz/fuzz_targets/message.rs and, if it helps, fuzz/message.dict.
Read: docs/behaviour/messages.md, all of it; "Digest" in docs/behaviour/observer.md; the module docs of the three files.
Tasks 3 and 5 run at the same time. Task 3 works in crates/oas-ipc and in .github/workflows. Do not use the ring here: a message is a slice of bytes. class.rs and session.rs belong to task 10.

Interfaces, as in the code:
- `parse(bytes: &[u8]) -> Result<Message<'_>, BadMessage>`
- `Message::{Start { session, start }, Headers { session, headers }, Body { session, last, data }, End { session }, Answer { session, verdict, wait_us, at_ns, uuid }, Done { session, done }, Counters(Counters), Other { kind }}`
- `Headers { last, first, .. }` with `iter()`, which gives name and value and cannot fail
- `BadMessage::{Short, Length, TooManyHeaders, Rest, Kind(u16), Verdict(u16), Flags(u8), Session(u32)}`
- `encode::{start, headers, body, end, answer, done, counters}`, each with `out: &mut Vec<u8>`, which it clears first
- `Digest::{new(method, uri), header(name, value), begin_body(), body(part), finish() -> [u8; 16]}`

Step 1, tests/message.rs. The test has the bytes of the examples once more, written by hand from the text:
- the_bytes_of_each_kind_are_fixed: the examples of messages.md for the kinds 0 (93 bytes), 1 (46), 2 (11), 3 (6), 0x8001 (21 and 57), 0x8002 (11) and 0x8003 (54). `parse` gives every field, and `encode` gives the same bytes. `out` has other bytes before each call.
- every_cut_of_a_message_is_an_error: every shorter beginning of these messages.
  - `Start`: from 0 to 92 bytes, 28 times `Short` and 65 times `Length`.
  - `Headers`: with 8 bytes it is a packet without headers, with 27 bytes one with one header. All others from 0 to 45 are `Short` or `Length`.
  - `Answer` with an id: from 0 to 20 bytes `Short`, from 21 to 56 `Length`.
  - `End`, `Done` and `Counters`: always `Short`.
  - `Body`: below 8 bytes `Short`, from 8 on a shorter piece.
- bytes_after_the_end_are_an_error: one more byte gives `Rest` for `Start`, `End`, `Answer`, `Done` and `Counters`. With `Body` it belongs to the data. After the last of 2 headers it is `Short`.
- eleven_headers_are_an_error: `TooManyHeaders`, also if the 11th one is cut short. 10 headers are accepted, also empty ones.
- a_packet_can_have_no_headers: `01 00 03 00 00 00 01 00`. `iter` gives nothing.
- names_and_values_can_have_any_bytes: NUL, 0xFF and empty texts, in all texts of `Start` and `Headers` and in the id. The numbers 0 and 255 for `first`; a name and a value that fill the message up to 65,532 bytes.
- kinds_4_to_10_are_skipped_and_others_are_errors: `Other` with the kind for 4 to 10, with 6 bytes and with more. `Kind(k)` for 11, 0x7FFF, 0x8000, 0x8004 and 0xFFFF.
- an_unknown_verdict_is_an_error: `Verdict(9)` and `Verdict(65535)`. The nine known numbers are accepted, each also with an id.
- a_byte_for_flags_that_is_not_known_is_an_error: 2 and 255 for the last packet and the last piece; 64 and 128 in `Done`, also together with known ones. Each of the six flags alone gives its field.
- counters_belong_to_no_session: session 3 gives `Session(3)`.
- an_id_has_at_most_64_bytes: 64 are accepted. A length of 65 is `Length`, also if the bytes are there.
- the_first_error_counts: every row of the table of bytes in "Errors", with its result, and `0B 00` is `Short`.
- encode_cuts_what_is_too_long: a text of 65,536 bytes has 65,535 afterwards, an id of 65 bytes has 64. `headers` also writes 11 headers.
- random_messages_are_the_same_after_encode_and_parse: 10,000 of each kind, with an own small generator and a fixed seed.
- the_digest_of_the_examples: `GET /` without headers and body is 637a305aa9753114fe3f976195d66634; the POST request of the text is b975b1595358e5fb0aa5a3bdcbd06ba5.
- the_digest_does_not_depend_on_the_pieces: the body in random pieces, also with empty ones; with and without a call of `begin_body`; with several calls of it.
- moved_bytes_change_the_digest: the headers ("ab", "c") and ("a", "bc"); the same bytes as header and as body; the method and the URI with one byte moved; two headers in another order; an empty header and none.
- a_header_after_the_body_has_begun_has_no_effect.
Step 2: see them fail with `cargo test --locked --release -p oas-agent --test message`, then implement.
- Nothing is copied: all texts point into the message. Numbers are read with `from_le_bytes`.
- `parse` goes from the first byte to the last one and reports the first thing that is wrong. A packet of headers is checked once in `parse`; `iter` goes over the same bytes again and ends at its end, without a panic.
- `parse` and `encode` share as little as possible, so that a fault in one of them does not hide one in the other. The fixed bytes are the reference for both.
- The digest is the first 16 bytes of the SHA-256. Lengths and the number of headers are `u32`, little endian. The number of headers is written once.
- `BadMessage` and logs have no content of a message.
Step 3: fuzz target `message`, 900 seconds. Any bytes: `parse` ends. What it accepts, and is not `Other`, gives exactly the same bytes with `encode`, if the test takes the number of a piece of the body from byte 7. Remove the stub marks.
Speed: name the time to parse a message of 65,532 bytes with 10 headers and one with 10 empty headers.

Needed by: task 10 uses `Message` and `Digest`, tasks 10 and 11 use `encode` in their tests, task 13 `Digest`.
Not part of the task: sessions, the order of messages, the verdict of Rust, the ring.
One commit: "Read the messages of the module".
The pull request says: the number of fixed and random messages; the results of the cuts for each kind; the fuzz runs; the two times.
