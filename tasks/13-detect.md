Task 13: recognise formats, statistics of a value, UTF-16 and Base64. Branch p2/13-detect.
Files: crates/oas-decode/src/{detect,stats,base64}.rs; new crates/oas-decode/tests/{detect,stats,base64}.rs; new crates/oas-eval/tests/golden_functions.rs; crates/oas-eval/src/request_rules/text.rs; new docs/differences/text.md; fuzz/fuzz_targets/{detect,base64}.rs, with fuzz/<target>.dict where it helps. ContentType::detect and ContentTypeHeader belong to task 6.
Rules: docs/behaviour/detect.md and base64.md; in normalise.md the sections on `unquote`, `decode_entities` and the named entities (324, in their order); in skipped.md the table of file types.
Interfaces: all public functions of detect.rs, Stats::of, and test, replace and align of base64.rs, with the signatures they have now. `query_offset(value, stats)` gets the statistics of the decoded value. Remove `use libm as _`.
Golden files: function_base64_test, function_base64_decode, function_utf16, function_url_encoded, function_is_json, function_json_param, function_prefixed_json, function_screened_json, function_html_tag, function_is_wbxml, function_percent. The other function files belong to later tasks.

Step 1, tests:
- is_url_encoded: true for `%41`, `%4`; false for `%4%41`, `a b%41`, `abc`, `%41{`.
- looks_like_json: true for `[1e10]`, `{%2`, `{"abcdefghijklmnopq !! not json`, `[1][2]`; false for `[1e5]`, `{"a":1}x`, `{`.
- json_param: `a={"b":1}x` gives (`a`, `{"b":1}x`); `a=[1,2,3]` gives Some(None).
- prefixed_json: `1-{"a":1}` gives 2.
- query_offset: `/a/b?c=1` gives 5; `/p?a&#61;1` with the statistics of the decoded text gives 3.
- base64::test: `key=aGVsbG8gd29ybGQ=` gives KeyValue with `key` and `hello world`; `abcdefgh` with offset 0 gives Single with ""; `password` gives AsIs.
- base64::replace: `x base64,aGVsbG8gd29ybGQ= y` gives `x hello world y`, 1 decoded, 0 deleted.
- utf16_to_utf8, little endian: `a\0\xe9\0c\0d\0` gives `aécd` (utf16-high-byte).
- All examples and tables of the texts, for stats too.
- The functions that stand for a pattern in the text (json_param, is_php, is_confluence, is_screened_json, is_nosql_key, prefix and name in base64) are written by hand. For each, one test compares it with the pattern in `regex`, a dev-dependency already, on 1 million random values of a small alphabet with a fixed seed.
Step 2: see them fail with `cargo test -p oas-decode --test detect --test stats --test base64`, then implement. The entropy is a sum of f64 over the byte values 0 to 255 in this order, with `libm::log2`; the limits are those of base64.md, compared exactly.
Step 3: golden_functions.rs, one test for each file. testdata/README.md describes the arguments and results. Each has at least 2,000 values and 0 differences, except utf16:
- function_percent runs is_url_encoded and then unquote; `plus` of the case says what `+` means.
- function_html_tag: the value ends at its first NUL.
- function_utf16: the value stays as it is if Stats does not see UTF-16.
- function_base64_test: a missing `offset` is 0. function_prefixed_json: -1 is None.
- utf16-high-byte: C++ takes the two bytes h and l of a unit as signed numbers, code = h * 256 + l, with i32. A code from 0 to 0x7F gives one byte, one from 0x80 to 0x7FF two bytes, every other one, also a negative one, three: `(0xE0 | (code as u32 >> 12)) & 0xFF`, `0x80 | (code >> 6 & 0x3F)`, `0x80 | (code & 0x3F)`. A difference is accepted only if C++ has exactly this result, the unit has a byte from 0x80 on, and text.md lists the id. `Allowed` gives no access from an integration test, so the test reads docs/differences/text.md itself and looks for the heading with the id. The test expects 216 of them.
Entry in text.md: utf16-high-byte, no consent needed; add the id to IDS in request_rules/text.rs.
Shared lists: add nothing to `KNOWN` in compare.rs, which is for decoders only. Module lists, dispatchers, Cargo.toml and testdata/README.md are complete already.
One commit: "Recognise formats, UTF-16 and Base64 in a value".
