Task 17: normalise a value before the search. Branch p2/17-normalise.
Files: crates/oas-engine/src/normalise.rs and src/normalise/{text,evasion,entities}.rs; new crates/oas-engine/tests/normalise.rs; new crates/oas-eval/tests/golden_unescape.rs; fuzz/fuzz_targets/unescape.rs, with fuzz/unescape.dict if it helps; docs/behaviour/normalise.md if the text needs a correction; one row in docs/behaviour/limits.md.
Rules: docs/behaviour/normalise.md. `unquote`, `decode_entities` and `has_bare_utf8` are finished in oas_decode::detect: call them, do not write them again. So normalise/entities.rs has nothing to hold: remove it and its `mod` line. `repeat` and `words` in the table of examples belong to the scan, a later task.
Interfaces: `unescape(value: &[u8], out: &mut Vec<u8>, tmp: &mut Vec<u8>, budget: &mut Budget) -> Result<(), LimitKind>`, as it is.
The scan, the unit tests and the golden test need the single steps too. `normalise` is a public module, so make them `pub` and re-export them in normalise.rs. This also avoids `allow(dead_code)`:
- `fix_nbsp`, `filter_unicode`, `filter_utf7`, `backslashes`, `unescape_unicode`, `trim_spaces`, `fix_invalid_hex`, `fix_broken_utf8`: `fn(value: &[u8], out: &mut Vec<u8>)`. Each clears `out` first, as `detect::unquote` does.
- `contains_invalid_hex`, `has_percent_encoding`, `is_binary_text`: `fn(value: &[u8]) -> bool`.
- `find_broken_utf8<'a>(value: &'a [u8], unquoted: &'a [u8]) -> Option<&'a [u8]>`: returns the whole of `unquoted` if the pattern is in it, else the whole of `value` if it is there, else None.
- `replace_all(value: &[u8], from: &[u8], to: &[u8], out: &mut Vec<u8>)`: an empty `from` changes nothing.
- `sub(pattern: &regex::bytes::Regex, value: &[u8], with: &[u8], out: &mut Vec<u8>)`: `with` is plain text, a `$` in it has no meaning.

Step 1, tests, one table for each function:
- The table "One table for all functions" without its 4 rows for `repeat` and words: 61 rows. "26 bytes, 8 / 9 of them 0xE4" are two values.
- The 25 lines for `invalid`, `broken` and `has_percent_encoding`; 62 more for `decode_entities`, 33 for `backslashes`, 39 for `unescape_unicode`, 31 for `filter_utf7`, 14 for `unquote`. In the tables, a backslash is written as `\\`.
- Among them: `unescape` of `%253Cb%253E` is `<b>`, of `%25253C` is `%3c`, of `A&nbsp;B` is `ab`, of `A%C2%A0B` is `a b`, of `%u003c` is `%u003c`. `filter_utf7` of `+ADwAPgA8-` is `<><`, of `++ADw-` the same text. `fix_invalid_hex` of `%zz` is `%53`; `fix_broken_utf8` of `a%2%fb%2%e` is `a%2fb%2e`.
- ascii_of: every row of its table, and the 192 characters at 0xC0 to 0x17F.
- the_result_is_ascii_and_never_longer, on 1 million random values of a small alphabet that has all special characters, with a fixed seed. fix_invalid_hex keeps the length.
- used_buffers_give_the_same_as_new_ones: `out` and `tmp` with old content.
- each_step_agrees_with_a_plain_version: write contains_invalid_hex, fix_invalid_hex, has_percent_encoding and find_broken_utf8 by hand. The test compares them with the patterns of the text in `regex`, on random values.
- a_call_counts_the_length_once: a limit of the length is enough, one byte less gives Err(LimitKind::Work) and an empty `out`. An empty value counts nothing. Nothing goes to `input` or `output` of the budget. The table "Work" in limits.md still says that each step of `unescape` counts: correct it to one count for each call.
Step 2: see them fail with `cargo test -p oas-engine --test normalise`, then implement. Each step is one loop with a state and reads a byte a fixed number of times. A chunk of UTF-7 that fails must not make the text after it be read again for each `+`: the text says where to go on, so remember what is known about it, for example where the run of letters of the alphabet ends and whether a `-` is there. `+` is in the alphabet too, so many chunks can begin in one run; those with the same alignment to 16 bits have the same codes. Keep the formula for `acc` in `filter_utf7` and the wrapping arithmetic as they are in the text. Lower case is the last step.
Step 3: golden_unescape.rs, one test for each file: function_unescape, function_invalid_utf8 (`fix_invalid_hex`) and function_broken_utf8 (`fix_broken_utf8`, without the test `find_broken_utf8`). Each has 2,050 values and 0 differences. Values and results are Base64.
Speed, for 1 MiB in release: try only `+`, `+A` repeated, a long chunk that fails at its end, many chunks that fail at their end, only `&`, `&a` repeated, only `%`, only backslashes, only spaces, lead bytes without an end. Bound the work in a test by counting, not by time.
Step 4: the fuzz target `unescape` exists. Add that the result is not longer than the value, and run it for 15 minutes.
There is no entry in docs/differences for this task.
Shared lists: none. Do not change lib.rs, Cargo.toml or compare.rs. The module list in normalise.rs is yours alone.
One commit: "Normalise values before the search".
