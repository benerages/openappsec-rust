Task 21: scan one value. Branch p2/21-scan.
Files: crates/oas-engine/src/scan.rs; src/signatures/load.rs; in src/signatures.rs only a `pub(crate) use` if scan.rs names a new type of load.rs; in src/sample_type.rs only the visibility of `PATTERNS`; new crates/oas-engine/tests/scan.rs; crates/oas-engine/tests/load.rs; new crates/oas-eval/tests/golden_apply.rs; docs/behaviour/scan.md and two places in docs/behaviour/signatures.md.
Rules: docs/behaviour/scan.md, normalise.md, signatures.md.
Interfaces, as in the stubs:
- `scan(sample: &Sample<'_>, sigs: &Signatures, work: ValueWork, scratch: &mut Scratch, budget: &mut Budget) -> Scan`. Keep the comment `// Switch: task 31. ...`: both values of ValueWork act the same.
- `scan_response(value: &[u8], sigs: &Signatures, budget: &mut Budget) -> Scan`
- `Scratch::steps(&self) -> &[&'static str]`: the steps of the last value whose condition held, in order. Scratch gets private fields and keeps `Default`. A call begins with an empty list of steps.
- Finished, call them: `find`, `record`, `Gate`, all functions of `normalise`, `oas_decode::detect::{unquote, has_bare_utf8}`.

Loader. The fields of `Singles` marked `Stub: task 21` get their use. New:
- From `waap_signatures`: `ignored_for_nospace_long_value` (list of texts), `global_ignored` with `keys` and `patterns`, `ignored_for_url` and `ignored_for_headers` with `keys`, `patterns` and `regex`. A missing entry or one of another form is a LoadError.
- Four patterns are not in the model. They are constants of the code, with the PCRE2 text of testdata/patterns.tsv.gz: `nospaces_long_value_re`, `evasion_hex_regex`, `evasion_bad_hex_regex`, `utf_evasion_for_dot`. Compile them with `signatures::translate::Pattern::new`; for `evasion_hex_regex` it returns the hand-written function. Step 18 needs `"\s*,\s*"` too, and `BAD` and `DOT` are needed without `P` for the replacement. Say in scan.md which patterns are constants, and add the last three to the list "These patterns are in the code and not in the model" in signatures.md.
- A name in `format_types_regex_list` that sample_type.rs does not know has no effect today. Make it a LoadError. The model of testdata has exactly the 11 known names, so it still loads. Add the sentence to signatures.md.

What scan.md does not say yet; add it:
- After a limit, step 5 of the decision adds no regexes, because `find` returns at once. The decision uses what was found before.
- `scan_response` counts the length of the value twice, once for each of its lists.
- `unescaped` is only in the result of a suspicious value; the golden answers have an empty text otherwise.

Step 1, tests in tests/scan.rs, on the model of testdata:
- a_later_part_of_a_split_can_be_suspicious_without_keywords: `foo`, Stage::Other, Split::Semicolon gives findings Some, no keywords, Complete.
- an_early_exit_pattern_ends_the_scan: `/static/app.js` with Stage::Url gives None and no steps; the same value with Stage::Other runs. An empty value with Stage::Header gives None.
- the_stage_chooses_the_ignored_lists: one value for each of the three rows of the table.
- For each step 8 to 22, also 19 a to f and 21 a and b: one value of apply.cases for which this step adds a keyword, and one for which its condition holds and it finds nothing new. Check `steps()` and the result. If the golden file has no such value, make a small one or say in the test why there is none. Steps 19 c and 19 e run only 3 times and once.
- a_step_uses_the_unescaped_value_not_the_text_of_the_step_before, a_dropped_name_removes_keywords_by_prefix_and_patterns_by_part, the_caret_step_discards_its_copy, the_flags_stay_when_their_keywords_are_removed.
- a_limit_keeps_what_was_found_and_is_incomplete: for a value of length n > 1 that `unescape` does not shorten and that runs the first pass and one more step, `work_bytes` = 2 * n + 1 stops in a later pass. Findings of the first pass stay, step 23 and the decision still run, the outcome is Incomplete(Work). Do this for every limit from 0 to the full work of one value: the result is never Complete below the full work.
- the_same_scratch_gives_the_same_result: values in random order with one Scratch and with a new one each.
- responses_are_searched_as_they_are: no decoding, no lower case, `regexes` and `unescaped` empty. A limit of 2 * n is enough, one less is Incomplete.
In tests/load.rs: each new entry missing, and with another form; an unknown name in `format_types_regex_list`; the model of testdata loads.
Step 2: see them fail with `cargo test -p oas-engine --test scan --test load`, then implement. One function for the common form of a step, one function for each special one, each with its number from scan.md in a comment. Matches go through `record`. Buffers of Scratch are used again.
Step 3, golden_apply: 20,300 lines. 18,100 belong to `scan`, and 2,200 with the stages `resp_header` and `resp_body` to `scan_response`. Compare `suspicious`, `unescaped`, and keywords, regexes and the texts of each pattern as sorted lists with repeats. Expected: 0 differences, every outcome Complete, no accepted difference. `gate-repeated-word` does not occur here. The order of keywords is not compared, since no result depends on it.
The test also expects how often each step ran over the 18,100 lines:
| Step | Runs | Step | Runs |
|---|---|---|---|
| 8 split | 2,973 | 19 a, b hex | 219, 210 |
| 9 os_cmd_ev | 368 | 19 c, d bad hex | 3, 175 |
| 10 quotes | 1,883 | 19 e, f dot | 1, 127 |
| 11 invalid hex | 1,395 | 20 caret | 589 |
| 12 broken UTF-8 | 355 | 21 a evasion | 8,065 |
| 13 comment | 737 | 21 b shell | 10,166 |
| 14 path | 21 | 22 second decoding | 253 |
| 15 tab | 2,368 | 17 `%c0` | 691 |
| 16 quotes and space | 695 | 18 comma | 584 |
There is no entry in docs/differences and no rule module.
Speed: values of up to 65,536 bytes are the normal case, but measure 1 MiB too: only `^` and one letter, only tabs, `[aa]`, `%u0061`, `0x41/`, `","`, `//`, letters without a space, very many short words, and values that run as many steps as possible. Count the work of each pass; the transformations are linear. If a pass over 1 MiB takes more than 50 ms because of the number of lists, name the time and the number of passes. Do not change the limit or the patterns.
Fuzz target: `scan`. It exists; do not change it.
Shared lists: none. Task 22 runs at the same time in crates/oas-decode and shares no file with you. Do not change lib.rs, compare_requests.rs, request_rules.rs or Cargo.toml.
One commit: "Scan a value like the C++ agent".
