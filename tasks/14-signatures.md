Task 14: load the signatures and translate their patterns. Branch p2/14-signatures.
Files: crates/oas-engine/src/signatures/{load,translate,special}.rs; new crates/oas-engine/tests/{translate,load}.rs; new crates/oas-eval/tests/golden_pattern_ranges.rs; fuzz/fuzz_targets/load.rs, with fuzz/load.dict if it helps. signatures.rs, gate.rs, find.rs, headers.rs and the sample types belong to later tasks.
Rules: docs/behaviour/signatures.md: "Loading", "Translation" with the functions written by hand, and in the part on which patterns run what is needed to load the words. testdata/README.md describes testdata/patterns.tsv.gz.
Interfaces: Signatures::from_json, without_agent_prefix, `single`, Compiled, Search and Words, as they are in load.rs. In the public module `translate`: `translate(list, pcre2) -> Result<Translated, String>` with the new type `Translated`, and what the golden test needs to search one pattern by its list, name and PCRE2 text. Data that only later tasks read may keep `allow(dead_code)` at the item itself, marked `// Stub: task 16`; remove it for the whole module.
Golden file: pattern_ranges.

Step 1, tests on testdata/waap.data.gz, with Signatures::from_json. Model::load needs parts of later tasks and still gives an error. Tests that need private items, such as the numbers of patterns and literals and `single`, go into `mod tests` in load.rs.
- `(?P<x>\<sub(?!\w))` becomes `(?-u)(?P<x>\x3Csub\b{end-half})`.
- every_pattern_translates_to_the_checked_text: all 2,005 rows of patterns.tsv.gz. The model also has `user_agent_prefix_re`, which is not in this table: its translation is in signatures.md. In 5 rows the column says "hand-written function": headers_re.accept, accept-charset, accept-encoding, accept-language, and evasion_hex_regex.
- an_unknown_construct_is_an_error_with_its_name: `(?P<new_one>a(?=b))` gives LoadError::Pattern with the name new_one.
- a_pattern_without_one_named_group_is_an_error; a_pattern_that_matches_nothing_is_an_error, for a list pattern that matches the empty string; a_pattern_under_two_words_is_an_error.
- cut_data_is_an_error: the unpacked file cut at 200 evenly spaced places before its last `}` is an error each time, from serde_json or from Signatures::from_json.
- the_model_has_1576_request_and_364_response_patterns; request_patterns_have_412_literals.
- without_agent_prefix removes `pip/1.2.3 ` once, only at the start.
- The existing test a_file_that_is_no_model_is_an_error still passes: `{}` is LoadError::Missing.
Step 2: see them fail with `cargo test -p oas-engine --test translate --test load`, then implement. The translator reads a pattern from left to right and refuses what the table does not have. The key in special.rs is the exact PCRE2 text, so a changed pattern is an error. Set size_limit, and dfa_size_limit to 64 KiB, on purpose. One immutable Signatures serves all threads.
Step 3: golden_pattern_ranges.rs: 9,872 values, and for each the patterns that match with up to 5 ranges. The number of a pattern is its row in patterns.tsv.gz, from 0. A pattern that is not in `matches` must not match.
- Patterns of the five lists: the ranges are those of the named group. The next search starts at the end of the group. 0 differences.
- Single patterns: compare yes or no for all. Compare the ranges only for those that remove or find a place in the text: un_escape_pattern, quotes_ev_pattern, comment_ev_pattern, quotes_space_ev_fast_reg. The translation of the others is made for yes or no, so its range can be another one: it can include a LF at the end or stop after two rounds.
- Every pattern matches in at least one value.
There is no entry in docs/differences for this task, and request_rules/signatures.rs stays as it is.
Shared lists: add nothing to `KNOWN`, signatures.rs, lib.rs or Cargo.toml. All dependencies are there.
One commit: "Load the signatures and translate their patterns".
