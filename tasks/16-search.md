Task 16: which patterns run, the pattern search, clean headers, types of a sample. Branch p2/16-search.
Files: crates/oas-engine/src/signatures/{gate,find,headers}.rs and src/sample_type.rs; src/signatures/load.rs only for its `// Stub: task 16` marks, the automaton of the gate and access to `base_word`; new crates/oas-engine/tests/{gate,find,clean_headers,sample_type}.rs; new crates/oas-eval/tests/{golden_gate,golden_samples}.rs; crates/oas-eval/src/request_rules/{clean_headers,signatures}.rs; new docs/differences/{clean_headers,signatures}.md; docs/behaviour/signatures.md; one line in testdata/README.md. signatures.rs belongs to task 18, scan.rs to a later task.
Rules: docs/behaviour/signatures.md from "Which patterns run" to the end; testdata/README.md on `gate`.
Interfaces:
- `Gate::fill(&mut self, sigs: &Signatures, value: &[u8], budget: &mut Budget) -> Result<(), LimitKind>`. Gate stays `Debug + Default`. New for the tests: `Gate::active(&self, sigs: &Signatures) -> Vec<&str>` with the lifetime of `sigs`, the active words without suffix, sorted by bytes, with repeats.
- `find(sigs: &Signatures, list: List, gate: Option<&Gate>, value: &[u8], budget: &mut Budget, sink: &mut dyn MatchSink) -> Outcome`
- `record(m: &Match<'_>, long: bool, binary: bool, sigs: &Signatures, out: &mut Findings)`
- `Signatures::attack_types(&self, pattern_name: &str) -> &[String]`, `header_is_clean(&self, name: &[u8], value: &[u8], rules: CleanHeaders) -> Option<bool>`, `name_is_harmless(&self, name: &[u8]) -> bool`; `impl Samples for Signatures` with `types` and `is_binary`.
Use what load.rs and translate.rs have: Words, Key, Group, Search, `find_named`, `Pattern::is_match`. Keep the comment `// Switch: task 29`. Fields that only the scan reads (un_escape, quotes, comment, quotes_space, long_text) keep `allow(dead_code)` at the field, now marked `// Stub: task 21`.
Work: a pass is one `fill`, or one `find` without a gate; each counts the length of the value once. `find` with a gate counts nothing more. Say so in the row "Work" of signatures.md. After a limit, `find` returns Incomplete.

Step 1, tests on Signatures::from_json with testdata/waap.data.gz (Model::load needs task 18):
- the_empty_value_has_only_the_empty_word: active is `[""]`.
- the_third_occurrence_of_a_word_ignores_its_neighbours: `ex` is there once in active for `aexb aexb`, twice for `aexb aexb aexb`.
- a_group_needs_all_its_words: CR LF has no `3_\r,\n,=`; CR LF `=` has it.
- a_literal_matches_in_any_case_and_reports_the_lower_case_word: `/BACKUP` gives vuln_os_dirs_4 with `/backup` in List::Words; `/backups` does not.
- a_pattern_gives_at_most_five_matches: six times `[odbc]` in List::ResponseWords, without a gate, gives resp_body_data_leak_sql_67 five times.
- responses_run_every_pattern_without_the_gate; matches_come_in_the_order_of_the_list; a_used_gate_gives_the_same_as_a_new_one, on random values one after the other.
- record: one test for each row of its table. The bytes `a'`, LF, `\x01'` give the text `\'\n\x01` in "encoded_…".
- header_is_clean: `user-agent` with 200 times `a` is Some(true), with 201 Some(false) (clean-header-length); `x-own` is None. The name counts in any case.
- is_binary: `a\0b\0` true, `a\0b` false. types: one value that fits and one that does not for each of the 11 patterns, and binary_input.
Step 2: see them fail with `cargo test -p oas-engine --test gate --test find --test clean_headers --test sample_type`, then implement. One overlapping Aho-Corasick run as a full DFA without case, built at loading; flat tables; counters with an epoch instead of clearing; then the single patterns in list order. No common automaton for all patterns. Use `find_at` and `find_named`, not `find_iter`.
Step 3, golden files:
- golden_gate: 20,000 values, searched as they are, one Gate for all. C++ also lists the unnamed groups inside a pattern, as pairs with an empty name: leave these pairs out and say so in testdata/README.md. All other matches of the three lists are equal in all 20,000 values. `active` is equal in 19,727; the other 273 belong to the entry gate-repeated-word: C++ can count one occurrence several times, and from the third count on the neighbours are ignored. So C++ has some words more, never fewer. Accept a value only if C++ has exactly what a plain search in the test gives when it ignores the neighbours of the keys that are listed more often. These keys have two bytes or more and occur once or twice. The same plain search without this change must give our own `active`, in these 273 values too. The test expects 273 and looks for the heading in signatures.md, as `is_listed` in golden_functions.rs does.
- golden_samples: function_sample_type and function_is_binary, 2,050 values each, 0 differences. `["unknown"]` is the empty set; compare the names as sets.
Entries, both without a consent: clean-header-length in clean_headers.md, gate-repeated-word in signatures.md. Add the ids to IDS of the two rule modules and remove their stub comments.
Speed: measure `fill` with 1 MiB and `find` with 65,536 bytes, the longest part that a scan gets. For `find`, the 50 ms are no limit: report the slowest value found. Test the counted work and the number of searches for a pattern, not the time.
There is no fuzz target of its own; the random tests take its place.
Shared lists: none. Do not change compare.rs, request_rules.rs, lib.rs or Cargo.toml.
One commit: "Find signatures with the gate of the C++ agent".
