Task 7: trusted sources, the detection of scanners and centralised data. Branch p6/07-trust.
Start when phase-6 has no `Stub: learnd 05` in crates/oas-learn-core and has crates/oas-learnd-eval/tests/golden/README.md. If one of them is missing, say so and stop.
Files: crates/oas-learn-core/src/{trust,scanners,central}.rs; new crates/oas-learn-core/tests/{trust,scanners,central,golden_sets}.rs.
Read: docs/learnd/behaviour/learning.md, "Trusted sources", "Scanners", "Centralised data", and for the test with recorded sequences "Order for a type of its own", "First sync", "Order for centralised data" and "Gzip or plain"; files.md for these files; steps.md "Answers" and "Runs"; differences.md.
Task 6 runs at the same time in the same crate: window.rs, confidence.rs, tests/{window,confidence,golden_learning}.rs and the fuzz target `learn`. Task 9 works in crates/oas-learnd. Task 14 is merged. Do not change learning.md, tests/common or any file of task 6. Corrections of a text go into the pull request.

What you get
- From task 4: nothing directly. The merge of all sets compares texts byte by byte.
- From task 5: `Texts`, `Groups::merge`, `read` and `write` for `Trust`, `Monitor`, `ScannerState` and `Central`, and tests/common. That module has `sequences`, `canonical` and `bytes`, and also `written` (the bytes of a value with an `Encoding`), `again` and `kept` (a value as Go keeps it). tests/golden_files.rs shows how they are used; it already reads and writes every file of the golden sequences. `canonical` sorts every list except `LastMonitors`, which is what the files of this task need. The numbers of a `TextId` belong to one `Texts`. Each window of a `ScannerState` has its own, and so has each file of `Central`.
- From task 6: `Log::merge`, `learn` and `Window` can still be stubs. Do not use them. Fill the field `groups` of `Log` directly.
- From the golden files: the answers of Go for `Indicators/Trust`, `Type/Trust`, `CentralizedData` and the state of the scanners. If a text and a recorded answer disagree, the answer is right.

Interfaces, as in the code:
- `Trust { groups: Groups }` with `merge(&mut self, other: Self)`.
- `Monitor { groups: Groups }`, source -> key -> indicators, with `merge(&mut self, other: Self)`.
- `ScannerState { windows: Vec<Monitor> }`, the oldest first, with `push(&mut self, window: Monitor)` and `suspects(&self) -> Suspects`; `Suspects(pub BTreeSet<String>)`.
- `Central { texts, trusted: Vec<TextId>, entries: BTreeMap<TextId, CentralEntry> }`, `CentralEntry { total, indicators, types }`, lists sorted by number, with `merge(&mut self, other: Self)`, `log(&self, params: &Params) -> Log` and `trust(&self, types: bool) -> Trust`. `log` gives the types if `params.null_value` is that of `TYPES`, else the indicators.

Rules that are easy to miss
- Trusted sources only grow. A key without values and a value without sources stay.
- After joining, a window of the scanners is added in any case, also an empty one. If there are more than five, the first ones go until five are left, also if a file had many more.
- Two keys have the same indicators if the sets are equal. Compare the sorted sets, not a checksum of them. Empty sets are equal to each other. Joining does not change the windows in the state.
- `log`: a `total` that is not empty becomes the null value and replaces an indicator or a type of that name. `long_random_text` is left out of the log of the types, but not out of their trust. A key without values stays as a key without values.
- `trust`: only keys that have a trusted source in `total`. A value without any trusted source does not appear. Without trusted sources both results are empty.
- Rust writes `[]` for empty lists where Go writes `null` in trusted sources: entry `empty-list`.
- `suspects`, `log` and `trust` have no budget. So `suspects` joins one source at a time and keeps no second copy of the state. For `log` and `trust`, say in the pull request how much memory they take, compared with what the budget has counted for the files. If they need a budget, give the exact lines for the interface; task 12 calls these functions.

Step 1, tests. Files are built from JSON texts with `read`.
tests/trust.rs:
- trust_is_the_union_and_only_grows: `k: v: 1 2` and `k: v: 2 3, w: 4` give `k: v: 1 2 3, w: 4`. The order of the files does not matter.
- an_empty_window_writes_the_state_of_trust_again: a merge with an empty `Trust` writes the same bytes. Keys without values and values without sources stay.
tests/scanners.rs:
- three_equal_sets_make_a_scanner: 3 equal of 3 keys and 3 equal of 4 are one. 2 equal of 5 (`a: x, b: x, c: y, d: y, e: z`) are none, 2 keys are none, `x y` and `y x` are equal, `x` and `x y` are not. Three keys with empty sets are one.
- equal_means_equal_after_five_windows_are_joined: a, b, c with x; a later window adds y to a, and the source is none. When that window has left the state, it is one again.
- the_sixth_window_pushes_the_first_out; a_state_with_more_than_five_windows_is_cut_to_five.
- a_window_without_monitor_files_still_takes_a_place: five empty windows push everything out.
- a_plain_version_gives_the_same: random states against a simple version in the test with maps of `String`.
tests/central.rs:
- central_data_gives_all_four_logs: the example of the text: `trustedSources` 1; `k` with `totalSources` 1 2 3, indicators x: 1 2, types t: 2 and long_random_text: 1. It gives `"": 1 2 3, x: 1 2`; `unknown: 1 2 3, t: 2`; `x: 1`; `long_random_text: 1`. An indicator called `""` and a type called `unknown` are replaced by the total, and stay if the total is empty.
- central_trust_needs_a_trusted_source_in_the_total: a trusted source that is only in an indicator gives nothing.
- empty_central_data_is_an_empty_log: `{}`, `null`, `{"unifiedIndicators":null}` and `{"unifiedIndicators":{}}` give four empty logs and no error.
- central_files_are_joined: the unions of two and three files in any order; a file without data changes nothing; a key without values stays in the two logs for the levels.
Step 2: see them fail with `cargo test --locked --release -p oas-learn-core --test trust --test scanners --test central`, then implement.
Step 3, tests/golden_sets.rs: the_golden_sets_are_equal. Take tools/learnd-oracle/small, texts/07-learning, texts/09-names and the golden sequences. The files in crates/oas-learnd-eval/tests/golden are
- `01-operations`: 108 sequences from the 28 tests of Go,
- `02-mixed`: 500 generated ones, 120 of them with an asset that has other characters, 12 with several answers to a step,
- `03-faults`: 100 generated ones, each with one `fault`,
each as `NAME.steps.jsonl.gz` and `NAME.answers.jsonl.gz`. The README there describes them. `04-tuning` and `05-http` have another form and are not for this task, so name the three files in the test and do not search for `*.jsonl.gz`.
A small player in the test has the files in a map, the locks with `wait` and `delete`, and our own results for the next step. It compares, with the encoding of each file:
- the state of the trusted sources after `Indicators/Trust` and `Type/Trust`, with the first sync, and after `CentralizedData`, where nothing is copied;
- the state of the scanners after `Indicators/Confidence` and `CentralizedData`.
Other files in `written` belong to task 6 and are counted, not compared. The answers of a sequence have to be those of one run of Go in all compared steps (field `in`).
Listed: `empty-list`, only for `null` against `[]` as a `value` in the state of the trusted sources. About 140 of the 500 sequences in `02-mixed` have such a file. Left out and counted, each sequence once and for the first reason that fits: sequences with a `fault`, so all of `03-faults`, and assets with other characters than letters, digits, `-`, `_`, `.` and `/`. The test has the exact numbers of sequences, compared files, equal, order-dependent, listed and left out. Expected: 0 unexplained.
Speed: many sources with three keys each, one source with 100,000 keys, 100,000 keys with the same set, one key with a very large set, 10,000 files with one key each. The work of joining many files grows with the size of the files, not with the number of files times the size of the result. Name the slowest shape and its time per MiB.
There is no fuzz target of its own. The random tests take its place.
Not part of the task: which sources are left out of the counting (task 6), locks, the order of the parts, which file is read when.
New entries for differences.md: none are expected besides `empty-list`, which exists.
One commit: "Merge trusted sources and find scanners". The pull request says the numbers of step 3, the slowest shape, the memory of `log` and `trust`, and everything that a text says differently from a recorded answer.
