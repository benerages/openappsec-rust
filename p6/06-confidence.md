Task 6: learn the levels of a window. Branch p6/06-confidence.
Start when phase-6 has no `Stub: learnd 04` and no `Stub: learnd 05` in crates/oas-learn-core, and has crates/oas-learnd-eval/tests/golden/README.md. If one of them is missing, say so and stop.
Files: crates/oas-learn-core/src/{window,confidence}.rs, with modules below confidence.rs if you like; new crates/oas-learn-core/tests/{window,confidence,golden_learning}.rs; fuzz-learnd/fuzz_targets/learn.rs.
Read: docs/learnd/behaviour/learning.md, "Windows", "Levels", "Paths that are never learned" and "The tests of Go"; for the test with recorded sequences also "Order for a type of its own", "First sync" and "Gzip or plain"; steps.md "Answers" and "Runs"; differences.md.
Task 7 runs at the same time in the same crate: trust.rs, scanners.rs, central.rs and their tests. Task 9 works in crates/oas-learnd. Task 14 is merged. Do not change learning.md, tests/common or any file of task 7. Corrections of a text go into the pull request.

What you get
- From task 4: `ln`, `trim_space`, `equal_fold`, `parse_int`, `never_learned`.
- From task 5: `Texts`, `Groups::merge`, `read` and `write` for `Log`, `CarryOn`, `StateFile`, `State` and `Decisions`, and tests/common. That module has `sequences`, `canonical` and `bytes`, and also `written` (the bytes of a value with an `Encoding`), `again` and `kept` (a value as Go keeps it). tests/golden_files.rs shows how they are used; it already reads and writes every file of the golden sequences. `canonical` sorts every list except `LastMonitors`: compare the `value` of `never`, `ln` and `ln_sum` as it is. The numbers of a `TextId` belong to one `Texts`. The log, the waiting data and the state have one each, so their numbers have to be translated.
- From task 7: nothing. `ScannerState::suspects` can still be a stub. The tests build `Suspects(BTreeSet<String>)` by hand.
- From the golden files: the answers of Go. If a text and a recorded answer disagree, the answer is right.

Interfaces, as in the code:
- `Window::{from_number, number}` are finished. New: `parse(&str) -> Option<Self>`, `name(self) -> String`, `next(self) -> Option<Self>`, `too_old(self, later: Self) -> bool`.
- `Log::merge(&mut self, other: Self)`; `StateFile::{must_rebase(&self) -> bool, state(self) -> State}`; `State::carried_in(&self, now: Option<Window>) -> Option<Window>`.
- `step(count: u64, total: u64, benign: bool, params: &Params) -> f64`, before it is doubled for a benign key. `count` and `total` have their weights already.
- `learn(input: Input<'_>, budget: &mut Budget) -> Result<Output, LimitKind>`.
- `INDICATORS` (3 sources, null value `""`, scanners) and `TYPES` (10 sources, null value `unknown`, no scanners) are finished.
`learn` has no way to stop early and gets none here: its work is bounded by the budget of the job. The job looks at its time before and after this call. What `learn` keeps on its own counts in the budget before it is used. The files that were read are in the same budget already; `Budget::used` shows how much.
`Report`: `keys` in the log after the removal of never learned keys; `raised` and `lowered` levels that are higher or lower than before; `learned` values that are new in the set; `waiting` keys in the data that waits. Write this into the docs of the fields.

Rules that are easy to miss
- The number of a window: `i64`, checked. A number that does not fit means an unknown name (`window-overflow`). `too_old` is calculated with `i128`, because `last_window` can be any number.
- Sources and weights are counted with `u64`, saturating.
- `step` is `(20 * (ratio / 0.8)) * (ln(count) / ln(min))` with these parentheses and the `ln` of task 4. No `mul_add`.
- A decision "benign" goes before the detection of scanners. Scanners are left out of the single values of a key with too few sources only if the total had one.
- In the output, the set of a key that has only the empty value is the key with an empty list. A key whose list is empty in the input is left out.
- `Output::carry_on` can have an empty log: a late window replaces the data that it has used.
- Keys are handled in the order of their bytes, so a key comes before the same key with an ending. White space is looked at after the endings, and again when the state is read.
- Everything holds for `Switches::GO`. The other switches come with a later task.

Step 1, tests. Files are built from JSON texts with `read`.
tests/window.rs: all examples of "Windows", and
- a_window_number_that_overflows_is_unknown: `window_9223372036854775807_1`, also for the sum alone; `next` of the last number is `None`.
- the_word_window_is_not_checked: `abc_1_2` is 14. `window_+1_2` is 14, `window_0_-7` is -7 and its name is `window_0_-7`.
- the_distance_13_waits_and_14_does_not, also from the smallest to the largest number.
- where_waiting_data_is_looked_for: each row of "Where to look".
tests/confidence.rs:
- steps_have_the_bits_of_go: every row of the table "Step" with its bits. Among them for INDICATORS: 3 of 3 is 25, 3 of 6 is 12.5, 1 of 3 is 0, 0 of 3 is -20, 9 of 9 is 50.000000000000014; for TYPES: 10 of 10 is 25.
- a_benign_parameter_counts_twice: 1 of 3 raises a level by 10.515495892857624, bits 402507ef13e21775. `step` alone gives 401507ef13e21775.
- learned_at_100_and_kept_afterwards: 25, 50, 75, 100 in 4 windows with 3 of 3. Then the level falls to 80 and the set stays.
- unseen_values_fall_to_four_fifths: 75 to 60, 100 to 80, 12.5 to 10.
- too_few_sources_change_nothing_and_wait; a_single_value_never_waits, but with enough sources it lowers the other values.
- a_key_without_values_is_carried_on: it waits as a key without values.
- scanners_leave_the_values_only_if_the_total_had_one: the two rows with a scanner in "More examples"; a_key_with_only_scanners_is_not_carried_on.
- waiting_data_counts_once: windows 1 and 2 bring one source each, window 3 the third: level 25. The same source in two windows counts once.
- waiting_data_ends_after_twelve_windows: 100_2, 100_3, 101_3 give 25, and 100_1, 100_3, 101_3 give 0. All other rows of that table.
- a_late_window_replaces_what_it_used: 1_3 {1,2}, then 1_1 {3} gives 25 and empty waiting data for window_1_4; a_very_late_window_stays_alone: 101_8, 100_0, 101_9.
- an_unknown_window_name_learns_without_waiting: `remote`, `window_1`, `window_x_1`. `last_window` stays.
- never_learned_keys_leave_log_levels_and_set: also what waited, and also if the window does not have the key. Not if the key is benign, and not with `learn_all_paths`.
- endings_take_over_levels_but_not_the_set: `url#/a` with x 40, y 10 and `url#/a.html` with x 20, z 5 give the second one x 40, y 10, z 5; `url#/a.html.#base64` gets the levels of all three.
- trimmed_values_share_the_larger_level: ` a` 50 and `a` 30, and ` a` 30 and `a` 50, in both orders in the file, all give 50 and 50. ` a` 50 and `a ` 30 without `a` stay.
- many_sources_raise_a_level_in_one_window: 100 of 100 give 104.79516371446924, bits 405a32e3f659271f, and the value is learned.
- a_benign_key_never_falls_by_a_fifth; a_negative_level_counts_as_zero: -1680 and 3 of 3 give 25.
- a_benign_source_counts_as_the_least_sources: the last table of "The tests of Go".
- a_decision_other_than_benign_changes_nothing; the_title_is_the_part_after_the_first_hash: `/.env` for `url#/.env`, `a#b` for `body#a#b`.
- a_state_is_read_with_joined_keys: repeated keys, the last level of a repeated value counts, `version` 0 or missing must rebase.
- the_other_rows of "More examples", one case each.
Step 2: see them fail with `cargo test --locked --release -p oas-learn-core --test window --test confidence`, then implement. Sources are sorted lists of numbers. One fixed order of the keys.
Step 3, tests/golden_learning.rs: all_golden_sequences_are_equal. Take tools/learnd-oracle/small, texts/07-learning and the golden sequences. The files in crates/oas-learnd-eval/tests/golden are
- `01-operations`: 108 sequences from the 28 tests of Go,
- `02-mixed`: 500 generated ones, 120 of them with an asset that has other characters, 12 with several answers to a step,
- `03-faults`: 100 generated ones, each with one `fault`,
each as `NAME.steps.jsonl.gz` and `NAME.answers.jsonl.gz`. The README there describes them. `04-tuning` and `05-http` have another form and are not for this task, so name the three files in the test and do not search for `*.jsonl.gz`.
- A small player in the test does what "Order for a type of its own" says, for `Indicators/Confidence` and `Type/Confidence`: files in a map, locks with `wait` and `delete`, rebase, the first sync, the waiting data, and which files are gzip. It uses our own results for the next step.
- The scanners: take the state of the scanners that Go has written in the same step, read it, and find the scanners with a plain version of the rule in the test. The file itself is not compared here: task 7 does that.
- The answers of a sequence have to be those of one run of Go in all steps (field `in`). Then it is equal or order-dependent.
- Listed: `empty-list` for a key without values in data that waits; `trim-order` if only the level of a value differs that has a partner with white space in the state that was read, and ours is higher; `window-overflow` if Go has stored one more file of waiting data after such a window. Nothing else in the step may differ.
- Left out and counted, each sequence once and for the first reason that fits: a sequence with a `fault`, so all of `03-faults`; one with an asset that has other characters than letters, digits, `-`, `_`, `.` and `/`; and a sequence from its first `CentralizedData` on. Steps of other types change nothing here. These sequences are compared as a whole by `oas-learnd-eval compare` when the role `sync` is there.
- The test has the exact numbers: sequences and steps, equal, order-dependent, each entry, left out for each reason. Expected: 0 unexplained.
Step 4, properties over random sequences with an own small generator of numbers in the test:
- The order of the files and the order inside of them change nothing. The memory stays in the budget. A small budget ends with `LimitKind::Memory` and never with a wrong state.
- For keys that are learned and have no ending, values that are not empty and have no white space at their ends, and states with levels from 0: no level is below 0, the set loses nothing, and `learn` with an empty log and no waiting data changes no level.
Step 5: fuzz target `learn`, 900 seconds: short sequences of windows from the input, with states and waiting data that go through `write` and `read`. The same input gives the same bytes twice, and the properties hold. Remove the stub mark.
Speed: `Groups::merge` for 10,000 files whose sources come in rising and in falling order, 1 key with 100,000 values, 100,000 keys with 1 value, 1 value with 100,000 sources, many keys with endings, many decisions. Name the slowest with its time per MiB of the log. Decisions must not be searched from the beginning for each source.
Not part of the task: reading and writing files, locks, which file is read when, trusted sources, centralised data, the switches.
One commit: "Learn from a window like SmartSync". The pull request says the numbers of step 3, the slowest input, the memory of `learn` beside the counted one, the fuzz runs, and everything that a text says differently from a recorded answer.
