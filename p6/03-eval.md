Task 3: generate sequences of steps, play them and compare the results. Two pull requests, one after the other.
1. Branch p6/03-generate: `generate`. Other work waits for it, so do it first, open the pull request and say that it is ready.
2. Branch p6/03-eval, started from the first branch: `compare`, `play` and `load`. When the first one is merged, merge phase-6 into the second one.
Read for both: docs/learnd/behaviour/steps.md (all of it), files.md, learning.md; storage.md "Listing"; http.md "Routes of `sync`", "What the agent sends"; docs/learnd/differences.md with its form; tools/learnd-oracle/{check.sh,build.sh,compare.py} and learning/main.go, which reads the steps.

Files
- First pull request: crates/oas-learnd-eval/src/{random,generate}.rs, src/main.rs with the command `generate`; new tests/generate.rs; new .github/scripts/learnd/03-generate.sh; docs/learnd/behaviour/steps.md, only as said below.
- Second pull request: src/{compare,play,load,tree}.rs, the other commands in src/main.rs; new tests/{compare,play}.rs; steps.md, only as said below.
- Modules below these files are allowed, for example src/compare/entries.rs. lib.rs and Cargo.toml stay. No new dependency: the random numbers and the HTTP client for `play` and `load` are our own, with `std` only.
- Tasks 4, 5, 8, 10 and 13 run at the same time. Do not touch oas-learn-core, oas-learnd, files.md or learning.md. tests/golden belongs to another task. Read the small sequences from tools/learnd-oracle/small. Do not copy them.

Commands
```
oas-learnd-eval generate --seed 1 --sequences 1000 [--faults] [--playable] steps.jsonl
oas-learnd-eval compare  --steps steps.jsonl --oracle answers.jsonl --allow docs/learnd/differences.md [--answers other.jsonl]
oas-learnd-eval play     --steps steps.jsonl --storage URL --sync URL [--tree DIR] [--settle MS] record.jsonl
oas-learnd-eval load     --shape small|medium|large [--work window|get|put|events] --connections N --seconds N URL report.json
```
Exit codes: 0 everything is equal or explained, 1 the program could not start, read or write, 2 the comparison is incomplete, 3 something is unexplained, 4 only a consent is missing. If several hold, the order is 1, 2, 3, 4.

## First pull request: generate

The types for steps and answers belong in generate.rs, with a reader that refuses what steps.md refuses. `generate` gives the list "What `generate` mixes" of steps.md. In more detail:
- Windows: in order, late, repeated before and after the end of the lock, gaps of 1 to 14 windows (12, 13 and 14 each occur), over midnight, unknown names.
- 1 to 6 agents, in different order, several parts (`data.data0`, `data.data1`), plain text and gzip mixed.
- Numbers of sources 0, 1, 2, 3, 4 and 9, 10, 11; ratios next to 0.25 and 0.8; levels just below and above 100; up to 100 sources for a value.
- Decisions that come and go within a sequence, in both spellings.
- Scanners that appear, are forgotten after five windows, and are benign.
- States at the beginning: none; from the agent (no `version`, `second` not 0, never learned keys); `version` 0 and 1; gzip while the window files are plain; without `last_window`; one damaged file of each kind.
- All types, `CentralizedData` also with empty data and without states; the names of the list; values that differ only in white space, in both orders.
- With `--faults`, one sequence in ten has one `fault` at a random place.
- New: `--playable` leaves out what `play` cannot play: `wait`, `delete`, `fault`, `read`, `never`, `ln`, `ln_sum`, `learn_all_paths`, and the sequences that need more than 8 runs. The kinds that need them are not expected then. It cannot be used together with `--faults`.
A sequence has one tenant `T` and one asset. 1000 sequences have at least 10,000 `sync` steps in all. The files are small: only a few sequences have 100 sources. The steps of 600 sequences are at most 1 MiB with `gzip -9`.

**Runs.** A small map of Go starts at one of eight places. An order that needs one certain place has the chance p = 1/8, and one that needs it twice p = 1/64. The chance to miss it in all runs is (1 - p)^runs, and it should be below 1 in 1,000,000.

| Sequence | `runs` | Why |
|---|---|---|
| ordinary | 8, without `start` | no order matters. The script below checks this |
| `CentralizedData` together with a `fault` | 64 | our order of the parts is the one that Go has for five of eight places, and 64 runs record the others too |
| one group of values that differ only in white space, or one group of keys with two endings such as `url#/a.html.#base64` | 1024 | one place matters in each of at most two `sync` steps: p = 1/64, and 878 runs are needed. 512 would miss the order in 3 of 10,000 sequences |

A sequence of the last row has exactly one such group, at most two `sync` steps, at most 8 keys, at most 8 values per key, and no level that can reach 100 in Go or with us, so that no value is learned. No other sequence has such a group. White space counts as a group only if the value without it is there as well. At most 30 of 1000 sequences have a white space group, and at most 30 have a group of endings.
Correct the table "Runs" and the sentence before it in steps.md: 1024 instead of 512, with the reason. The recorded files with 512 stay as they are.

**What `generate` does not make.** The storage of the oracle is a map, and our types do not keep everything that a file can say. Write this list into steps.md, below the table of kinds:
- a name that is a file and a directory, such as `T/A/x` and `T/A/x/y`;
- a part of a path with more than 200 bytes, a path with more than 1 KiB or more than 32 parts, a zero byte in a name;
- a path that is not clean, or an agent called `msrv`. Data that waits is only put as `<window>/msrv/carry-on.data` for the types `Confidence`;
- assets with other special characters than `/`, `+`, `%2F`, `#` and `&`. `texts/09-names` has the others;
- in `monitor` and `scanners` files, indicators with other characters than letters, digits, `_` and `-`;
- in `scanners` files, a boolean other than `true`, or a window without `Monitor`;
- `last_window` below 0, from 1 to 11 or above 1,000,000 in a state, a window of day 0 such as `window_0_1`, and `second` above 2^53. So the entry `window-overflow` only occurs with a state without `last_window`;
- repeated fields (`texts/05-files` has them), and anything over a limit in files.md.
A sequence with `window_9223372036854775807_1` has it in its last `sync`. A state that lists `" a"` before `"a"` belongs to the last two `sync` steps. So a listed difference does not go on into many later steps.

Step 1, tests:
- the_same_seed_gives_the_same_bytes: twice with seed 1. Seed 2 gives others. The first 100 sequences are the same with `--sequences 100` and `--sequences 1000`. Keep a checksum of one small output in the test, so that amd64 and arm64 give the same.
- every_kind_of_step_occurs: 1000 sequences with seed 1 have each kind of the list at least 20 times. The test finds the kinds in the steps, not in a list that the generator keeps. Some kinds need a fault: a file that is gone after the list, all files gone (a window with one file is enough), a state or a window of the scanners that cannot be read, a failed write, a failed list. They are counted only with `--faults`. There 100 of 1000 sequences have exactly one fault, and each of these kinds occurs at least 10 times. steps.md says this already.
- every_step_can_be_read_again; a_sequence_that_depends_on_order_asks_for_more_runs, with the limits above; what_the_list_forbids_does_not_occur, for seeds 1 to 5; a_playable_sequence_has_only_put_and_sync.
Step 2: see them fail with `cargo test --locked --release -p oas-learnd-eval`, then implement. The random numbers have a fixed, written method that uses only whole numbers with wrapping arithmetic on purpose. Each sequence has its own numbers from the seed and its id.
Step 3: 03-generate.sh. On aarch64 it ends with 0. On x86_64 it builds the oracles with build.sh and runs `$BIN/oas-learnd-eval generate --seed 1 --sequences 1000`, once with and once without `--faults`. It gives both to `learning-oracle` and checks: exit code 0; one answer line for each `sync`, `read`, `never`, `ln` and `ln_sum`; a sequence with 8 runs has one answer in each step. A sequence that breaks the last rule is wrong in the generator. It writes the numbers of sequences, windows and order-dependent sequences and the time of the oracle into $OUT.
Commit: "Generate sequences of learning steps". The pull request says the size of 600 sequences, the numbers of the script and the time of the oracle for 1000 sequences.

## Second pull request: compare, play, load

**compare** reads both files as streams, one sequence at a time. Keep it apart from the services: a pure function takes a sequence, the answers of Go and our answers and gives a result. The tests use short lines written by hand. Our answers come from one of two places, behind one trait:
- With `--answers FILE`, from that file. It has answers in the form of the oracle, or both files are records of `play`. This way two records can be compared too.
- Else from our code, in one run:
  - `sync` calls `oas_learnd::sync::run(id: &SyncId, storage: &dyn Storage, settings: &SyncSettings, stop: &AtomicBool) -> Result<Done, SyncError>` with a storage in memory that implements `oas_learnd::storage::Storage` and the faults. Settings: `Switches::GO`, `Limits::DEFAULT`, `learn_all_paths` of the sequence, a lock of 300 s, a job time of 120 s. The answer of a sync in which nothing is stored has an empty `written`.
  - The lock is not part of `run`: its caller has it. So keep the locks here, with a clock that only `wait` moves. A sync that finds its lock taken has `error` empty, `locked` true and nothing written. After an error the lock is free. The exception is the first sync: the type is one of the four learners, the job had no file for the state (also through a fault `missing`), and the job ended with an error. Then `error` is empty and the lock stays.
  - `read` uses `read` and `write` of the core: `window` is `CarryOn`, `state` is `StateFile`, the others have the type of their name. `never` and `ln` use `never_learned` and `ln`.
  - These functions are filled by tasks 4, 5, 10 and 12. As long as they are stubs, a comparison with our code ends with 3. That is expected: say it in the pull request. The one test that needs them, the_small_sequences_are_equal, is `#[ignore = "needs task 12"]`.
The rules are "Answers", "Runs" and "Comparison" in steps.md. Numbers are compared by their bits, also -0 and 0. An `error` counts only as empty or not. In records of `play`, texts are compared byte by byte, except the values of `LastModified`, `Timestamp`, `referenceId` and `uptime`, which are left out.
Result of a sequence: equal, order-dependent, listed with its entries, unexplained, or incomplete. The report has the numbers of sequences and windows for each, one number per entry, and for each unexplained step the sequence, the step, the file and the first place in the JSON value that differs. "One run gives all our answers" is tested with the field `in`. A sequence is listed if there is one run of Go for which every step is equal or explained by entries.

Entries: read the ids, `Where:` and `Consent:` from the file of `--allow`, in the form that is written at its beginning. Another form ends with 1, before anything is compared. An id without a rule in the program explains nothing. Rules to write, each for `files`, each only if it accounts for the whole difference of the step:
- `empty-list`: `null` in Go and `[]` with us as `value` of a key or of a value, in the state of the trusted sources and in data that waits. Nowhere else.
- `trim-order`: a level differs for a value that is in a group of white space in the state that this step has read, and ours is the higher one. Keys, values, the learned set and all other levels are equal.
- `ending-order`: as `trim-order`, for a key with two endings. With 1024 runs it should not occur, as our order is among the answers.
- `window-overflow`: the state has no `last_window`, and the number of the window does not fit into 64 bits. Go has stored one more file with data that waits. All other files are equal.
- `asset-path`: the asset, decoded once, has a space or one of `+`, `&`, `#`, `%`. Our answers are equal to those that we give for the same sequence with the asset `A`, apart from the names in the paths. With `--answers` this cannot be tested, so the entry is counted under its own heading.
Describe these rules in steps.md under "Comparison". A new entry belongs to the lead.

**play** follows "Playing the steps against services". A service has one storage for all sequences, so the tenant on the wire is `T` with the number of the sequence, such as `T17`, and the record has `T` again. Write this into steps.md. The paths are sent as they are, without encoding. The client reads answers with `Content-Length` and with `chunked`. For each learner it asks for `internal/lastModified.data` first; 404 is the expected answer. A step that `play` cannot play ends it with 1 before the first request. With `--tree DIR`, the work of a `sync` counts as done when the files below the tenant have not changed for the time of `--settle`, default 500 ms, at most 30 s. tree.rs reads all files below a directory in the form of `written`, sorted by path, and does not follow links.
`--tuning` is not part of this task, because the steps have no requests for `tuning`.

**load** sends requests from N connections for some seconds and writes one JSON object: requests, answers by status, bytes, and p50, p99 and the longest time in microseconds.
- `window`, the default: put the files of a new window, report it, and take the time until the state has its `last_window`. `small` has 10 keys, `medium` 1000, `large` packs to 40 MiB with gzip.
- `get` and `put`: files of 1 KiB, 1 MiB and 40 MiB for the three shapes.
- `events`: packages of 100 events for `POST /api/v1/agents/events/bulk`, built from the example in tuning.md. All shapes are the same there.
The data is made from a seed before the clock starts. In `window` it sends the same requests per learner as the agent.

Step 1, tests:
- a_level_that_differs_by_one_bit_is_reported; the_order_of_keys_and_sources_does_not_count, but that of `LastMonitors` does; null_and_an_empty_list_differ_unless_listed.
- one_of_several_answers_of_go_is_enough: it counts as order-dependent; our answers for step 2 from one run and for step 4 from another one are unexplained.
- a_missing_answer_makes_the_run_incomplete: exit code 2, also for fewer runs than step 0 asks for.
- a_file_that_only_one_side_wrote_is_reported; an_entry_without_consent_ends_with_4; an_entry_that_is_missing_in_the_file_explains_nothing; a_list_in_another_form_ends_with_1; one test for and one against each rule of an entry.
- a_wrong_level_ends_with_3: the answers of tools/learnd-oracle/small with 24 instead of 25 in a copy, given with `--answers`. The output names the sequence and the step. The unchanged copy ends with 0.
- the_error_of_a_first_sync_is_empty_and_keeps_the_lock and the_storage_in_memory_lists_like_the_real_one, with a small implementation in place of `run`.
- In tests/play.rs, against a small server in the test on a free port of 127.0.0.1: the_requests_are_those_of_the_agent, chunked_and_whole_answers_are_equal, a_path_is_sent_as_it_is, each_sequence_has_its_own_tenant, load_counts_every_answer.
Step 2: see them fail, then implement.
Commit: "Compare and play sequences of learning steps". The pull request says which rules of entries exist, what still ends with 3 because of stubs, and the time and memory of `compare --answers` for 1000 sequences.

Not part of this task: golden files, the filling of any function in oas-learn-core or oas-learnd, cases for `tuning`, requests for the HTTP comparison, `--traffic` (a later task).
There is no fuzz target.
