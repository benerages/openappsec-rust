Task 5: read and write the files of the learning services. Branch p6/05-files.
Files: crates/oas-learn-core/src/{text,read,write}.rs, with modules below them if you like (src/read/*.rs, src/write/*.rs); new crates/oas-learn-core/tests/{files,memory}.rs and tests/common/mod.rs; new crates/oas-learn-core/examples/rewrite.rs; fuzz-learnd/fuzz_targets/file.rs, fuzz-learnd/file.dict; new .github/scripts/learnd/05-go-reads.sh; docs/learnd/behaviour/files.md, only to correct it.
Read: docs/learnd/behaviour/files.md, all of it; steps.md, "read", "Answers" and the table "Kind"; in learning.md "Reading the state" and "The new state". The recorded answers of Go for reading are in tools/learnd-oracle/texts/05-files.*: 124 answers.
Tasks 3, 4, 8, 10 and 13 run at the same time. Task 4 works in the same crate, in go.rs, never.rs and tests/{go,never}.rs. The structs of the files are in confidence.rs, trust.rs, scanners.rs and central.rs. These belong to tasks 6 and 7, which start after you. The fields are public: fill them from here, and do not change those files. Another task adds tests/golden_files.rs.

Interfaces, as in the code:
- `Texts::{add(&mut self, &str) -> Option<TextId>, find(&self, &str) -> Option<TextId>, get(&self, TextId) -> Option<&str>}`. A text is stored once. `add` gives `None` if there is no number left; for `read` that is `LimitKind::Memory`.
- `Groups { texts, entries: BTreeMap<TextId, BTreeMap<TextId, Vec<TextId>>> }` with `merge(&mut self, other: Self)`. Sources are sorted by number, each is there once. The numbers of `other` are numbers of its own `Texts`, so they have to be translated. A key without values and a value without sources stay.
- `read<T: FromFile>(from: &mut dyn BufRead, budget: &mut Budget) -> Result<(T, Encoding), ReadError>`; `ReadError::{Damaged, Limit(LimitKind), Io(io::ErrorKind)}`; `Encoding::{Plain, Gzip}`. FromFile: CarryOn, Central, Decisions, Log, Monitor, ScannerState, StateFile, Trust.
- `write<T: ToFile>(value: &T, encoding: Encoding, to: &mut dyn Write) -> io::Result<()>`. ToFile: the same types and `State`.
- `Budget::{new, limits, take, take_file, used}` are finished. `read` calls `take` before it keeps something. It does not call `take_file`: the job counts the files of a window, and states and decisions do not count.
FromFile and ToFile are sealed. What they need as methods is private to the crate or hidden in the docs.

Rules that are easy to miss
- The bytes decide: `1f 8b` is gzip, everything else is JSON. The table "Gzip" is exact, also for files that end early and for what follows a member. A reader that stops at the end of the JSON value has to go on to the end of the file, because the checksum and text after the value count. `flate2::Decompress` and `flate2::Crc` with an own reader for the header fit this table better than the finished readers.
- Texts: first each byte that is no part of valid UTF-8 becomes one U+FFFD, then each single surrogate escape becomes one. `String::from_utf8_lossy` gives fewer and cannot be used. serde_json refuses single surrogates, so they have to be replaced before it.
- Depth: at most 10,000 arrays and objects are open at the same time, also in fields that nobody reads. 10,001 are `Damaged`. serde_json does not count this for skipped values. No recursion over the input.
- Names of fields ignore case with the two additional characters of the text. Only the fixed names are compared this way. If `equal_fold` of task 4 is not there yet, write the comparison with a fixed ASCII name here, privately.
- Whole numbers: `-0` is 0, `-0.0`, `1.0` and `1e2` are damaged. serde_json gives a visitor the same number for `-0` and `-0.0`, so this needs care.
- Repeated fields: the rules and the eight examples of the text. A list begins with the values that were last at each place. Values that are kept for this count in the budget.
- `Log` reads the same files as `CarryOn`: a field `older` of the wrong kind makes the file damaged for it too. Then it leaves the field out.
- `StateFile` keeps everything as it is in the file: order, repeated entries, white space, `version`, `second`, and `null` as `None`. `State`, which is computed, is written with `version` 1 and `second` 0. The writer gives every key that `State` has, also one with an empty list; which keys these are is decided in task 6.
- The other types do not keep whether an empty list or map was `null`, `[]`, `{}` or missing, nor the boolean of an indicator in `scanners`. Write `[]` or `{}` and `true`. In trusted sources and in data that waits this is the entry `empty-list`.
- Written lists are sorted by the bytes of the texts, not by number. `last_window` and `older` are only written if they are not 0 and not empty. Indentation is 4 spaces, there is no LF at the end, and `<`, `>`, `&` are written as they are. Levels have the shortest form, like JavaScript.
- An own small parser instead of serde_json is allowed, if it is shorter and passes the same tests. No `derive` for files from outside.

Limits: `text_bytes` 65,536 bytes after decoding, exactly this length is allowed; `unpacked_bytes` 256 MiB per file; `memory_bytes` 160 MiB for all files of a job. A limit is an error of its own, never `Damaged`, and nothing is cut. Unknown fields count only for `unpacked_bytes`.

Step 1, tests in tests/files.rs:
- every_example_of_the_text_reads_and_writes_the_same_meaning: all steps of 05-files and the examples of the files in files.md. Expected: 0 unexplained. The places where our types keep less, listed above, are equal here, each only at its place. Count them and name the numbers in the test.
- names_of_fields_ignore_case: `Window_Logger`, `KEY`, `confidence_ſet`. `windowlogger` is another name.
- unknown_fields_and_null_are_ignored: `tracking_keys`, `"value": null`.
- a_repeated_field_ends_like_in_go: all examples of the text.
- bytes_that_are_no_text_are_replaced: 0xFF gives 1 character, the raw bytes ED A0 80 give 3, the escape `\ud800` gives 1. All other examples of the table.
- text_after_the_value_is_damaged; an_empty_file_is_damaged.
- a_gzip_without_its_end_is_read_as_far_as_it_goes: with a whole JSON value in it the file is good, with half of one it is damaged. Cut at every byte.
- a_wrong_checksum_is_damaged; two_gzip_members_are_one_file, also with 1 to 9 and with 10 bytes behind a member.
- numbers_are_written_like_in_go: 20, 12.5, 1e-7, 1e+21, 0.30000000000000004, 0.000001, 1.5e-10, 100000000000000000000, -0. Random levels have the same bits after reading again.
- deep_unknown_values_do_not_use_the_stack: 10,000 open brackets are read, 10,001 are damaged, and 100,000 are damaged too, all in a thread with a stack of 256 KiB, for arrays, objects and both mixed.
- each_limit_ends_the_reading: text (65,536 and 65,537 bytes), unpacked, memory. A gzip file that unpacks to 1 GiB of spaces ends with `Limit(Unpacked)`, and the test counts that not more than 256 MiB and one buffer were unpacked. Build it from many equal members. With zero bytes instead of spaces, the file is damaged at its first byte.
- the_budget_covers_all_files_of_a_job; an_error_of_the_source_is_io_and_not_damaged.
- a_state_of_the_agent_is_copied_as_it_is: without `version`, `second` not 0, white space, never learned keys, repeated entries. `version` 0 is left out.
- the_order_of_the_file_is_kept_when_reading: `StateFile`.
- a_computed_state_has_sorted_lists: the same `State`, built in two orders, gives the same bytes.
- merging_translates_the_numbers: `Groups` with random texts against a simple version with maps of `String`; merging in any order writes the same bytes.
- every_split_gives_the_same: a source that gives 1 byte at a time, and random pieces.
Step 2: see them fail with `cargo test --locked --release -p oas-learn-core --test files`, then implement.
Step 3: tests/memory.rs, one test in a program of its own, as crates/oas-learn/tests/memory.rs does it: the_counted_memory_is_never_below_the_real_one. An allocator that counts needs unsafe code, so use the resident memory of the process. Shapes: many very short texts, one text many times, few long texts, many keys without values, many values with one source each, long lists of repeated fields. For each, what the process takes is at most what the budget has counted, plus 8 MiB. `merge` has no budget: what it keeps must fit into what both sides have counted.
tests/common/mod.rs is used by tasks 6 and 7 without changes, so write it for them too:
- `pub fn sequences(steps: &Path, answers: &Path) -> Vec<Sequence>`, for `.jsonl` and `.jsonl.gz`. `pub struct Sequence { pub id: u64, pub steps: Vec<serde_json::Value>, pub answers: BTreeMap<u64, Vec<serde_json::Value>> }`; the key of `answers` is the step.
- `pub fn canonical(value: &serde_json::Value) -> String` as in steps.md, with `LastMonitors` in its order.
- `pub fn bytes(content: &serde_json::Value) -> Vec<u8>` for `text` or `base64`.
It begins with `#![allow(dead_code)]`, because not every test uses all of it.
Step 4: 05-go-reads.sh and examples/rewrite.rs. `rewrite STEPS ANSWERS OUT` takes each `read` step without an error, reads the bytes, writes them again as plain text and as gzip, and stores new `read` steps with these bytes in OUT.steps.jsonl. The expected answers go to OUT.answers.jsonl: the recorded value, the new encoding, and the forms that our types write at the places above. The script builds the oracles with tools/learnd-oracle/build.sh, runs `learning-oracle` and compares with compare.py. Expected: 0 different. If crates/oas-learnd-eval/tests/golden has files `*.steps.jsonl.gz`, the script takes their `read` steps too. On aarch64 it ends with 0.
Step 5: fuzz target `file`, 900 seconds. The first byte chooses the type. Use small limits (1 MiB unpacked, 1 MiB memory). Check: what was read can be written and read again with the same bytes; pieces of any size give the same; plain and gzip give the same. Remove the stub mark.
Speed: look for the slowest input: many empty texts, one long text, deep nesting, repeated fields, many small gzip members, long numbers. The aim is at most 50 ms per MiB of unpacked text. Report it; the tests count work and not time.
Needed by: task 6 uses `Texts`, `Groups::merge`, `Log`, `CarryOn`, `StateFile`, `State` and `Decisions`; task 7 uses `Groups::merge`, `Trust`, `Monitor`, `ScannerState` and `Central`.
Not part of the task: `Log::merge`, `StateFile::{must_rebase, state}`, `Central::merge` and all other functions marked 06 or 07; which files a job reads; paths.
One commit: "Read and write the files of the learning services". The pull request says the numbers of 05-files and of the script, the numbers for `empty-list` and the other places, the slowest input, counted against real memory for each shape, and the fuzz runs.
