Task 12: learn when an agent asks for it. The role `sync`. Branch p6/12-sync.
Start when phase-6 has none of `Stub: learnd 05`, `06`, `07` and `09`, and has crates/oas-learnd-eval/tests/golden/README.md. If one of them is missing, say so and stop.

Files: crates/oas-learnd/src/sync/{mod,locks,job,routes}.rs; new crates/oas-learnd/tests/sync.rs; crates/oas-learnd-eval/tests/compare.rs, only the `#[ignore = "needs task 12"]`; new .github/scripts/learnd/12-sync.sh.
Tasks 11 and 15 run at the same time: storage/ and tests/process.rs belong to 11, tuning/ to 15. `Remote` can still be a stub; only the service test at the end needs it.

Texts: docs/learnd/behaviour/learning.md, "The job" with all its parts and "Limits"; files.md, "Names" and "Limits of the Rust code"; http.md, "Routes of `sync`"; storage.md, "Listing"; steps.md, "Comparison"; differences.md, the entries window-overflow, window-order, asset-path, clean-lock, queue-full, limits and one-process.

## Interfaces

In the code, to keep: `SyncId`, `Kind`, `Done`, `SyncError`, `SyncSettings`, `JOBS`, `run`, `SyncRole::{new, stop}`. `oas-learnd-eval compare` calls `run` with a storage in memory, and start.rs has the rest.
- `run(id, storage, settings, stop)` does the work of one window and takes no lock; its caller has it. It blocks.
- An error means: free the lock. An error during the first sync does not free it, so `run` writes its line and gives `Done::Copied`. Say this in the docs of `run`.
- `Storage::{open, put, list}`: `NotFound` is a file that is missing, everything else is "cannot be read". `Local` writes no line for its errors, also not for `Limit`. So each error of the storage gets one line here, with the name of the file and the kind.
- The core: `read`, `write`, `Budget`, `Window`, `Log::merge`, `learn`, `StateFile::{must_rebase, state}`, `State::carried_in`, `Trust`, `ScannerState::{push, suspects}`, `Central::{log, trust}`, `never_learned`.

## The job

- Follow the lists "Order for a type of its own", "First sync", "Order for centralised data" and the tables "Errors" and "Gzip or plain" line by line. They are in the order of the calls to the storage, and the tests count these calls.
- The paths: `T/A/type/window/` as an agent writes it, by `StorePath::from_agent`, which decodes once; the prefix of a list with `path::decode`. An asset with `?`, a broken escape or a control character ends the job with an error before the first call. The cleaned path has to begin with the tenant and at least one name of the asset; otherwise the same error. Give the text that `asset-path` needs for this.
- Names from a list are used as they are, without decoding them again. They are cleaned names, so they need not begin with the text of the prefix: for the asset `app.example.com/` the prefix has `//` and the names have `/`. None is skipped for this. Names that end in `/msrv/carry-on.data` are skipped for the types `Confidence` only.
- One `Budget` for all files of a job. The files of the window are read one after the other and merged; none is kept in its form of bytes. `take_file` counts the files before the first one is opened. `Central::log` and `trust` are not counted: each is about as large as what was counted for the files. So use and drop one of them before the next one is made.
- The time of a job is `job_time`. Look at it and at `stop` before each call to the storage, before and after `learn`, and while a file is read: put the reader of a file into one that asks after each 64 KiB. So a job ends soon also within a large file. The result is `TooLong` or `Stopped`, and `Stopped` can only end the job before a file is written: a write that has begun is finished.
- The state of the scanners is written in step 3. The waiting data and then the state are written after both are computed. For `CentralizedData` this holds for each part.
- The state is written also if nothing has changed.
- When a budget is more than half used at the end of a job, one warning with the name of the type and the two numbers, at most once a day for each asset and type. The table for this has at most 10,000 entries.
- `Report` goes into one line at `info`: type, window, number of files, keys, learned, raised, lowered, waiting and the time. No name of a key and no source.

## Locks, order and queue

- A lock is one entry in a map from `SyncId` to the time of its end, with the clock as an argument. It ends exactly after `SyncSettings::lock`; the time does not begin again if the lock is asked for. Entries that have ended are removed when a lock is taken, with work that does not grow with all entries each time. At most 10,000 locks.
- The order in the answer to a report: read the body, check the fields, then decide about the queue. A full queue or a full map is 503 and takes no lock. `Service Unavailable` is the message, in the form of the other errors. A window that is locked is 200 and takes no place in the queue.
- At most 256 jobs wait. A job takes a place in the shared `jobs` when it runs, and keeps it until its last file is written, also if nobody waits for it any more: start.rs takes all places to know that the work has ended.
- Two jobs of the same tenant, asset and type run one after the other. `CentralizedData` runs alone for its tenant and asset. A job that has to wait for another one does not hold a place and does not stop jobs of other assets. Among those that can run, the oldest is first.
- The queue belongs to `SyncRole`. start.rs calls `new` within the runtime, like that of `tuning`. Jobs run on threads for work, not on those of the network.
- `stop` takes no new reports (503), drops those that wait, and sets the flag for `run`. It does not close the semaphore, as `tuning` uses it too.
- A panic in a job frees its lock and its place, and the next job runs.

## The routes

- `route` has `POST /api/sync`. `rest` has `/api/sync` with another method, 405, and everything below `/api` and `/learning`: 400 without a tenant, then 404. If `storage` is in the same process, that role is asked first for everything below `/api` except `POST`; see the comment in start.rs.
- With `legacy` there is `GET /learning/asset_data`, which reads its files one after the other within the limits of a job, takes a place in `jobs` for it, and gives 500 if there is none before its time is over. `/configuration` is finished in settings.rs.
- The body of a report has at most 64 KiB. It is read with serde_json; names ignore case like the fields of files, and of a repeated name the last one counts, also if it is empty.
- `late` is the 500 of the route in the form of http.md. The time is the one of `new`.

## Tests in tests/sync.rs

With a storage in memory that writes down its calls, can fail at a chosen one, and can wait until the test lets it go on; and with a clock of the test. No pauses. These names are fixed:

- a_window_counts_once_for_many_instances: 6 reports, one job. The lock is there after 4:59 and gone after 5:00.
- an_error_frees_the_window_at_once; an_error_of_the_first_copy_keeps_the_lock.
- the_first_sync_takes_the_state_of_the_agent: the state is equal and the window does not count. the_first_sync_without_any_state_learns.
- a_state_without_version_starts_again_from_the_agent, and keeps its own if that of the agent is missing, damaged or cannot be read.
- one_damaged_file_stops_the_window: no file of the levels is written. a_repeat_adds_the_scanner_window_again after it.
- a_damaged_scanner_file_does_not_stop_the_window: the old scanners count, and their state stays.
- unreadable_decisions_do_not_stop_the_window: an error 500, a damaged file and a missing one.
- a_file_that_is_gone_is_skipped, and an error if all are gone; without a file in the list the levels are an error, and trust writes its state again.
- damaged_state_stays_and_scanner_state_starts_again.
- unreadable_waiting_data_stops_and_damaged_does_not; waiting_data_is_written_before_the_state, and the state is written also if the waiting data cannot be.
- gzip_in_gives_gzip_out, also if only the waiting data was gzip; a_gzip_state_does_not_count.
- central_data_learns_at_once_without_a_state; central_parts_have_a_written_order: with an error in the third part the first two are written and the lock is free; empty_central_data_moves_the_window_on: `last_window`, waiting data and all states are written; central_data_adds_an_empty_scanner_window.
- an_asset_with_special_characters_is_learned: `+`, `&`, `#`, a space and `%2F`; with `?`, `%zz` and a control character there is no call to the storage.
- a_lock_after_an_error_lasts_its_full_time: `clean-lock`, and `a/b` next to `a-b`.
- the_answer_comes_before_the_work: 200 while the storage still waits in its first call.
- an_unknown_type_is_200, with a line in the log and a lock; `ScannersDetector` too. broken_json_is_500_and_a_missing_field_400.
- two_windows_of_one_asset_run_one_after_the_other: 25 and then 50, and `CentralizedData` alone; jobs of another asset go on.
- a_full_queue_is_503_and_changes_no_file: 2 run, 256 wait, the next one is 503. After one has ended, the same report is learned. The same with 10,000 locks.
- a_limit_leaves_every_file_as_it_was: each of `text_bytes`, `unpacked_bytes`, `memory_bytes`, `files` and the time, also within one file.
- the_time_of_the_state_changes_with_each_window, also with the same content.
- a_stop_ends_between_two_files_and_never_half_written: a stop before each call of a job. Each file is the old or the new one, the lock is gone with the process, and the place in `jobs` is given back at the end.
- the_golden_sync_requests_are_equal: the 57 requests of `05-http` with the service `sync`, with the `PUT` requests 217 and 218 before them; `settings.rs` is there as in the program. Name the ones that belong to an entry, such as `settings-list`.
- a_warning_comes_at_half_of_a_limit, once a day.
- asset_data_gives_the_files_as_they_are: numbers, repeated names, `null`, a damaged file.

In oas-learnd-eval/tests/compare.rs: the_small_sequences_are_equal without `#[ignore]`.

## The recorded sequences and the script

.github/scripts/learnd/12-sync.sh:
1. unpacks `01-operations`, `02-mixed` and `03-faults`, runs `$BIN/oas-learnd-eval compare --steps S --oracle A --allow docs/learnd/differences.md` for each and for texts/07-learning and texts/09-names, and writes the reports to `$OUT`. Exit code 4 means that only consents are open, which is good. 3 is a difference that nothing explains. Look at the sequences of the entry `asset-path` first. Expected: 708 golden sequences, 0 unexplained. In texts/09-names, an asset with `?` has no rule in `compare`: the script expects exactly this one sequence as unexplained there, and tests/sync.rs checks what we do. If another rule or an entry is missing, give its exact text in the pull request.
2. runs `.github/scripts/service-test.sh` of github.com/benerages/openappsec-smartsync, commit 6630ec0a100fe8e4e7e4f52c5153686b76be5e6e (v1.1.38-5), unchanged. Fetch it as tools/learnd-oracle/build.sh does. It takes an image: build one for the test only, `FROM scratch` with `$BIN/oas-learnd`, `ENV OAS_LEARND_ROLES=sync` and `APPSEC_MODE=standalone`. It uses the released image of the storage, starts 14 cases, and wants a line at `info` and none at `debug`. All lines have to say `ok`. If that image has no version for aarch64, the script says so there and does only step 1.
Step 2 needs `Remote`. Merge phase-6 into your branch when task 11 is there. If it is not there when all else is done, leave step 2 out, open the pull request and say that it is missing.

## Limits

2 jobs, 256 waiting, 10,000 locks, 120 s for a job, 160 MiB of counted memory, 10,000 files, 64 KiB for a body.
Slowest inputs to look at: 10,000 files with one key each, one gzip file of 64 MiB with many small blocks, 100,000 keys, centralised data with four states. Measure the memory of a job in a test program of its own and compare it with `Budget::used`; the results of `Central::log` and `Central::trust` are not in the budget, see the pull request of task 7. No fuzz target.

Not part of this task: the client (11), the switches (21), several processes for one storage, comparing with the running Go service (17).

The pull request also says: the counts of `compare` (equal, order-dependent, per entry, unexplained), the 14 cases, the counted and the measured memory, and the open points above.
One commit: "Learn when an agent asks for it".
