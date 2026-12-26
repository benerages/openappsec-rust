Task 10: the storage. Files in a directory, lists, expiry. Branch p6/10-storage.

Files: crates/oas-learnd/src/storage/{mod,path,local,expiry}.rs; new crates/oas-learnd/tests/storage.rs; fuzz-learnd/fuzz_targets/path.rs; new .github/scripts/learnd/10-storage.sh; docs/learnd/behaviour/storage.md if a sentence is wrong.
Do not change storage/{routes,remote}.rs (task 11). Tasks 3, 4, 5, 8 and 13 run at the same time. `log::write` is a stub until task 8 is merged; call it all the same.

Texts: docs/learnd/behaviour/storage.md, all of it; http.md, the table "How an asset id gets into the path" and the asset table of the paths; differences.md, the entries asset-path, late-put, limits and utc-time. The recorded facts about the storage are in tools/learnd-oracle/services.py, functions `storage` and `restart`. They are a good source of examples.

## Interfaces, as in the code

- `Storage::{open, put, list}`, `StoreError`, `Entry` in mod.rs. All calls block. The trait stays as it is.
- `StorePath::{new, from_agent, is_temporary, as_bytes}`.
- `Local::new(root: &Path, life: Duration) -> io::Result<Self>`, `Local::file(&self, &StorePath) -> Result<(File, u64), StoreError>`, and `Local` implements `Storage`.

New: `pub fn decode(raw: &[u8]) -> Option<Vec<u8>>` in path.rs, which decodes percent escapes exactly once and gives `None` for a broken one. `+` stays. Tasks 11 and 15 use it.

`StorePath`:
- `new` gets a decoded path. The root (`""`, `.`, `/`) is a valid path with no bytes: reading and writing it is an error, not "not found". `None` is for paths that leave the root, for `.unfinished` and all below it, for more than 4 KiB, and for more than 32 names. Exactly the limit is allowed. The 4 KiB are the length that `new` gets, the 32 names are counted after cleaning. The system has a limit of its own for a path together with the root: a valid path that is too long for it is an `Io` error.
- A path that ends in `/` keeps this in a private field. `as_bytes` is the cleaned path without it. Two paths are the same file if `as_bytes` is equal.
- `is_temporary` looks at the text that `new` got, before cleaning, since this is what the service in Go does for an upload. After a start the question is asked again with `/` and the cleaned path. Keep the answer in a private field.
- `from_agent` gets a whole path below `/api/`, such as `T/A/Indicators/Confidence/remote/confidence.data`, with the asset as the agent writes it. It decodes once and then does the same as `new`. `+`, `&`, `#` and a space stay. `None` also for `?`, a broken escape and control characters, before or after decoding.

`list` gets decoded bytes. An invalid prefix is `Err(Io(InvalidInput))`. More than 100,000 entries are `Err(Limit)`; exactly 100,000 are allowed. The names of one directory are filtered by the prefix before they are counted.

`open` and `file` of a directory are an error; opening one works in Rust, so ask for its kind. A name in the middle that is a file, a name of 300 bytes and one with a NUL byte are `Io` errors, not `NotFound`. The length in `file` comes from the opened file.

`put`: the steps of "Writing". `write` gets the unfinished file through a buffer. Its error ends the upload, removes the unfinished file and comes back as `Io` of its kind. Modes are 0644 for files and 0750 for directories. The random name comes from `uuid`. With `/` at the end, the directories are created before the error, as the text says.

`Local::new` makes the root absolute, creates it with 0755 if it is missing, creates `.unfinished`, and writes and removes one file there. If this fails, so does the start.

## Expiry

- One queue for all times and one thread, which `Local::new` starts and which ends when the `Local` is dropped. No task per file. A path is in the queue once, however often it is written.
- The logic is apart from the thread: it gets the time as an argument and says what to check and when to wake up next. Tests set the time of files with `File::set_modified` and never wait.
- Waiting uses a clock that nobody can set (`Instant`), the age of a file uses `SystemTime`.
- The modification time is read again under the lock right before a removal. The lock covers the rename with its directories, and removals. It is not held while a body is written or synced.
- After a start, the walk through the directory runs on the thread, not in `new`. Uploads work during it. A file that is written during it gets its own time.
- Walks use a list on the heap, no recursion.

## Tests in tests/storage.rs

These names are fixed:
- names_are_cleaned_and_stay_below_the_root: the tables of "Paths"; `..`, `//`, `/a/../../x`, `.unfinished/x`, `./.unfinished`, `a/../.unfinished/x`; 4096 bytes and 32 names are allowed, one more is not.
- the_order_is_the_order_of_go: `a/x` before `a.b`; bytes, not language: `B`, `a`, `ä`.
- a_prefix_is_literal_and_ends_in_a_name: the table of "Listing"; `T/A/remote` also finds `T/A/remote2/x`; `*` and `[` are ordinary bytes.
- a_missing_directory_is_an_empty_list: also a file where the directory should be, and only directories.
- readers_see_the_old_or_the_new_file: 1000 replacements with two contents of different length, 4 readers.
- a_full_disk_keeps_the_old_file: `#[ignore]`, on a file system of 256 KiB. A file of 100 KiB, then an upload of 400 KiB to the same path: an error, the old file, an empty `.unfinished`, one entry in the list; a smaller upload then works.
- what_expires_is_decided_by_parts_of_the_path: the tables of "Permanent and temporary files", also `remote/x` and `T/A/remote/../x` when written and after a start.
- waiting_data_lives_28_hours: `T/A/window_1_2/msrv/carry-on.data`; with a life of 30 h it is 30 h; `carry-on.data` without `/msrv/` has the ordinary life.
- writing_again_starts_the_time_again: 10:00 and 13:00 give 17:00.
- a_file_from_the_future_waits_one_life: 1 h ahead with 4 h: removed after 5 h. 10 h ahead: after 4 h. If its time changes to another one in the future, the 4 h begin again.
- old_files_wait_one_life_after_a_start: the table at the end of "Expiry", also `carry-on.data` and files in `.unfinished`.
- empty_directories_go_but_not_the_root: nor `.unfinished` and `lost+found` directly below it; `T/lost+found` goes.
- ten_thousand_files_need_one_timer: count the entries of the queue and the times it wakes up; 10,000 writes of one path are one entry.
- permanent_files_are_synced: the order is write, mode, sync, rename; temporary files have no sync. Use a small private layer over the file calls that notes them.
- a_name_with_nul_or_300_bytes_is_an_error.

More: one_decoding_gives_the_file_of_the_agent (`from_agent`: `a%2Fb` is `a/b`, `a%252Fb` is `a%2Fb`, `a+b`, `a&b`, `a#b` and `a b` stay; `a?b`, `a%zz`, `a%`, `a%0Ab` and a line feed are `None`), an_upload_that_ends_early_changes_nothing (the error of `write` after half of the bytes), a_list_over_its_limit_is_an_error.

The 14 tests of the service in Go, if they are not in one of the above. Name in the pull request which test covers which: TestPaths, TestListNames, TestCarryOnIsKeptLonger, TestStart, TestExpiry, TestReadersGetWholeFiles, TestFileFromTheFutureExpires, TestEmptyDirectoriesAreRemoved, TestUnreadableDirectoryIsNoEmptyList, TestStartInAnyDirectory, TestDirectoriesOfTheRootStay, TestUnfinishedFilesAreNeverListed, TestRootIsWrittenInAnyWay, TestTimeOfAFileFromTheFutureIsNotChanged. The files are internal/pkg/filesdb/filesystem/{fileSystemDB,storage}_test.go. The one about unreadable directories needs a user that is not root: if the test can still read a directory with the mode 000, it says so and ends.

## Script

.github/scripts/learnd/10-storage.sh mounts a tmpfs of 256 KiB (`sudo mount -t tmpfs -o size=256k,mode=1777`), gives its place to the test in a variable, runs the tests of storage.rs with `--include-ignored` as the ordinary user, and unmounts. Without the variable the ignored test fails with a clear message. It runs on both architectures.

## Limits and fuzzing

4 KiB and 32 names for a path, 100,000 entries for a list. The size of an upload is a limit of the route (task 11), not of `put`.
Slowest inputs to look at: a path of 4 KiB of `a/../`, a directory with 100,000 files of which one matches, a deep tree that is older than the program.
Fuzz `path`: the result of `new` and `from_agent` has no empty, `.` or `..` name, does not begin with `/`, is not below `.unfinished`, and is the same after a second cleaning.

Not part of this task: HTTP, the XML of a list, the header for the tenant (11), checks of the free space.

The pull request also says: the time for a list of 100,000 files, the memory of the queue for 10,000 files, and which file system calls an upload makes.
One commit: "Keep the files of the agents".
