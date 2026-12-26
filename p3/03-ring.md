Task 3: write and read the ring in shared memory. Repository openappsec-rust, branch p3/03-ring.
Files: crates/oas-ipc/src/{region,ring,loom_tests}.rs; new crates/oas-ipc/tests/{ring,hostile}.rs; fuzz/fuzz_targets/ring.rs; new .github/workflows/ipc.yml; .github/workflows/ci.yml, only as said in step 7.
Read: docs/behaviour/ring.md, all of it up to "Connection", and there "The memory"; crates/oas-ipc/src/layout.rs, which is finished; crates/oas-ipc/tests/interfaces.rs.
Tasks 5 and 9 run at the same time. Task 9 works in crates/oas-agent, task 5 in another repository. Task 4 (handshake.rs, descriptor.rs) starts after you. Leave these files as they are.

Interfaces, as in the code:
- `trait Memory { load(&self, at, Ordering) -> Option<u16>; store(&self, at, u16, Ordering) -> Option<()>; copy_out(&self, at, &mut [u8]) -> Option<()>; copy_in(&self, at, &[u8]) -> Option<()> }`, also for `Arc<M>`
- `Region::{create(Geometry) -> io::Result<(Self, OwnedFd)>, open(BorrowedFd, Geometry, Seals) -> Result<Self, OpenError>, heap(Geometry) -> Self}`; `Seals::{Required, Unchecked}`; `OpenError::{Io(io::ErrorKind), NotSealed, TooSmall { bytes: u64 }}`
- `Buffer::new()`; `Reader::{new(memory, geometry), read(&mut self, &mut Buffer) -> Result<Option<&[u8]>, Corrupt>}`; `Corrupt::{WritePosition(u16), Length { at, value }, Skip { at }, Bounds}`
- `Writer::{new(memory, geometry), memory(&self) -> &M, write(&mut self, &[&[u8]]) -> Result<(), WriteError>}`; `WriteError::{Empty, TooLarge, Full, ReadPosition(u16), Bounds}`
Tests take offsets from the text, because those in layout.rs are private: `write_pos` at 76, `read_pos` at 78, the value of segment i at 82 + 2 * i, its data at 4178 + 4096 * i. Both sides share one `Arc<Region>`. To break a ring on purpose, use `Memory::store` on it.

Step 1, tests/ring.rs. "n segments" means a message of n * 4096 bytes, at most 65,532.
- what_is_written_is_read: lengths 1, 4095, 4096, 4097 and 65,532 for N = 2, 3, 17, 32 and 512, each if it has at most N / 2 segments. The bytes are equal, and the next read gives `None`.
- fragments_are_joined: `["ab", "", "c"]` gives `abc`. Also fragments whose borders are not at multiples of 8 or 4096.
- an_empty_message_and_one_of_65533_bytes_are_refused: `Empty` for no fragment and for empty ones, `TooLarge` for 65,533 bytes. 65,532 bytes are written. A refused message changes no byte of the ring.
- a_message_never_wraps: the first table of "Examples" for N = 4, step by step, with positions and values. After writing 8000 bytes, `write_pos` is 2 and the values are 1F40 FFFD FFFE FFFD.
- a_message_can_end_at_the_last_segment: the second table. `write_pos` is 0 afterwards. With `read_pos` 0 the same message is `Full`.
- a_full_ring_refuses_and_keeps_everything: `Full`, no byte is changed, and then all messages can be read.
- one_segment_always_stays_free: for N = 2 to 9, N - 1 messages of 1 byte fit into a new ring and the next one is `Full`.
- a_body_of_1_mib_in_pieces_of_16_kib_fits: N = 512, 64 messages of 16,392 bytes without reading. They use 320 segments: `write_pos` is 320.
- random_traffic_arrives_in_order: 100,000 messages in all, with a fixed seed and an own small generator, for N = 2 to 40, at most N / 2 segments per message, writing and reading in random order. The first bytes of each message are its number. Compare with a `VecDeque`.
- an_empty_ring_takes_every_message_from_32_segments_on: N = 32, 33 and 512, both positions at every place, every length of 1 to 16 segments.
- a_small_empty_ring_can_refuse: the table in "What fits" for N = 3: with both positions at 2, 5000 bytes are `Full`, also at the second attempt.
With `#[cfg(not(miri))]`, because they need real shared memory:
- a_new_ring_has_the_header_of_the_format: read through the descriptor, as a `File`: the name `observer` and NUL up to 64, the bytes from 64 to 89 as in the text, 2,101,330 at 72, 512 at 80, all 512 values 0xFFFE. The file has 2,101,331 bytes.
- the_size_cannot_be_changed: `ftruncate` to one byte less and one byte more gives EPERM, and so does another seal.
- a_descriptor_without_seals_is_refused: a memfd of the right size without seals, and with each two of the three, gives `NotSealed`. `Seals::Unchecked` accepts it.
- a_file_that_is_too_small_is_refused: a sealed file with one byte less than `Geometry::bytes()` gives `TooSmall { bytes }` with its size. Exactly `bytes()` is enough.
- closed_descriptors_keep_the_mapping: `create` on one side, `open` on the other, close all descriptors, exchange 100 messages.

Step 2, tests/hostile.rs. N = 4, unless something else is said. After each error of the reader and the writer, no byte of the ring is changed, and a second call gives the same error.
- a_write_position_outside_is_corrupt: 4, 5 and 65,535 give `WritePosition` with the number.
- a_length_of_0_or_above_65532_is_corrupt: `r` = 0, `write_pos` = 1, value 0, 0xFFFD, 0xFFFE and 0xFFFF: `Length { at: 0, value }`.
- a_length_beyond_the_write_position_is_corrupt: `r` = 0, `write_pos` = 1, value 5000: `Length { at: 0, value: 5000 }`.
- a_length_beyond_the_end_is_corrupt: `r` = 3, `write_pos` = 1, value 5000 at 3: `Length { at: 3, value: 5000 }`.
- a_skip_that_does_not_reach_the_end_is_corrupt: the three last rows of the table in "Examples": `Skip { at: 2 }`, `Skip { at: 2 }`, `Length { at: 0, value: 0xFFFD }`.
- a_read_position_outside_stops_the_writer: 4, 5 and 65,535 give `ReadPosition`.
- each_value_is_loaded_once: a `Memory` in the test counts the loads of each offset. In one `read`, `write_pos` is loaded once, and each value at most once, also after segments that were left out. `read_pos`, the header and the values of the further segments are not loaded. In one `write`, `read_pos` is loaded once and nothing else.
- a_length_that_changes_after_the_check_has_no_effect: the `Memory` gives 10 at the first load of a value and 65,532 at each later one, and the same for `write_pos` with a valid and an invalid position. The message has 10 bytes.
- nothing_outside_is_touched: a `Memory` that fails the test for each access that is not inside of `bytes()`, for a `load` or `store` at an odd offset, and for a store to a place that belongs to the other side. The writer stores only data, values and `write_pos`; the reader only values and `read_pos`. Play random traffic and the broken rings above.
- a_memory_that_is_too_small_is_bounds: a ring made for N = 4, used with N = 8, gives `Bounds` for both sides as soon as they need what is not there.
Step 3: see them fail with `cargo test --locked --release -p oas-ipc`, then implement.
- region.rs: all access goes through atomics. `AtomicU16` for positions and values. For data, `AtomicU8` up to the next multiple of 8 and from the last one on, `AtomicU64` between them, always `Relaxed`. The data of a segment begins 2 bytes after a multiple of 8. Each method checks bounds and alignment before it makes a pointer. There is never a reference to the memory as `&[u8]` or `&mut [u8]`.
- Each `unsafe` block has one operation and a `SAFETY` comment that says why its condition holds. `unsafe impl Send` and `Sync` too. Aim at no more than 250 lines.
- `heap` has memory of this process that is aligned to 8 bytes, with the same header as `create`. `Drop` gives back what the region has: `munmap` or the memory of the process. Pointers keep their provenance, so that Miri has no warnings.
- `create` follows the six steps of "The memory": `memfd_create` with `CLOEXEC | ALLOW_SEALING`, `ftruncate` to `bytes() + 1`, `fallocate` with mode 0 for all of it, map, write the header, seal with SHRINK, GROW and SEAL. If a step fails, nothing stays open or mapped. Ask rustix for the size of a page. `open` maps `bytes()` bytes and does not keep the descriptor.
- ring.rs: the order of the steps is the one of the text. Arithmetic on positions has more than 16 bits. `Reader` and `Writer` have their own position and never load it.

Step 4, Miri: `cargo +nightly-2026-12-23 miri test -p oas-ipc --test ring --test hostile`, and the same with `--target aarch64-unknown-linux-gnu`. Expected: no report. With `cfg!(miri)`, random_traffic_arrives_in_order has 200 messages. The other tests can take fewer places and lengths there, but every N and every function stays. Both runs together take less than 20 minutes on GitHub.

Step 5, loom: src/loom_tests.rs is only built with `--cfg loom`. Its helpers need an `allow` for the lints at the top. It has a `Memory` of its own without `unsafe`:
- For each position, each value and each segment of data there is one `loom::sync::atomic::AtomicU16`. Orders of positions and values are those of the call. Data is always `Relaxed`.
- Every message consists only of bytes with its number, 1, 2 and so on. A segment of data keeps only this number: `copy_in` stores it for each segment that the bytes touch, `copy_out` fills the bytes of each segment with it. An old number then shows that an order is missing.
- For each segment there is a second `AtomicU16`, `seen`, always `Relaxed`. `copy_out` stores the number there that it has read. `copy_in` first checks that `seen` has the number that the writer stored in this segment before, 0 in a new ring. So a segment that is written again too early fails the test. Data alone may not show it, because loom does not let a load see a store that runs later.
Tests, each inside of `loom::model`, one thread per side, `loom::thread::yield_now` after `None` and `Full`:
- a_message_is_seen_whole: N = 3, messages of 2 segments and 1 segment.
- a_segment_is_reused_only_after_it_was_read: N = 3, messages of 2, 1 and 1 segments. The third one is in segment 0 again.
- a_full_ring_becomes_free: N = 2, two messages of 1 segment.
- relaxed_write_pos_is_found and relaxed_read_pos_is_found, both with `#[should_panic]`: the first and the second test again, with a `Memory` that makes the loads and stores of `write_pos` or of `read_pos` `Relaxed`. Show in the pull request the text with which each of them fails, so that it is the check of the order that fails and nothing else.
Run: `RUSTFLAGS="--cfg loom" cargo test --locked -p oas-ipc --release --lib`. If a model needs more than 5 minutes, set a bound for preemptions, not below 3, and say so. `cargo clippy --locked -p oas-ipc --all-targets -- -D warnings` with the same RUSTFLAGS is clean too. loom sees only the writer in Rust; the writer in C has its own tests.

Step 6, fuzz target `ring`, 900 seconds. The first byte chooses N from 2 to 32 and one of two parts:
- any two positions and any values, with random data, then read until `None` or an error. At most N messages come out, and each has 1 to 65,532 bytes.
- any sequence of writing and reading against a `VecDeque`. The model decides with the rule of the text, written a second time in the target, whether a message is `Full`. All messages are equal and in order.
Remove the stub marks.
Step 7: ipc.yml is a `workflow_call` with three jobs: `miri` (ubuntu-24.04, both targets of step 4), `loom` (ubuntu-24.04, the test and the clippy of step 5) and `test` (on ubuntu-24.04 and on ubuntu-24.04-arm; it runs `cargo test --locked --release -p oas-ipc`). Take the steps for the toolchain, the fixed actions and `permissions` from ci.yml and fuzz.yml. In ci.yml, add a job `ipc` that uses it, and its name to `needs` of the job `ci`. Change nothing else there.

Needed by: task 4 uses `Region::{create, open}`, `Reader::new` and `Writer::new`. Task 6 compares this ring with the C code, byte by byte.
Not part of the task: sockets, the handshake, reports about a ring, a benchmark, the C code.
One commit: "Read and write the ring in shared memory".
The pull request says: the number of lines and of `unsafe` blocks in region.rs; what Miri ran and what it leaves out; the number of runs that loom made for each model; the fuzz runs; the time to write and read a message of 100 bytes and one of 16,392 bytes on your machine, measured once in release and not checked by a test.
