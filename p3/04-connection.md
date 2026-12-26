Task 4: hand a ring over a Unix socket. Repository openappsec-rust, branch p3/04-connection.
Files: crates/oas-ipc/src/{handshake,descriptor}.rs; new crates/oas-ipc/tests/connection.rs.
Read: docs/behaviour/ring.md from "Connection" to the end; crates/oas-ipc/src/region.rs and ring.rs, which task 3 has finished; the module docs of handshake.rs.
Task 7 runs at the same time in another repository. Task 10 can run in this one, in another crate. ipc.yml and ci.yml stay as they are: they run your test already.

Interfaces, as in the code:
- `Hello { worker: u16, workers: u16, segments: u16, pid: u32, uid: u32, gid: u32 }` with `encode(&self) -> [u8; 24]` and `decode(&[u8; 24]) -> Result<Self, HandshakeError>`
- `Status::{Ready = 0, Version = 1, Busy = 2, Segments = 3}`
- `HandshakeError::{Io(io::ErrorKind), Magic, Version(u16), Segments(u16), Refused(Status), Status(u16), Descriptors(usize), Size { expected: u32, got: u32 }, Open(OpenError)}`
- `accept(&UnixStream, wait: Duration) -> Result<(Hello, Reader), HandshakeError>`
- `refuse(&UnixStream, Status) -> io::Result<()>`
- `connect(&Path, &Hello, wait: Duration) -> Result<(UnixStream, Writer), HandshakeError>`
descriptor.rs is private: send bytes with one descriptor, and receive bytes with all descriptors that come.

Step 1, tests/connection.rs. Sockets are in a new folder below `std::env::temp_dir()`, or a pair of streams. Tests that count descriptors run in a program with other threads: run them again as a child of the test program with only this test, or put all of this file behind one lock.
- both_sides_exchange_messages: `accept` and `connect` in two threads with N = 512, then 1000 messages of 1 to 65,532 bytes. The writer tries again after `Full`. `accept` returns the same `Hello` that was sent.
- the_bytes_of_hello_and_answer_are_fixed: `Hello { worker: 1, workers: 4, segments: 512, pid: 2, uid: 101, gid: 101 }` is
  `4F 41 53 4F 01 00 01 00 04 00 00 02 02 00 00 00 65 00 00 00 65 00 00 00`, in both directions. The answer of `accept` on a stream that the test reads itself is
  `4F 41 53 52 01 00 00 00 00 02 00 10 52 10 20 00`, with one descriptor. The answer of `refuse(Busy)` is
  `4F 41 53 52 01 00 02 00 00 00 00 00 00 00 00 00`, with none.
- an_unsealed_descriptor_is_refused: the other side is written in the test and sends a memfd of the right size without seals: `Open(NotSealed)`. A sealed one that is one byte too small: `Open(TooSmall { bytes })`.
- no_or_two_descriptors_are_refused_and_closed: `Descriptors(0)` and `Descriptors(2)`. After each, the number of entries in /proc/self/fd is the one from before. The same with status 2 and one descriptor: `Refused(Busy)`, and it is closed.
- a_wrong_magic_or_version_is_refused: for `accept`, `OASX` gives `Magic` and no answer; version 2 gives `Version(2)` and an answer with status 1. For `connect`, the same two errors, without a mapping.
- fewer_than_32_segments_are_refused: N = 31, 0, 2049 and 65,535 give `Segments(N)` at `accept` and status 3 to the other side; for 31, `connect` gives `Refused(Segments)`. 32 and 2048 work.
- a_slow_peer_ends_after_the_wait: 5 bytes and then nothing, `wait` = 200 ms: `Io(TimedOut)`, not before 200 ms. The same with one byte every 50 ms: the time is for all of it and not for each read. Both for `accept` and for `connect`. The upper limit in the test is 10 s.
- every_wrong_answer_has_its_error: status 4 gives `Status(4)`; another N than in `Hello` gives `Segments(N)`; segments of 1024 bytes give `Size { expected: 4096, got: 1024 }`; `size_of_memory` 2,101,331 gives `Size { expected: 2101330, got: 2101331 }`. If several things are wrong, the first row of the table counts.
- a_peer_that_closes_is_unexpected_eof: after 0 and after 5 bytes: `Io(UnexpectedEof)`, on both sides. The peer of `connect` reads the whole `Hello` before it closes, because Linux reports a reset otherwise.
- an_answer_can_come_in_pieces: the 16 bytes in pieces of 1 byte, with the descriptor at the first and at the last one.
- no_more_bytes_are_read_than_belong_to_the_handshake: bytes that follow directly after `Hello` and after the answer can still be read from the stream.
- refuse_never_waits: a stream whose buffer is full gives an error at once.
- the_stream_is_as_before: after `accept` and `connect`, also after an error, the stream blocks and has the time limits that it had.
Step 2: see them fail with `cargo test --locked --release -p oas-ipc --test connection`, then implement.
- Only `rustix::net`, `rustix::fs` and `std`, without `unsafe`. The features of rustix in Cargo.toml are enough. `poll` is not among them: set the time that is left as a time limit of the socket before each call. Both `WouldBlock` and `TimedOut` of the system become `Io(TimedOut)`. A call that was interrupted by a signal goes on with the time that is left.
- `connect` of `std` has no time limit. A socket of `rustix::net::socket_with` with a limit for sending has one on Linux, also for `connect`.
- The checks and their order are the two tables in "Checks and errors". After status 1 or 3 was sent, or could not be sent, the error is still `Version` or `Segments`.
- The answer goes out with one `sendmsg`, with `NOSIGNAL`. The side of `accept` closes its own descriptor right after it.
- `connect` receives with `CMSG_CLOEXEC` and collects the descriptors of each `recvmsg` until it has 16 bytes. Use an `OwnedFd` for each, so that they close by themselves. A place for 4 of them is enough: any other number than 1 is an error, and so is `CTRUNC`.
- N of `Hello` in `connect` that has no `Geometry` is `Segments(N)` before anything is sent.
- No byte of the handshake is written into a log.
Step 3: the same test on amd64 and arm64. The checks of the pull request do this. `cargo deny --locked check` is clean.

Needed by: task 6 uses `accept` for the module in C, task 11 `accept` and `refuse` with a thread per connection, and `connect` in its tests.
Not part of the task: who may connect (`SO_PEERCRED`), the path of the socket, waking up, the loop that reads the ring. There is no fuzz target.
One commit: "Hand the ring over a socket".
The pull request says: which system calls each function makes, in their order; how the time limits are kept; the longest time of a test.
