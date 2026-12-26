# The ring

A ring carries messages in one direction, from one writer to one reader, through shared memory. Here the nginx module writes and `oas-agent` reads. Each connection has a ring of its own. The code is in `crates/oas-ipc`. The layout is that of `shared_ring_queue.h` and `shared_ring_queue.c` in `core/shmem_ipc_2` of the [attachment](https://github.com/benerages/openappsec-attachment), with segments of 4096 bytes. How both sides get the memory is new, see "Connection" below.

The writer never waits. A message that has no place now is refused, and the writer counts it.

All numbers are little endian. `N` is the number of segments, 512 by default. All arithmetic on positions is done with more than 16 bits.

## Layout

| Offset | Bytes | Field |
|---|---|---|
| 0 | 64 | name, here `observer`, filled with NUL |
| 64 | 4 | `owner_fd`, here -1 |
| 68 | 4 | `user_fd`, here -1 |
| 72 | 4 | `size_of_memory` = 82 + (N + 1) * 4096 |
| 76 | 2 | `write_pos`. Only the writer stores it |
| 78 | 2 | `read_pos`. Only the reader stores it |
| 80 | 2 | `num_of_data_segments` = N |
| 82 + 2 * i | 2 | value of segment i, for i from 0 to N - 1. This table has 4096 bytes; the rest is 0 and not used |
| 4178 + 4096 * i | 4096 | data of segment i |

The file has one byte more than `size_of_memory`, and nobody uses that byte. Only `size_of_memory` bytes have to be mapped.

| N | `size_of_memory` | its 4 bytes | last value at | last segment at | always fits |
|---|---|---|---|---|---|
| 2 | 12,370 | `52 30 00 00` | 84 | 8,274 | 4,096 |
| 32 | 135,250 | `52 10 02 00` | 144 | 131,154 | 65,532 |
| 512 | 2,101,330 | `52 10 20 00` | 1,104 | 2,097,234 | 65,532 |
| 2048 | 8,392,786 | `52 10 80 00` | 4,176 | 8,388,690 | 65,532 |

The format allows N from 2 to 2048, a connection 32 to 2048. The offsets of the positions and of the table are even. The data of a segment begins at an offset that is 2 more than a multiple of 8.

A new ring has the name, -1 twice, `size_of_memory`, both positions 0, N, and `0xFFFE` as the value of every segment. For N = 512 the bytes from 64 to 89 are:

```text
64  FF FF FF FF   FF FF FF FF   52 10 20 00   00 00   00 00   00 02
82  FE FF   FE FF   FE FF   FE FF
```

Each side keeps N from the handshake and its own position in its own memory, and never reads them back from the ring. So the only things that a side reads are the position of the other one and, for the reader, values and data. Name, descriptors, `size_of_memory` and N in the ring are written once and are only there for the format.

## Values of segments

| Value | Meaning |
|---|---|
| 1 to 65,532 (`0x0001` to `0xFFFC`) | a message begins here and has so many bytes |
| `0xFFFD` | a further segment of a message, or a segment left out at the end of the ring |
| `0xFFFE` | empty |
| 0, `0xFFFF` | never written |

A message with `L` bytes takes `n = (L + 4095) div 4096` segments, 1 to 16. It always lies in one piece: it never goes on at segment 0. Its bytes stand in the data of its segments without a gap, because the segments follow each other. What is behind its end in the last segment has no meaning.

The segments from `read_pos` up to before `write_pos`, going on at 0 after N - 1, are in use. `read_pos = write_pos` means that the ring is empty. So at least one segment always stays free. The value of a segment that is not in use has no meaning.

## Writing

The writer gets fragments and writes them as one message. `w` is its own position. It checks in this order:

1. `L` is the sum of the lengths, computed with at least 32 bits. 0 is `Empty`, more than 65,532 is `TooLarge`.
2. Load `read_pos` once, with acquire: `r`. If `r >= N`: `ReadPosition(r)`.
3. Find the first segment `at` with the first row that fits, else `Full`.

| Case | `at` |
|---|---|
| `w < r` and `n < r - w` | `w` |
| `w >= r` and `n < N - w` | `w` |
| `w >= r` and `n = N - w` and `r > 0` | `w` |
| `w >= r` and `n < r` | 0, and the segments from `w` to N - 1 are left out |

4. Copy the data to the segment `at` and the following ones.
5. Store `L` as the value of `at`, then `0xFFFD` for the other `n - 1` segments.
6. If segments are left out, store `0xFFFD` for each from `w` to N - 1.
7. The new `w` is `at + n`, and 0 instead of N. Store it as `write_pos`, with release.

Steps 4 to 6 can use relaxed stores, because the release in step 7 comes after all of them. Up to step 3 nothing is stored, so a refused message changes nothing. A writer that stops between 4 and 7 has written nothing that the reader looks at, and the next message is written from the same `w`.

The third row needs `r > 0`: the new `write_pos` is 0, and with `r = 0` a full ring would look empty.

## Reading

`r` is the own position of the reader. Every value is loaded once into a variable, then checked, then used.

1. Load `write_pos` once, with acquire: `w`. If `w >= N`: `WritePosition(w)`. If `w = r`: there is no message.
2. Load the value of `r`. If it is `0xFFFD` and `w < r`, segments are left out. Then:
   - If `w = 0`: `Skip { at: r }`, because no message can follow.
   - Load the values from `r + 1` to N - 1. If one is not `0xFFFD`: `Skip { at: r }`.
   - Go on at segment 0: `at = 0`, and load its value.

   Otherwise `at = r`.
3. The value `v` of `at` must be a length from 1 to 65,532. The message must fit: `n <= w - at` if `w > at`, else `n <= N - at`. If not: `Length { at, value: v }`. This is also the error for `0xFFFD` in any other place than the one of step 2.
4. Copy the `v` bytes to a buffer of the reader.
5. Store `0xFFFE` for the segments that were left out and for the `n` segments of the message.
6. The new `r` is `at + n`, and 0 instead of N. Store it as `read_pos`, with release.

The message is what is in the buffer. Nobody looks at the shared memory for it again, and there is never a reference to shared memory as a slice. The values of the other segments of a message are not checked, because nothing depends on them.

Only one `read_pos` is stored for each message, also if segments were left out before it. After an error nothing was stored, and the connection has to be closed. `Bounds` is the error if the memory is too small for N; it cannot happen with a ring that `Region` made or opened.

If the ring is not written to in the meantime, a reader finds at most N messages.

### Order of the memory accesses

| Access | Order |
|---|---|
| own store of a position | release |
| load of the position of the other side | acquire |
| values and data | relaxed |

Positions and values are accessed as whole 16-bit numbers. Data can be copied in parts of any size. On the side of Rust these are atomic accesses too, because the other process can write at the same time.

## Examples

`L` is the length of the message. The values are those after the step, in hexadecimal.

N = 4, with a message that finds no place at the end:

| Step | Result | `write_pos` | `read_pos` | Values |
|---|---|---|---|---|
| new | | 0 | 0 | `FFFE FFFE FFFE FFFE` |
| write 5000 | at 0 | 2 | 0 | `1388 FFFD FFFE FFFE` |
| read | 5000 bytes | 2 | 2 | `FFFE FFFE FFFE FFFE` |
| write 10 | at 2 | 3 | 2 | `FFFE FFFE 000A FFFE` |
| read | 10 bytes | 3 | 3 | `FFFE FFFE FFFE FFFE` |
| write 8000 | at 0, segment 3 is left out | 2 | 3 | `1F40 FFFD FFFE FFFD` |
| write 1 | `Full` | 2 | 3 | `1F40 FFFD FFFE FFFD` |
| read | 8000 bytes | 2 | 2 | `FFFE FFFE FFFE FFFE` |
| read | none | 2 | 2 | `FFFE FFFE FFFE FFFE` |

N = 4, with a message that ends with the last segment:

| Step | Result | `write_pos` | `read_pos` | Values |
|---|---|---|---|---|
| new, then write 5000 | at 0 | 2 | 0 | `1388 FFFD FFFE FFFE` |
| write 5000 | `Full`, because `read_pos` is 0 | 2 | 0 | `1388 FFFD FFFE FFFE` |
| read | 5000 bytes | 2 | 2 | `FFFE FFFE FFFE FFFE` |
| write 5000 | at 2 | 0 | 2 | `FFFE FFFE 1388 FFFD` |
| write 1 | at 0 | 1 | 2 | `0001 FFFE 1388 FFFD` |
| write 1 | `Full` | 1 | 2 | `0001 FFFE 1388 FFFD` |

What the reader says about rings that break the format, for N = 4:

| `r` | `write_pos` | Values | Result |
|---|---|---|---|
| 0 | 4 | any | `WritePosition(4)` |
| 0 | 1 | `0000 …` | `Length { at: 0, value: 0 }` |
| 0 | 1 | `FFFD …` | `Length { at: 0, value: 0xFFFD }` |
| 0 | 1 | `1388 …` | `Length { at: 0, value: 5000 }`: 2 segments, but only 1 is written |
| 3 | 1 | `… 1388` | `Length { at: 3, value: 5000 }`: goes over the end |
| 2 | 1 | `0001 FFFE FFFD FFFE` | `Skip { at: 2 }` |
| 2 | 0 | `0001 FFFE FFFD FFFD` | `Skip { at: 2 }` |
| 2 | 1 | `FFFD FFFE FFFD FFFD` | `Length { at: 0, value: 0xFFFD }` |

## What fits

Because a message lies in one piece, an empty ring can refuse one, and it does so on every attempt. N = 3, after two messages of 1 byte were written and read:

| Step | Result | `write_pos` | `read_pos` | Values |
|---|---|---|---|---|
| | | 2 | 2 | `FFFE FFFE FFFE` |
| write 5000 | `Full`: 1 segment up to the end, and at 0 only 1 before `read_pos` | 2 | 2 | `FFFE FFFE FFFE` |
| write 5000 | `Full` | 2 | 2 | `FFFE FFFE FFFE` |
| write 1 | at 2 | 0 | 2 | `FFFE FFFE 0001` |
| read | 1 byte | 0 | 0 | `FFFE FFFE FFFE` |
| write 5000 | at 0 | 2 | 0 | `1388 FFFD FFFE` |

An empty ring takes a message of `n` segments at every position if and only if `N >= 2 * n`. The longest message has 16 segments, so 32 segments are enough for all, and `accept` asks for them. Tests with fewer segments write at most N / 2 segments per message. `Geometry::always_fits` gives this in bytes: `min((N div 2) * 4096, 65,532)`.

A body of 1 MiB in pieces of 16 KiB makes 64 messages with 16,392 bytes. Each takes 5 segments, together 320 of 512.

# Connection

The reader makes the memory and hands it over through a Unix stream socket. The memory has no name in the file system.

1. The module connects and sends `Hello`, 24 bytes.
2. `oas-agent` makes the ring and answers with 16 bytes. If the status is 0, exactly one descriptor comes with them (`SCM_RIGHTS`).
3. The module maps the ring and closes the descriptor. From then on it writes messages.
4. The module can send bytes at any time to wake the reader up. Nothing comes back any more.
5. Either side ends the connection by closing the socket. The reader first reads what is still in the ring.

There is no way to use a ring again: every connection gets a new one.

## Hello

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | `OASO` |
| 4 | 2 | version, 1 |
| 6 | 2 | number of the worker, from 0 |
| 8 | 2 | how many workers there are |
| 10 | 2 | N. The module sends 512; 32 to 2048 are allowed |
| 12 | 4 | process id |
| 16 | 4 | user id |
| 20 | 4 | group id |

`Hello { worker: 1, workers: 4, segments: 512, pid: 2, uid: 101, gid: 101 }`:

```text
4F 41 53 4F  01 00  01 00  04 00  00 02  02 00 00 00  65 00 00 00  65 00 00 00
```

The ids are only for reports. Who may connect is decided with the ids that the kernel gives.

## Answer

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | `OASR` |
| 4 | 2 | version, 1 |
| 6 | 2 | status |
| 8 | 2 | N |
| 10 | 2 | 4096 |
| 12 | 4 | `size_of_memory` |

| Status | Meaning |
|---|---|
| 0 | ready, with the descriptor |
| 1 | the version is not known |
| 2 | too many connections |
| 3 | N is not allowed |

With any other status than 0 there is no descriptor, and the bytes from 8 on are 0. N = 512, ready; and refused with status 2:

```text
4F 41 53 52  01 00  00 00  00 02  00 10  52 10 20 00
4F 41 53 52  01 00  02 00  00 00  00 00  00 00 00 00
```

The answer goes out with one `sendmsg`. The receiver takes descriptors with every `recvmsg` until it has 16 bytes, and it takes them so that they close on `exec`. It closes all of them unless there is exactly one.

## The memory

`Region::create` makes it in this order:

1. `memfd_create` with `MFD_CLOEXEC | MFD_ALLOW_SEALING`. No huge pages.
2. `ftruncate` to `size_of_memory + 1`. For N = 512 these are 2,101,331 bytes.
3. `fallocate` with mode 0 for all of it. If there is not enough memory, this is where it fails.
4. Map it, shared, for reading and writing. The size of a page is asked for and not assumed.
5. Write the header and the values of a new ring.
6. Seal it with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`. From then on nobody can change its size or its seals. Writing stays possible.

`Region::open` checks all three seals (`NotSealed`), then the size of the file, which must be at least `size_of_memory` (`TooSmall { bytes }` with the size of the file), and maps `size_of_memory` bytes. N comes from the handshake. `Seals::Unchecked` leaves out the first check, for tests against a file.

The mapping stays valid when all descriptors are closed.

## Checks and errors

`accept`, on the side of `oas-agent`:

| Step | Condition | Answer | Error |
|---|---|---|---|
| 1 | 24 bytes came in time | none | `Io(TimedOut)`, or `Io(UnexpectedEof)` if the other side closed the socket |
| 2 | `OASO` | none | `Magic` |
| 3 | version 1 | status 1 | `Version(v)` |
| 4 | N from 32 to 2048 | status 3 | `Segments(N)` |
| 5 | the memory was made | none | `Io` |
| 6 | the answer was sent in time | | `Io` |

`refuse` sends an answer with a status other than 0 and does not wait. It does not need `Hello` first.

`connect`, for tests and for `oas-eval feed`:

| Step | Condition | Error |
|---|---|---|
| 1 | connected, `Hello` sent, 16 bytes came in time | `Io` |
| 2 | `OASR` | `Magic` |
| 3 | version 1 | `Version(v)` |
| 4 | the status is known | `Status(s)` |
| 5 | status 0 | `Refused(status)` |
| 6 | exactly one descriptor | `Descriptors(count)` |
| 7 | N as in `Hello` | `Segments(N)` |
| 8 | segments of 4096 bytes | `Size { expected: 4096, got }` |
| 9 | `size_of_memory` fits to N | `Size { expected, got }` |
| 10 | the ring can be opened | `Open(error)` |

`wait` is the time for all steps together, not for each read. A read that ends without data because of a timeout is `Io(TimedOut)`, whatever the system calls it. Neither side reads more bytes than belong to the handshake.

The module makes the same checks and never waits: it looks for the answer after 50 ms, 200 ms, 1 s and 5 s, and then closes the socket. It asks for exactly 512 segments. It also checks that the memory is on a `tmpfs` with pages of the normal size and that all of it is there (`st_blocks`). After an error it tries again 5 s after the last attempt.

## Waking up

After each answer of the C++ agent, the module sends the 4 bytes of the session number. If the socket has no place for them, they are left out. The reader takes the bytes away and does not look at them: they only say that the ring may have messages. One byte is enough for any number of messages, so the reader reads until the ring is empty.
