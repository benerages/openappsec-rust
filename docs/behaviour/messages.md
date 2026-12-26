# Messages of the nginx module

The nginx module copies what it sends to the C++ agent about a request into the ring of `ring.md`, and adds the answer of the C++ agent and a last message. `parse` in `crates/oas-agent/src/message.rs` reads them, and `encode.rs` writes the same bytes for tests. What `oas-agent` does with them is in `observer.md`.

The kinds 0 to 10 are those of `AttachmentDataType` in `core/include/attachments/nano_attachment_common.h` of the [attachment](https://github.com/benerages/openappsec-attachment). `ngx_cp_io.c` in `attachments/nginx/ngx_module` writes them. The kinds from `0x8001` on are only for the observer.

All numbers are little endian and can stand at any offset, so they are read byte by byte (`from_le_bytes`). A text is bytes with their length in front. It can have any bytes, also NUL and bytes that are not UTF-8, and it can be empty. Nothing ends with a NUL.

## Common start

| Offset | Bytes | Field |
|---|---|---|
| 0 | 2 | kind |
| 2 | 4 | session |

Every message has at least these 6 bytes and at most 65,532.

| Kind | Name | Length |
|---|---|---|
| 0 | `Start` | 28 and the texts |
| 1 | `Headers` | 8, and for each header 4 and its texts |
| 2 | `Body` | 8 and the data, so at most 65,524 bytes of data |
| 3 | `End` | 6 |
| 4 to 10 | `Other` | not checked |
| `0x8001` | `Answer` | 21 and the id, at most 85 |
| `0x8002` | `Done` | 11 |
| `0x8003` | `Counters` | 54 |
| any other | | an error |

Session numbers are odd. A worker of nginx begins with 3 and adds 2 for each session. The numbers are only valid within a connection: after a restart or a reload, they begin with 3 again. `parse` accepts every number.

## 0: Start

From offset 6 on, in this order:

| Field | Form | Content |
|---|---|---|
| protocol | length `u16`, text | such as `HTTP/1.1` |
| method | length `u16`, text | |
| host | length `u16`, text | value of the header `Host`, empty without one |
| listening address | length `u16`, text | address of the socket as nginx has it, as text. It can be the one of `listen`, such as `0.0.0.0` |
| listening port | `u16` | |
| URI | length `u16`, text | as the client sent it, with the query |
| client address | length `u16`, text | address of the client as nginx sees it, as text |
| client port | `u16` | |
| parsed host | length `u16`, text | host after nginx has read it (`$host`), else the header |
| parsed URI | length `u16`, text | path after nginx has decoded it, without the query |
| tag | length `u16`, text | value of `waf_tag`, empty without one |

These are 9 texts and 2 ports. The message ends with the tag.

Example with session 3, 93 bytes. The empty tag is the `00 00` at the end:

```text
00 00  03 00 00 00
08 00  48 54 54 50 2F 31 2E 31                 HTTP/1.1
04 00  50 4F 53 54                             POST
0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D        example.com
08 00  31 30 2E 30 2E 30 2E 32                 10.0.0.2
50 00                                          80
0A 00  2F 61 25 32 30 62 3F 78 3D 31           /a%20b?x=1
09 00  31 39 32 2E 30 2E 32 2E 37              192.0.2.7
40 9C                                          40000
0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D        example.com
04 00  2F 61 20 62                             /a b
00 00
```

## 1: Headers

| Offset | Bytes | Field |
|---|---|---|
| 6 | 1 | 1 if this is the last packet, else 0 |
| 7 | 1 | number of the first header of this packet, from 0, modulo 256 |
| 8 | | up to 10 headers: length `u16` and name, length `u16` and value |

The number of headers is not in the message: they go on until its end. The module puts 10 headers into every packet but the last one, which has 1 to 10. So 25 headers make three packets with the numbers 0, 10 and 20, and the 27th packet of a request has the number 4, because 260 is over 255. The order and the names are those of the request, with repeats.

A request without headers has no message of this kind. `parse` accepts a packet without headers all the same, with 8 bytes. An 11th header is an error.

Example, 46 bytes: the last packet, from header 0 on, with `Host: example.com` and `Content-Length: 3`:

```text
01 00  03 00 00 00  01  00
04 00  48 6F 73 74                                      Host
0B 00  65 78 61 6D 70 6C 65 2E 63 6F 6D                 example.com
0E 00  43 6F 6E 74 65 6E 74 2D 4C 65 6E 67 74 68        Content-Length
01 00  33                                               3
```

## 2: Body

| Offset | Bytes | Field |
|---|---|---|
| 6 | 1 | 1 if nginx marks this as the last piece, else 0 |
| 7 | 1 | number of the piece |
| 8 | | data, up to the end of the message |

Each piece is a buffer of nginx, with its transfer encoding removed and its content encoding as it was sent. The number begins with 0 for each call of nginx, so it can begin with 0 several times in one request, and it can leave numbers out. It is not used and not kept. The order of the messages is the order of the data. A piece can be empty.

Example, 11 bytes: the last piece, `a=1`:

```text
02 00  03 00 00 00  01  00  61 3D 31
```

## 3: End

Nothing follows. It means that the C++ agent has got the whole request. Example: `03 00 03 00 00 00`.

## 4 to 10: Other

| Kind | Meaning for the C++ agent |
|---|---|
| 4 | status of the response |
| 5 | headers of the response |
| 6 | body of the response |
| 7 | end of the response |
| 8 | content length of the response |
| 9 | metrics of the module |
| 10 | asks again for a verdict that was delayed |

The module does not copy them now. `parse` returns `Other` with the kind and looks at nothing else but the 6 bytes that every message has. `oas-agent` counts and skips them.

## 0x8001: Answer

The module writes it when it has the answers of the C++ agent to everything that it sent since the last `Answer`. So there is one for a step and not one for each message.

| Offset | Bytes | Field |
|---|---|---|
| 6 | 2 | verdict |
| 8 | 4 | time that the module waited for the answers, in microseconds |
| 12 | 8 | time when it had them, in nanoseconds of `CLOCK_MONOTONIC` |
| 20 | 1 | length of the id, 0 to 64 |
| 21 | | id of the event |

| Verdict | Name | Meaning |
|---|---|---|
| 0 | `Inspect` | go on |
| 1 | `Accept` | the request passes, and the C++ agent does not want to see the rest |
| 2 | `Drop` | blocked, with a page or a redirect |
| 3 | `Inject` | go on, with a change |
| 4 | `Irrelevant` | this answer does not count |
| 5 | `Reconf` | the module reads its settings again |
| 6 | `Delayed` | the verdict comes later |
| 7 | `LimitResponseHeaders` | only about the response |
| 8 | `CustomResponse` | blocked, with a response of its own |

`Drop` and `CustomResponse` block. The module writes only 0, 1, 2, 6 and 8 for a request: it turns 3 into 0 itself, and 4, 5 and 7 are not expected as the last answer of a step. `parse` accepts all nine. Any other number is an error.

An id comes only with verdict 2. It is the one that the client sees in `X-Event-ID`. The module sends at most 63 bytes; the format allows 64. `parse` does not compare the verdict and the id.

Two examples, 21 and 57 bytes: go on after 412 microseconds; and blocked after 812 microseconds, with the id `00000000-0000-4000-8000-000000000001`, which has 36 (`24`) bytes:

```text
01 80  03 00 00 00  00 00  9C 01 00 00  00 10 A5 D4 E8 00 00 00  00

01 80  03 00 00 00  02 00  2C 03 00 00  20 B1 AC D4 E8 00 00 00  24
30 30 30 30 30 30 30 30 2D 30 30 30 30 2D 34 30 30 30 2D 38 30 30 30 2D
30 30 30 30 30 30 30 30 30 30 30 31
```

The times are 1,000,000,000,000 and 1,000,000,500,000.

## 0x8002: Done

The last message of a session. The module writes it when nginx gives the memory of the request back.

| Offset | Bytes | Field |
|---|---|---|
| 6 | 1 | flags |
| 7 | 2 | verdict that the module keeps for the session |
| 9 | 2 | HTTP status, 0 if there is none |

| Flag | Name | Meaning |
|---|---|---|
| 1 | `answered` | there was at least one `Answer` |
| 2 | `lost` | a message of this session did not fit into the ring |
| 4 | `inspected` | the module has sent the whole request |
| 8 | `blocked_response` | what blocked was the examination of the response and not the one of the request |
| 16 | `internal` | a further pass after an internal redirect |
| 32 | `waited` | the module had to wait before it could send something to the C++ agent |

The flags 64 and 128 are not used and are an error. The verdict is not checked: it can also be one that the module has set without an answer.

After the first message that did not fit, the module writes no other message of this session but `Done`, with flag 2. So a message can only be missing if `Done` says so, or if `Done` is missing too.

Example, 11 bytes: answered and inspected (5), blocked, status 403:

```text
02 80  03 00 00 00  05  02 00  93 01
```

## 0x8003: Counters

The session is 0. Any other number is an error. The numbers belong to the worker of the connection. They count from its start and only go up, also over several connections.

| Offset | Field | Counts |
|---|---|---|
| 6 | `sessions` | sessions in places with `waf_observer on` |
| 14 | `written` | sessions whose `Done` is in the ring |
| 22 | `unobserved` | sessions that had no connection to `oas-agent` when they began, or whose connection is gone |
| 30 | `dropped` | sessions whose `Done` did not fit |
| 38 | `unsent` | sessions of which nothing was sent to the C++ agent |
| 46 | `transparent` | requests for which the module does not ask the C++ agent at the time. They have no session |

At its end, each session adds 1 to exactly one of four counters. The first condition that is true counts, in the order `unsent`, `unobserved`, `written`, `dropped`. So at any time:

`sessions = unsent + unobserved + written + dropped + sessions that are still open`

The module writes the message right after it has connected, then every 5 seconds if a number has changed, and when the worker ends. If it does not fit, the next attempt is 5 seconds later. Nothing is lost by that, because the numbers only go up.

Example, 54 bytes: 10 sessions, 7 written, none unobserved, 1 dropped, 1 unsent, 300 transparent. So 1 is still open:

```text
03 80  00 00 00 00
0A 00 00 00 00 00 00 00  07 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
01 00 00 00 00 00 00 00  01 00 00 00 00 00 00 00  2C 01 00 00 00 00 00 00
```

## Order in a session

The messages of different sessions can be mixed. Within a session the order is:

1. `Start`
2. `Headers`, 0 or more. The last one has the mark for it
3. `End` here, if the request has no body
4. `Answer`
5. for each part of the body that nginx passes on: `Body`, 1 or more, then `Answer`
6. `End`, then `Answer`
7. `Done`

| Request | Messages |
|---|---|
| without a body | `Start Headers End Answer Done` |
| without headers and body | `Start End Answer Done` |
| with a body in one part | `Start Headers Answer Body Answer End Answer Done` |
| with a body, blocked after the headers | `Start Headers Answer(2) Done` |
| blocked with the last piece of the body | `Start Headers Answer Body Answer(2) End Done` |
| the C++ agent gives no answer to the headers | `Start Headers End Done`, or without `End` if there is a body |
| the client ends the connection in the body | `Start Headers Answer Body Answer Done` |
| the verdict comes later | `… Answer(6) Answer …` |

- An `Answer` is missing if the C++ agent did not answer in time. The module then sends no more of the request.
- `End` can follow after an `Answer` that is final. No `Answer` follows it then.
- An internal redirect makes a further session with a new number and the same client address, port and URI. Flag 16 marks it. Both sessions have their own `Done`. If nginx has read the body before, the further session has neither `Body` nor `End`, although its headers name a length.
- `Counters` can come between any two messages.

## Errors

`parse` reads a message from its first byte to its last one. The first thing that is wrong gives the error. The connection is closed after any of them.

| Error | When |
|---|---|
| `Short` | the message ends before a number or a flag is complete: the common start, a length, a port, or any of the fixed fields |
| `Length` | a length goes over the end of the message, or the one of an id is over 64 |
| `TooManyHeaders` | bytes follow after the 10th header |
| `Rest` | bytes follow after the tag of `Start`, the 6 bytes of `End`, the id of `Answer`, `Done` or `Counters` |
| `Kind(k)` | k is 11 to `0x8000`, or above `0x8003` |
| `Verdict(v)` | the verdict of `Answer` is above 8 |
| `Flags(b)` | the mark for the last packet or piece is not 0 or 1, or `Done` has the flag 64 or 128 |
| `Session(s)` | `Counters` with another session than 0 |

| Bytes | Result |
|---|---|
| `03 00 03 00 00` | `Short` |
| `03 00 03 00 00 00 00` | `Rest` |
| `0B 00 03 00 00 00` | `Kind(11)` |
| `0B 00` | `Short`: the 6 bytes come first |
| `01 00 03 00 00 00 01` | `Short` |
| `01 00 03 00 00 00 01 00` | no headers, last packet |
| `01 00 03 00 00 00 01 00 01` | `Short`: half of a length |
| `01 00 03 00 00 00 01 00 05 00 41` | `Length` |
| `01 00 03 00 00 00 01 00 01 00 41` | `Short`: the length of the value is missing |
| `02 00 03 00 00 00 02 00` | `Flags(2)` |
| `02 00 03 00 00 00 00 05` | an empty piece, not the last one |
| `04 00 03 00 00 00 FF` | `Other { kind: 4 }` |

Everything that `parse` accepts gives the same bytes again with `encode`, except for the number of a piece of the body and for `Other`.

## Writing

The functions of `encode` clear their output first and write one message. A text over 65,535 bytes is cut there, and an id after 64. If the message is longer than 65,532 bytes, the ring refuses it as `TooLarge`. They do not check anything else, so that a test can also write a packet with 11 headers.
