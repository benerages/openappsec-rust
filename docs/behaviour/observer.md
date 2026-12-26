# Running along beside the C++ agent

`oas-agent` gets a copy of each request that the C++ agent examines, judges it with `oas-engine` and `oas-learn`, and compares both verdicts. **It decides nothing.** There is no way from it back into a request, and nginx does not wait for it. If it is slow or not there, copies are lost and counted; the requests and the C++ agent are not affected.

A request that was not judged completely is never counted as "nothing found" or as equal. It has a class of its own.

The way of a request:

1. The nginx module sends it to the C++ agent as always, and writes the same messages, the answers and the end into a ring: `ring.md`, `messages.md`. With several workers, each has its own connection and ring.
2. A thread for each connection reads the ring and gives the messages to `Sessions`.
3. `Sessions` judges each request and compares. It returns one `Seen` for each session that is over.
4. The process counts the classes and prints differences.

In the nginx module, `waf_observer_socket PATH;` names the socket and `waf_observer on;` switches the copies on for a place. Without them, the module does nothing of this.

# Sessions

`crates/oas-agent/src/session.rs`. `Sessions` belongs to one connection. It has the open sessions, by their number, and one `AssetState`, as each worker of nginx has a state of its own in the C++ agent. The same number in two connections means two different requests.

There is no clock in `Sessions`. `now` is `CLOCK_MONOTONIC` and comes with each call.

## Steps

| Message | What happens |
|---|---|
| `Start` | a new session. Takes 4 KiB from `SharedBytes` |
| `Headers` | the headers are kept. After the last packet the head is judged |
| `Body` | goes to `Ongoing::body` at once and is not kept |
| `End` | `Ongoing::finish` gives the last verdict |
| `Answer` | is kept if it is final, see below |
| `Done` | the session is over: compare, return `Seen`, give all bytes back |
| `Counters` | replace the ones before |
| `Other` | is skipped |

- The head is judged with `Ongoing::begin`. If the request has no headers, this happens before its first `Body`, `End` or `Answer`.
- `RequestHead` has the method and the URI of `Start` (not the parsed one) and all headers in their order. `Client` has the client address as `source` and the value of the last header `user-agent`, in any case, as `user_agent`; empty without one.
- The state changes in the order in which the messages come, also if several sessions are open. A session that is given up or cut short leaves the changes of its head if the mode is `CommitMode::Twice`.
- If Rust blocks after the head, the body has no effect and there is no last verdict.
- `raw_score`, `location`, `attack_types` and `gaps` belong to the last verdict: first those of `Ongoing::best` and `Ongoing::gaps` right after `Ongoing::begin`, then those of the report of `finish`. `finish` is only called for `End`, because it changes the state.
- At most `Limits::body_bytes` + 1 bytes of the body go to `Ongoing`. With the one byte more, the engine names the limit itself. All bytes count for `body_bytes` of `Seen` and for the digest.

By default the engine runs with `Settings::CPP`, so that the comparison is about the same behaviour. `--settings accepted` shows what the accepted improvements change.

## Final answer

| Answer | Final |
|---|---|
| 1, 2, 8 | always |
| 0, 3 | only after `End`. Before it they mean "go on" |
| 4, 5, 6, 7 | never |

The first final answer counts. Later answers change nothing but the sum of the waiting times. Messages that follow it are still processed, so an `End` after a block with the last piece of the body still gives Rust its last verdict.

`ring_us` is `now` at the final answer minus the time in it, in microseconds, and 0 if that is negative.

Every message of a session before its final answer must have been in the ring, because the module stops after the first one that did not fit. So the comparison does not need `Done`.

## End of a session

A session ends with the first of these:

| What | `End` of `Seen` | Without a final answer, the class is |
|---|---|---|
| `Done` after `End` | `Complete` | from the table below |
| `Done` without `End` | `Cut` | from the table below |
| `expire`, more than `grace` after the final answer | `Expired` | |
| `expire`, more than `age` after `Start` | `Expired` | `NotJudged(Expired)` |
| another `Start` with the same number | `Aborted` | `NotJudged(Order)` |
| `close` | `Aborted` | `NotJudged(Lost)` |

With a final answer, the class comes from the table in all cases. Without `Done`, `status` is `None`, and its flags count as not set.

`expire` may only be called when the ring was read to its end. So the time in which the process itself stood still does not count as the age of a request: after a pause, all requests that are whole in the ring are judged, however old they are.

`close` is called when the connection is gone and the ring was read to its end.

A message for a number without an open session is counted (`Sessions::ignored`) and ignored. The exception is `Done` with the flag `lost`: it gives a `Seen` without an address, with `NotJudged(Lost)`. So this always holds:

`number of Seen = number of Start + number of Done with "lost" that had no open session - sessions that are still open`

## Order of the messages

The reason `Order` is noted for a session if one of these comes:

- `Headers` whose number of the first header is not the number of headers so far, modulo 256
- `Headers` after the last packet, or after `Body`, `End` or `Answer`
- `Body`, `End` or `Answer` after `Headers` that had no last packet
- `Body` or `End` after `End`

The number of a piece of the body and its mark for the last piece are not checked.

## Limits

| Limit | Default | For | Reason |
|---|---|---|---|
| `open` | 1024 | open sessions of a connection | `Sessions` |
| `head_bytes` | 1,114,112 (1 MiB + 64 KiB) | bytes of the URI, and of all names and values | `Head` |
| `headers` | 16,384 | headers of a request | `Head` |
| `age` | 60 s | from `Start` on | `Expired` |
| `grace` | 2 s | from the final answer to `Done` | |
| `state_entries` | 8000 | entries of each map of the state, 1 to 100,000 | |
| `SharedBytes` | 64 MiB | all sessions of all connections together | `Bytes` |

A count that is equal to its limit is still allowed.

- `SharedBytes` is one account for the whole process. A session takes from it **before** it asks for memory: 4096 bytes at `Start`, then `Ongoing::HELD_PER_BYTE` for each byte of the URI, of the headers and of the part of the body that goes to `Ongoing`. If not all of it is left, it gets nothing. When a session is over or given up, it gives back everything that it took.
- If `open` sessions are open, a new `Start` is not kept. Its `Seen` comes at once, with `NotJudged(Sessions)`, and its other messages have no session. The same is true if the 4096 bytes are not left, with `NotJudged(Bytes)`.
- For every other reason, the session is **given up**: its headers and its `Ongoing` are dropped and the bytes given back, but it stays open until its end. So answers, status and digest are still in `Seen`, but no digest for the reason `Order`. `head`, `last` and `location` are `None`, `raw_score` is 0, and `gaps` and `attack_types` are empty. The first reason counts.
- The maps of the state do not take from `SharedBytes`; `state_entries` bounds them. If a map is full, the entry that was made first goes. The C++ agent has no such limit, so runs that compare the states need enough entries.

# Classes

`crates/oas-agent/src/class.rs`. Each `Seen` has exactly one class. The first row that fits counts:

| Row | Condition | Class |
|---|---|---|
| 1 | `Done` has the flag `lost` | `NotJudged(Lost)` |
| 2 | a reason was noted | `NotJudged(reason)` |
| 3 | `Done` has the flag `waited` | `NotJudged(Waited)` |
| 4 | no `End` and no final answer, but an answer 0 or 3 | `NotJudged(NoEnd)` |
| 5 | the verdict of Rust is not `complete`, and not both block | `NotJudged(Limit(kind))`, with the first limit in the gaps |
| 6 | no final answer | `CppNoAnswer` |
| 7 | the final answer is 1 and came before `End` | `CppEarlyAccept` |
| 8 | C++ blocks and Rust blocks | `SameBlock` |
| 9 | C++ blocks | `OnlyCppBlocks` |
| 10 | Rust blocks | `OnlyRustBlocks` |
| 11 | | `SamePass` |

"C++ blocks" means that the final answer is 2 or 8. The verdict of Rust is `last`, or `head` if there is no `last`.

- Row 3: only sessions that went to both sides at once are compared. The others are counted apart.
- Row 4 is a request that ended before the C++ agent knew its end: the client went away, nobody read the body, or it is a further pass after an internal redirect.
- Row 5: a block that both agree on stays `SameBlock`, also if Rust did not examine everything.
- If the C++ agent blocks after the headers and the body never comes, both have seen the same, and `head` is compared.
- If the C++ agent blocks in the middle of the body, Rust has only `head`, because it judges a body at its end.
- `blocked_response` says that the response was blocked. It explains the status, not the verdict about the request, so it does not change the class.

Examples, with the messages after `Start` and `Headers`. "Rust" is `head`, then `last`:

| Messages | Rust | Class |
|---|---|---|
| `End Answer(0) Done` | pass, pass | `SamePass` |
| `End Answer(2) Done` | block | `SameBlock` |
| `End Answer(2) Done` | pass, pass | `OnlyCppBlocks` |
| `End Answer(3) Done` | pass, block | `OnlyRustBlocks` |
| `Answer(2) Done` | block | `SameBlock`, and `end` is `Cut` |
| `Answer(0) Body Answer(0) End Answer(0) Done` | pass, pass | `SamePass` |
| `Answer(0) Body Answer(2) End Done` | pass, block | `SameBlock` |
| `Answer(0) Body Answer(0) Done` | pass | `NotJudged(NoEnd)` |
| `Answer(0) Body Answer(0) End Done` | pass, pass | `CppNoAnswer`: the answers came before `End` |
| `Answer(1) Done` | block | `CppEarlyAccept` |
| `End Answer(1) Done` | pass, pass | `SamePass` |
| `End Done` | block | `CppNoAnswer` |
| `End Answer(6) Answer(2) Done` | pass, block | `SameBlock` |
| `End Answer(0) Done(lost)` | pass, pass | `NotJudged(Lost)` |
| `End Answer(2) Done(waited)` | block | `NotJudged(Waited)` |
| `End Answer(0) Done` | pass, pass and not `complete` | `NotJudged(Limit(kind))` |
| `End Answer(2) Done` | block, but not `complete` | `SameBlock` |

An internal redirect gives two sessions for one request. Each is compared with its own answer, and `internal` marks the second one.

# Digest

`crates/oas-agent/src/digest.rs`. It lets a tool that sent a request find the line for it, and shows that both mean the same bytes. It is the first 16 bytes of the SHA-256 of:

1. method: length and bytes
2. URI as it was sent: length and bytes
3. each header in its order: length and bytes of the name, then length and bytes of the value
4. the number of headers
5. all bytes of the body, without a length

Lengths and the number are `u32`, little endian. How the headers and the body were divided makes no difference. The number of headers is written by `begin_body`, or by the first `body`, or by `finish`, and only once.

`digest` of `Seen` is `None` if digests are not asked for, if `End` did not come, or if the reason is `Order`.

`GET /` without headers and body: these 16 bytes are hashed.

```text
03 00 00 00 47 45 54  01 00 00 00 2F  00 00 00 00
digest 637a305aa9753114fe3f976195d66634
```

The request of the examples in `messages.md`: `POST /a%20b?x=1` with `Host: example.com`, `Content-Length: 3` and the body `a=1`. These are 75 bytes:

```text
04 00 00 00 50 4F 53 54  0A 00 00 00 2F 61 25 32 30 62 3F 78 3D 31
04 00 00 00 48 6F 73 74  0B 00 00 00 65 78 61 6D 70 6C 65 2E 63 6F 6D
0E 00 00 00 43 6F 6E 74 65 6E 74 2D 4C 65 6E 67 74 68  01 00 00 00 33
02 00 00 00  61 3D 31
digest b975b1595358e5fb0aa5a3bdcbd06ba5
```

# The process

```text
oas-agent run --socket PATH --control PATH --model FILE --confidence critical|high|medium
              [--settings cpp|accepted] [--max-connections 16] [--state-entries 128000] [--session-mib 64]
              [--sandbox best-effort|required] [--record FILE]
oas-agent health --control PATH
```

`--model` is a `waap.data`, also compressed with gzip. `--confidence` is the least confidence that blocks. `--state-entries` is for all connections together: each gets `state-entries / max-connections`, at most 100,000.

| Exit code | Meaning |
|---|---|
| 0 | ended by SIGTERM or SIGINT |
| 64 | wrong arguments |
| 70 | an internal error, or a connection that does not get on |
| 78 | the model, the sandbox or a socket cannot be used |

`run` prepares everything first: arguments, model, the file of `--record`, both sockets, then the sandbox. Only then it starts threads and accepts connections. After the sandbox it opens no file.

## Connections

Each connection has a thread, which also does the handshake. The handshake can take 5 s and counts for `--max-connections`. If all are used, a new one gets the status 2.

The thread repeats:

1. Wait with `poll` for bytes on the socket: at most 100 ms if sessions are open, else 1000 ms, and not at all if the ring was not empty after the last round.
2. Take at most 4096 bytes from the socket and drop them.
3. Read at most 1024 messages.
4. Call `expire`, but only if the ring is empty now.

If the module closes the socket, the ring is read to its end first, then `close` is called. After `Corrupt` or `BadMessage` the connection is closed and counted, and the open sessions end with `close`. The module connects again by itself and gets a new ring.

## Supervision

The main thread wakes up once a second and counts these rounds. If a thread works on the same message for 120 rounds, the process ends with 70. If more than 3 s are between two rounds, the process itself stood still, and the count begins again. If a thread fails, the process ends with 70 too, and the report names only the place in the code. Docker starts it again, and the module connects within 5 s.

SIGTERM and SIGINT end the process within 2 s. Open sessions end with `close`.

## Output

Nothing that the process prints has content of requests: no URI, no header, no body, no address. Names of fields are such content too.

Every 60 s, one line to stdout with the same content as `health` and `"kind":"stats"`. For every `OnlyCppBlocks` and `OnlyRustBlocks`, at most 100 in a minute, the others are counted. `score` is `final_score` of the verdict of Rust, and `location` is `null` without a finding:

```json
{"kind":"difference","class":"only_rust_blocks","uuid":"","location":"url_param","score":9.1,"attack_types":["SQL Injection"]}
```

`health` prints one line and ends with 0 if `state` is `ready` or `degraded`:

| Field | Content |
|---|---|
| `state` | `starting`, `ready`, `degraded` (a part of the sandbox is missing) or `failed` |
| `connections`, `open_sessions` | now |
| `ignored` | messages without an open session |
| `counters` | sum of the last `Counters` of all workers |
| `classes` | number of sessions for each class |
| `ring_us` | `p50` and `p99` |
| `sandbox` | what is active |

## Record

Only for the lab: `--record FILE` appends lines to a file. They have addresses and digests, but no other content. If the process was killed, the last line can be incomplete.

```json
{"kind":"start","at_us":1000}
{"kind":"connection","connection":1,"worker":1,"pid":7,"at_us":2000}
{"kind":"counters","connection":1,"pid":7,"done_read":7,"sessions":10,"written":7,"unobserved":0,"dropped":1,"unsent":1,"transparent":300}
{"connection":1,"worker":1,"session":3,"addr":"192.0.2.7","port":17,"digest":"637a305aa9753114fe3f976195d66634","body_bytes":0,"end":"complete","cpp":2,"wait_us":812,"uuid":"00000000-0000-4000-8000-000000000001","status":403,"internal":false,"blocked_response":false,"ring_us":35,"head":{"block":true,"score":9.1},"last":null,"raw_score":8.2,"gaps":[],"class":"same_block","cpu_us":140}
```

- A line without `kind` is a `Seen`. Its fields have the same names; `location` and `attack_types` are only in the lines about differences. `addr` and `port` are the client; `score` is `final_score`.
- `at_us` is `CLOCK_REALTIME`, so it can be compared with other programs.
- `done_read` counts the messages `Done` of this connection that were read. It is written with each `Counters`.
- `cpu_us` is the CPU time of the thread for all messages of the session. The process measures it; it is not in `Seen`.
- `gaps` has only the reasons, such as `limit:work` or `skipped:pdf`, not the names of the fields.
- Values that are `None` are `null`. The words for `end` and `class` are the names in the code in lower case with `_`. For `NotJudged`, `class` is `not_judged` and a further field `why` has the reason: `lost`, `head`, `sessions`, `bytes`, `order`, `expired`, `no_end`, `waited` or `limit:KIND`.

## Memory

The container gets 512 MiB. The defaults divide them like this:

| Part | Bounded by | MiB |
|---|---|---|
| program and model | | 48 |
| rings | 16 connections, 2.1 MiB each | 34 |
| learned state | 128,000 entries for each map, over all connections | 256 |
| open sessions | `SharedBytes` | 64 |
| running judgements, threads, reserve | one judgement for each connection | 110 |

These are the shares that the limits were chosen for, not measured values. If more is needed, `--max-connections` gets smaller. 16 connections are enough for 4 workers with three generations during a reload, and a reserve.
