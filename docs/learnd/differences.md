# Differences from the services in Go

`oas-learnd-eval compare` gives the same steps to the services in Go and to `oas-learnd` and compares the results. This file lists the differences that are intended. Any other difference ends the comparison with exit code 3.

**Form.** `compare --allow` reads this file. All before the first line that starts with `## ` is this introduction. Each entry begins with such a line, and its text is the id: small letters, digits and `-`. An id is there once. Below it are exactly these six lines, in this order, with an empty line before each of them. Each is one line, however long, and starts with its label and a space:

| Label | Text |
|---|---|
| `Where:` | where the difference can be seen, one or more of the words below, separated by a comma and a space |
| `Go:` | what the service in Go does |
| `Rust:` | what `oas-learnd` does |
| `Reason:` | why |
| `Example:` | one case with both results |
| `Consent:` | `open`, or `given, ` and what it is based on: numbers such as `D7` or `D3, D4`, or a name and a date such as `name, 2026-12-31` |

| Word | Meaning |
|---|---|
| `files` | files that a job, a run or a request has stored |
| `answers` | status, `Content-Type` and body of an answer |
| `rows` | rows in the database |
| `frame` | how a request is read and an answer is sent: other headers, the connection, requests that no role sees |
| `process` | start, end, settings and log |

`D` with a number is a decision of the plan for these services. The text in a line is for people. A program uses the id, `Where:` and `Consent:`.

**Use.** An entry explains a difference only in a place that `Where:` names, and only if the entry accounts for all of it. The report counts each id. If a difference occurs whose consent is open, and nothing else is wrong, the comparison ends with exit code 4. If this file does not have this form, the program does not start to compare and ends with exit code 1. An entry that the program has no rule for explains nothing.

Where Go has a random order, it has several results. A result of `oas-learnd` that is one of them is no difference: it counts as `order-dependent`. Entries about an order are here for the cases in which the recorded runs do not have our order. No entry is needed for the switches of `oas-learnd`: they are off, or as in Go, unless somebody sets them.

## empty-list

Where: files

Go: An empty list of sources or values is `null` in trusted sources, and in data that waits.

Rust: It is `[]`.

Reason: Both programs read both forms, and one form for an empty list is simpler.

Example: The trusted sources of a key `k` without values are `{"key":"k","value":null}` in Go and `{"key":"k","value":[]}` in Rust.

Consent: open

## trim-order

Where: files

Go: When a state is read, a value takes over the higher level of the same value with white space at its ends only if the value without white space comes first in the file.

Rust: It takes over the higher level in both orders.

Reason: Go writes these lists in a random order, so the result should not depend on it.

Example: A state lists `" a"` with level 50 and then `"a"` with level 20. `"a"` begins with 20 in Go and with 50 in Rust.

Consent: open

## ending-order

Where: files

Go: Keys that end in `.html` or `.#base64` take over the levels of the key without this ending, in a random order of the keys.

Rust: The keys are handled in the order of their bytes, so the key without the ending comes first.

Reason: The same input gives the same state. It is one of the orders that Go can have.

Example: Only `url#/a` has the level 50, and `url#/a.html` and `url#/a.html.#base64` have the level 0. In Rust all three have 50 after one window. In Go the last one has 0 or 50.

Consent: open

## window-overflow

Where: files

Go: The number of a window, and the distance of two windows, keep the lowest 64 bits.

Rust: A name whose number does not fit into 64 bits is unknown. Distances are calculated without this limit. Data that would wait for a window without such a number is not stored.

Reason: A number that is out of range names no window.

Example: `window_9223372036854775807_1` is the window -11 in Go. In Rust its name is unknown: it is learned, no data waits, and `last_window` stays.

Consent: open

## window-order

Where: files

Go: Two jobs for the same asset can run at the same time. Each writes the state that it has computed.

Rust: Jobs for the same tenant, asset and type run one after the other. `CentralizedData` and any other job of the same asset do too.

Reason: Each window counts. The result is one that Go has when the jobs do not overlap.

Example: `window_1_1` and `window_1_2` are reported at once, each with 3 of 3 sources for `x`. In Rust the level is 50. In Go it is 50, or 25 if both have read the same old state.

Consent: given, D7

## asset-path

Where: files

Go: The asset id is written into the address of a file and of a list as it is. The two decode some characters in different ways, and names from a list are decoded once more.

Rust: The path is decoded once, as the storage does for an agent. All other characters stay part of the name, for files and for lists. `?`, an incomplete escape such as `%zz` and control characters end the job with an error.

Reason: The job finds the files that the agents have stored.

Example: The trusted sources of the asset `a+b` have the source `1`, and a file of the window has `2`. The new state has `1` and `2` in Rust. In Go it has only `1`, as the list is for `a b`.

Consent: open

## clean-lock

Where: files

Go: A lock can end sooner than 5 minutes after it was taken, if one for the same window was freed before. `/` and `-` are the same in the name of a lock.

Rust: Each lock has its full 5 minutes. Tenant, asset, type and window are kept apart.

Reason: One window has one lock, and each lock has the same life.

Example: The assets `a/b` and `a-b` report the same type and window at once. Rust learns both. In Go one of them finds the lock taken.

Consent: open

## queue-full

Where: files, answers

Go: Each report starts its job at once.

Rust: Two jobs run at a time, 256 more wait, and there are at most 10,000 locks. If there is no place, the answer to `POST /api/sync` is 503, no file changes, and no lock is taken.

Reason: The memory of the process has a known limit. The agent calculates a state of its own if it does not get one.

Example: 300 reports arrive at once while two long jobs run. Some of them are answered with 503, and the same report can be sent again.

Consent: given, D8

## limits

Where: files, answers, rows, frame

Go: The service works with the limits of its frame, see [http](behaviour/http.md#frame).

Rust: Requests, files, lists, texts, jobs, queries and runs have the limits in [http](behaviour/http.md#limits-of-the-rust-frame), [files](behaviour/files.md#limits-of-the-rust-code), [learning](behaviour/learning.md#limits), [storage](behaviour/storage.md#paths) and [tuning](behaviour/tuning.md#limits). Exactly the limit is still allowed. What is larger ends with an error, and the old state stays. A gzip file also counts by its members and by its packed size.

Reason: The memory and the time of a job are known before it starts. Nothing is cut without an error.

Example: A key of 65,536 bytes is learned by both. With a key of 65,537 bytes the job ends with an error in Rust.

Consent: open

## cut-gzip

Where: files

Go: In a gzip file without its end, a block with its own table of codes is read up to the last code that has as many bits left as the code for the end of the block.

Rust: Each code whose bits are all there is read.

Reason: What is there can be used, and the decoder is the one of all other files.

Example: `{"x":[`, nine times `{},` and `{}]}`, packed with codes only (strategy `Z_HUFFMAN_ONLY` of zlib) and without the last 9 bytes. The file is damaged in Go and good in Rust.

Consent: open

## late-put

Where: files

Go: An upload that is answered with 503 after the time limit can still be stored.

Rust: It is not stored.

Reason: The answer says what happened to the file.

Example: A `PUT` with `SERVER_TIMEOUT=2s` gets its last byte after 3 seconds. In Rust the old file is still there.

Consent: open

## many-parameters

Where: answers

Go: A query with more than 10,000 parameters counts as a query without any.

Rust: The number of parameters has no limit of its own. The first `prefix` counts, wherever it is. The whole head is at most 64 KiB.

Reason: The limit of the head is enough, as the work grows only with the length of the query.

Example: `GET /api/?prefix=T/A/` followed by 10,000 times `&a`. Rust lists the files whose path starts with `T/A/`. Go lists as without `prefix`.

Consent: open

## utc-time

Where: answers

Go: `LastModified` has the zone of the process. In the released image this is always UTC, written as `Z`.

Rust: It is always UTC with `Z` and whole seconds.

Reason: The agent compares this time as a text.

Example: The program in Go runs outside of its image with `TZ=Europe/Zurich` and answers `2026-01-02T04:04:05+01:00`. Rust answers `2026-01-02T03:04:05Z`.

Consent: given, D9

## one-process

Where: answers, process

Go: Each service is a process with its own ports, and it reaches the storage over HTTP.

Rust: The roles in `OAS_LEARND_ROLES` share a process, its ports and `/health`. With the role `storage` the others use the files directly, and `SHARED_STORAGE_HOST` is not used, which is one line in the log. `tuning` then also answers on 8080. The words for a missing `X-Tenant-Id` are those of the role that has the route.

Reason: One process needs less memory, and the services keep their routes.

Example: `GET /api/sync` is 405 for `sync` alone. With `storage` in the same process it is the file `sync`.

Consent: given, D3, D4

## equal-lengths

Where: frame

Go: Two `Content-Length` headers with the same number count as one.

Rust: The answer is 400, as for two different numbers.

Reason: One rule for all repeated lengths. The agent sends the header once.

Example: A `PUT` with two headers `Content-Length: 1` is 200 in Go and 400 in Rust.

Consent: open

## length-and-chunked

Where: frame

Go: With `Content-Length` and `Transfer-Encoding: chunked` together, `chunked` counts.

Rust: The answer is 400.

Reason: A body has one length. The agent sends only `Content-Length`.

Example: A `PUT` with `Content-Length: 1` and `Transfer-Encoding: chunked` is 200 in Go and 400 in Rust.

Consent: open

## old-chunked

Where: frame

Go: A request with HTTP/1.0 is read as if `Transfer-Encoding` were not there.

Rust: The answer is 400.

Reason: HTTP/1.0 has no `chunked`, and the agent speaks HTTP/1.1.

Example: `PUT /api/T/A/x HTTP/1.0` with `Transfer-Encoding: chunked` has an empty body in Go. Rust stores nothing.

Consent: open

## frame-status

Where: frame

Go: A request that the frame refuses gets 400, 417, 431, 501 or 505, with a text for the case.

Rust: It always gets 400 with the text `400 Bad Request`, and the connection is closed.

Reason: The agent treats all of them alike, and one answer is less code.

Example: `Transfer-Encoding: gzip` is 501 with `Unsupported transfer encoding` in Go and 400 with `400 Bad Request` in Rust.

Consent: open

## always-length

Where: frame

Go: A body of more than 2048 bytes is sent `chunked`. Answers to `HEAD` and those of the frame can have no `Content-Length`.

Rust: Every answer has `Content-Length`, and none is `chunked`.

Reason: The agent reads both forms, and with the length it knows the end of the answer from the beginning.

Example: A file of 3000 bytes has `Transfer-Encoding: chunked` in Go and `Content-Length: 3000` in Rust.

Consent: open

## remote-tenant

Where: frame

Go: Requests to a storage in another process have the tenant of the job in `X-Tenant-Id`, also for `svc/<hash>/attributes.data`.

Rust: The header has the first part of the path.

Reason: The interface of the storage inside of the program has paths only, and all other paths begin with the tenant.

Example: For `svc/322444d3bb52c341f429ca0454f292dc242f315b/attributes.data` of the tenant `T` the header is `T` in Go and `svc` in Rust.

Consent: open

## collapse-order

Where: files, answers

Go: Findings with the same count and kind have no fixed order when they are joined.

Rust: They are sorted by severity and then by title, by bytes. After the title, the numbers of the logs and the other fields decide.

Reason: The same events give the same suggestions. It is one of the orders that Go can have.

Example: The parameters `a` and `b` have the same severity, the same count and the same numbers of logs. Rust joins them in the order `a`, `b`. Go does it in one of the two orders.

Consent: open

## attack-type-order

Where: files, answers

Go: The attack types of a suggestion have a random order.

Rust: They are sorted by bytes.

Reason: The same events give the same file. It is one of the orders that Go can have.

Example: `["Type B","Type A"]` or the other way round in Go, always `["Type A","Type B"]` in Rust.

Consent: open

## uuid-version

Where: files, answers

Go: The `id` of a suggestion is a new UUID of version 1.

Rust: It is a new UUID of version 4.

Reason: Version 4 needs only random numbers, and nobody reads the version.

Example: `6f1c2a10-e14d-11f0-8de9-0242ac120002` in Go, `0b6f0c1e-54f3-4b8e-9d0a-3c5a7e1f2b64` in Rust.

Consent: open

## large-numbers

Where: files, answers

Go: Sums and products in the statistics keep the lowest 64 bits.

Rust: They stop at the largest number of 64 bits.

Reason: A larger input never gives a smaller number.

Example: With a previous count of 9223372036854775807, the double of it is -2 in Go and 9223372036854775807 in Rust.

Consent: open

## created-at-once

Where: answers, rows

Go: If two connections create the table or its index at the same moment, the one that ends with `42710` answers 500 and stores nothing.

Rust: That connection stores its events with the next attempt, as after `42P07`.

Reason: The table is there, and the events can be stored.

Example: The first 16 packages of an installation arrive at once. One of them can get 500 in Go. All of them are stored in Rust.

Consent: open

## no-request-row

Where: files, answers

Go: The number of requests of an asset is expected in the result of Q5 whenever Q4 has the asset.

Rust: Without a row in Q5 the number is 0.

Reason: The two queries can see different states of the table. The next run has the number.

Example: The first event of the asset `B` is stored after Q5 has read the table and before Q4 does. Its `requestsFromStart` is 0 until the next run.

Consent: open

## event-without-log

Where: answers, rows

Go: There is no rule for an event that has neither `log` nor `agentLog`.

Rust: The answer is 400 with `Failed to unmarshal log`, before anything of the request is stored. An event with only `agentLog` is stored.

Reason: Such an event has nothing to store, and the sender gets an answer that says so.

Example: A package with a good event and the event `{"id":1}` is answered with 400, and the table does not change.

Consent: open

## keep-fields

Where: files

Go: `attributes.data` and `decisions.data` are written with the known fields only.

Rust: Unknown fields stay, at every depth. Answers have only the known fields.

Reason: A newer version can add a field, and an older one does not remove it.

Example: `attributes.data` has a field `"note":"x"`. After a run it is still there in Rust, and not in Go.

Consent: open

## field-spelling

Where: files, answers

Go: If an event that is stored in a file, or sent with a decision, has a field in several spellings, the last one counts.

Rust: The usual spelling counts.

Reason: The order of the fields is not kept while such a file is read.

Example: `{"eventTitle":"a","EVENTTITLE":"b"}` has the title `b` in Go and `a` in Rust.

Consent: open

## decode-once

Where: answers, files

Go: The asset id in a path below `/api/v2/assets/` is decoded a second time, if the path was already in the form that Go itself writes.

Rust: It is always decoded exactly once.

Reason: Every id can be named in a path. The user interface encodes once.

Example: `app%2541` is the asset `appA` in Go and `app%41` in Rust. `50%25` is answered with 400 in Go and is the asset `50%` in Rust.

Consent: open

## one-answer

Where: answers

Go: If the second decoding of the asset id fails, the body has the error `Bad Request` and after it the answer of the route, except for `logs`.

Rust: Each request has one answer. An id that cannot be decoded is refused by the frame.

Reason: A body is one JSON value.

Example: `GET /api/v2/assets/app%25zz/statistics` is 400 with two JSON objects in Go, and 200 with the statistics of `app%zz` in Rust. `app%zz` is refused by both, with the text `400 Bad Request`.

Consent: open

## one-run

Where: files, answers

Go: A run by schedule, a run by request and a decision can work at the same time.

Rust: One run works at a time, and the next one waits. For a request, the waiting counts for its 60 seconds. A run and a decision for the same asset wait for each other.

Reason: Each of them reads a file, changes it and writes it, and no change is lost.

Example: Two requests for `process-table` arrive at once, and each run takes 40 seconds. In Rust the first is answered with 200 after 40 seconds, the second with 500 after 60 seconds.

Consent: open

## no-delete

Where: frame

Go: `POST /api/update-policy-crd` sends a `DELETE` for data of assets that are not in the policy. The storage answers 405, and the data stays.

Rust: No such request is sent, and the data stays.

Reason: The storage has no such method, so the files are the same.

Example: The policy no longer has the asset `B`. Its `attributes.data` stays in both.

Consent: open

## read-only-configuration

Where: answers, process

Go: `POST /configuration` changes settings while the service runs.

Rust: It is answered with 405.

Reason: Settings come only from the environment, so a restart does not change them.

Example: `POST /configuration` with `{}` is 200 in Go and 405 in Rust.

Consent: given, D6

## settings-list

Where: answers

Go: `GET /configuration` of `sync` also shows `kafka` and `redis`. `GET /configuration/<key>` of `sync` also knows `appsec.mode` and `shared_storage.host` if they are set. Each service shows its own settings.

Rust: Only the keys of a fixed list are known. `kafka`, `redis` and `appsec.mode` are not in it, and `shared_storage.host` is known only with the role `tuning`. If `sync` and `tuning` are in one process, there is one object with the keys of both, and those of `sync` go first.

Reason: `kafka` and `redis` are not ported, and the roles of one process share their settings.

Example: `GET /configuration/redis.ttl` is `"15m"` in Go and 404 in Rust.

Consent: open

## masked-settings

Where: answers

Go: `GET /configuration` of `tuning` shows `***` for each value whose key contains `password`.

Rust: All roles do this.

Reason: The roles of one process share their settings.

Example: `query.db.password` is `***` for every combination of roles.

Consent: open

## start-checks

Where: process

Go: The service also starts with only one of its two ports, with other values of `sslmode`, and in Kubernetes.

Rust: The start ends with code 78 and a line in the log if a port is in use, if `QUERY_DB_SSLMODE` is not `disable`, if `K8S_NAMESPACE` is set for the role `tuning`, if `APPSEC_MODE` names another mode, or if the process cannot write in the directory of the storage. If only the disk is full, there is a warning and it starts, as in Go. The image runs as the user 10003.

Reason: A wrong setup is seen at the start.

Example: Port 8080 is in use. Go serves on port 80 only. Rust ends with 78.

Consent: given, D5, D10, D12, D13

## bad-settings

Where: process

Go: A setting that cannot be read ends the start with code 1, or the default is used.

Rust: It ends the start with code 78 and the name of the variable, also for a value out of its range such as a duration of 0, for an unknown role and for a role without its storage.

Reason: One code for all wrong settings, and none of them is passed over.

Example: `FLOCK_TTL=5` has no unit. Rust ends with 78.

Consent: open

## other-settings

Where: process

Go: `TRACER_ENABLED`, `TRACER_HOST`, `ERRORS_FILEPATH` and `FLOCK_ROOT` are settings, and `RP_BASEURL` has a default. `SERVER_TIMEOUT` is for all three services. The ratio for suggestions comes from the file in the image.

Rust: The first four are not used, and `RP_BASEURL` has no default. `tuning` has `OAS_LEARND_TUNING_TIMEOUT`. `TUNING_THRESHOLD_MINRATIO` sets the ratio.

Reason: There is no tracing, the texts and locks are in the program, and the two time limits have different defaults in one process.

Example: `SERVER_TIMEOUT=30s` changes the time limit of all services in Go. In Rust the one of `tuning` stays 60 s.

Consent: open

## stop-signal

Where: process

Go: `SIGTERM` ends the service at once, with exit code 143. `SIGINT` waits up to 15 seconds for open requests.

Rust: Both take no new requests, let running work end for at most 10 seconds, and end. A job stops between two files.

Reason: Docker sends `SIGTERM` and waits 10 seconds.

Example: `docker stop` during an upload that takes one more second: Rust stores the file, Go does not.

Consent: given, D11

## log-lines

Where: process

Go: Each line has the fields that [http](behaviour/http.md#start-end-and-log) lists, with messages of the service.

Rust: `eventLogLevel`, `eventSource` and `eventData.eventMessage` are at the same place. The messages are our own. They have names of files, sizes and kinds of errors, and no content of requests or files.

Reason: The log can be read by people who do not see the requests. What other programs read stays.

Example: A job that stops at a damaged file names the file and `the file is damaged`.

Consent: open
