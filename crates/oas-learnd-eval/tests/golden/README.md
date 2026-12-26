# Golden files of the learning services

What the public Go services do with 708 sequences of steps, 500 cases of `tuning` and 400 HTTP requests. No answer comes from the Rust code.

| File | Content | Answers from |
|---|---|---|
| `01-operations` | The 28 tests of the learning service in Go as 108 sequences | `learning-oracle` |
| `02-mixed` | 500 generated sequences, seed 1 | `learning-oracle` |
| `03-faults` | 100 generated sequences, seed 2, each with one failing request to the storage | `learning-oracle` |
| `04-tuning` | 500 cases for the rules of `tuning` | `tuning-oracle` |
| `05-http` | 400 HTTP requests to the three services | the released images |

`NN-name.steps.jsonl.gz`, `NN-name.cases.jsonl.gz` and `NN-name.requests.jsonl.gz` are the inputs, `NN-name.answers.jsonl.gz` the answers. All of them have one JSON object per line and are compressed with `gzip -9n`. [Steps and answers](../../../../docs/learnd/behaviour/steps.md) has the form of the steps and cases.

All data is made up.

## Where the answers come from

The oracles are built from the unchanged code of the tags `v1.1.38-5` (SmartSync), `v1.1.38-4` (Shared Files) and `v1.1.38-3` (Tuning), see [build.sh](../../../../tools/learnd-oracle/build.sh). [services.py](../../../../tools/learnd-oracle/services.py) names the images with their versions.

| Files | Run on GitHub |
|---|---|
| `01` to `04` | [51964307592](https://github.com/oas-waf/openappsec-rust/actions/runs/51964307592) |
| `05` | [51965846687](https://github.com/oas-waf/openappsec-rust/actions/runs/51965846687) |

## Make the files again

[02b-golden.sh](../../../../.github/scripts/learnd/02b-golden.sh) runs on GitHub for each push. It makes the inputs with these programs, asks Go again and fails if an input or an answer is not the stored one:

| File | Program |
|---|---|
| `01` | `tools/learnd-oracle/golden/operations.py` |
| `02` | `oas-learnd-eval generate --seed 1 --sequences 500 FILE` |
| `03` | `oas-learnd-eval generate --seed 2 --sequences 1200 --faults FILE`, then `tools/learnd-oracle/golden/faults.py 100` |
| `04` | `tools/learnd-oracle/golden/cases.py` |
| `05` | `tools/learnd-oracle/golden/requests.py` |

After a change of one of the programs, the job fails and its artifact `02b-golden.sh-x86_64` has the new files in the folder `golden`. Check what is different, copy them here and write the run into the table above. The jobs start only after the tests are green. If the tests need the new files, do this first on a branch without these tests.

For `05` the text of each line has to be the same. The others are compared by `tools/learnd-oracle/compare.py`: of an error only empty or not counts, and in `01` to `03` lists have no order.

## Sequences and cases

- A step or case with several answers depends on the order in which Go goes through a map. Our answer has to be one of them. Go runs these inputs up to 1024 times, so that each order occurs. For `03`, `faults.py` therefore changes 64 runs to 1024.
- `03` keeps the numbers that the sequences have among the 1200.
- `operations.py` has each sequence under the name of its test in Go. The script also checks that Go reaches the level that the test wants.
- The cases of `04` by kind: `collapse` 100, `enough` 50, `level` 100, `trusted` 30, `tooltip` 40, `recommendation` 40, `decide` 60, `show` 25, `run` 55.
- The answers are those of Go, also where the Rust services give another one on purpose. This holds for some sequences of `02` and `03` and for some requests of `05`. [differences.md](../../../../docs/learnd/differences.md) lists each kind. The cases of `04` have none.

## HTTP requests

The requests are sent one after the other in the order of `id`, each on its own connection. All three services are started once, with empty storage. `tuning` has a new database. A request can therefore depend on the ones before. The three services share one storage: the requests 288 and 289 to `storage` read what `tuning` has stored for request 285, and `sync` reads what 217 and 218 have stored.

A line of the requests:

| Field | Value |
|---|---|
| `id` | 1 to 400 |
| `service` | `storage`, `sync` or `tuning` |
| `text` or `base64` | All bytes that are sent, with the request line, the headers and the body. `base64` if they are not UTF-8 |

Requests 1 to 300 have the frame that the agent and the services use: `HTTP/1.1`, the headers sorted, always `Content-Length`. Requests 301 to 400 have other request lines, `Host`, headers and lengths.

A line of the answers:

| Field | Value |
|---|---|
| `id` | That of the request |
| `status` | The status. With `continue`, that of the second answer |
| `content_type` | The header `Content-Type`, or `null` |
| `text` or `base64` | The body, without the parts of `chunked` |
| `continue` | `true` if `100 Continue` came first |
| `refused` | `true` if the HTTP library of Go has answered, and not the service. Such an answer has no `Date` |
| `close` | `true` if the answer has `Connection: close` |

The last three are only there if they are `true`. What is different in each run is `TIME`: the values of `timestamp`, `Timestamp` and `uptime` in JSON, and `LastModified` in lists of files.

## Tests

- `crates/oas-learn-core/tests/golden_files.rs` reads and writes each file of `01` to `03` that Go reads or writes.
- `crates/oas-learnd/tests/golden_tuning.rs` answers the cases of `04`, and counts those that need a storage or a database.
