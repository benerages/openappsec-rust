# Steps and answers

A sequence is a list of small steps: put a file, report a window, read bytes. The program `learning-oracle` runs the steps with the Go code of SmartSync, tag `v1.1.38-5` of its [public repository](https://github.com/benerages/openappsec-smartsync), and writes the answers. `oas-learnd-eval` generates sequences, runs them with the Rust code and compares.

```text
learning-oracle < steps.jsonl > answers.jsonl
```

All data in steps is made up. Tenants are called `T`, assets `A`, sources `1`, `2`, `3` or documentation addresses such as `192.0.2.1`.

[files](files.md) has the content of the files, [learning](learning.md) the rules. The cases of `tuning-oracle` are described at the end.

## Form

- One JSON object per line, in UTF-8, each line ends with LF. The order of the fields does not matter. Blank lines are not allowed.
- `id` is the number of the sequence, an integer from 1. All lines of a sequence follow each other. `step` counts from 0 without gaps.
- Besides `id` and `step`, a line has exactly one of the fields below. Any other field ends the program with exit code 1 and the number of the line.
- Each sequence begins with an empty storage and without locks. No sequence depends on another one, so an input can be split between two sequences.

| Field | Value | Answer line |
|---|---|---|
| `start` | `{"runs":64,"learn_all_paths":true}` | no |
| `put` | `{"path":P,"text":S}` or `{"path":P,"base64":B}` | no |
| `delete` | `{"path":P}` | no |
| `fault` | `{"on":O,"path":P,"kind":K}` | no |
| `wait` | `{"seconds":N}` | no |
| `sync` | `{"tenant":T,"asset":A,"type":Y,"window":W}` | yes |
| `read` | `{"kind":K,"text":S}` or `{"kind":K,"base64":B}` | yes |
| `never` | list of keys | yes |
| `ln` | list of integers from 1 | yes |
| `ln_sum` | `[first, last]` | yes |

```json
{"id":1,"step":0,"put":{"path":"T/A/Indicators/Confidence/remote/confidence.data","text":"{\"version\":1}"}}
{"id":1,"step":1,"put":{"path":"T/A/Indicators/Confidence/window_1_2/agent/data.data","base64":"H4sIAAAAAAAC/6uuBQBDv6ajAgAAAA=="}}
{"id":1,"step":2,"sync":{"tenant":"T","asset":"A","type":"Indicators/Confidence","window":"window_1_2"}}
{"id":1,"step":3,"read":{"kind":"state","text":"{}"}}
```

## Steps

**`start`** is only allowed as step 0 and may be left out. `runs` is the number of runs, see below. `learn_all_paths` is the setting `LEARN_ALL_PATHS` for the whole sequence. Without them, 8 and false.

**`put`** stores a file, or replaces it. `path` is the name in the storage, without `/` at the beginning. It is the name after decoding, so `T/a+b/...` is a file of the asset `a+b`. It has to be clean, as in [storage](storage.md#paths): `T//x` or `T/../x` end the program with exit code 1. `text` is stored in UTF-8, `base64` (standard alphabet, with padding) is for gzip and for bytes that are no text.

**`delete`** removes a file. It stands for a file that has expired. A missing file is no error.

**`fault`** makes the storage fail during the next `sync`, for every matching call of that one step. Several faults can wait for the same `sync`; a sync that finds its lock taken uses them up as well.

| `on` | `path` | `kind` `missing` | `kind` `error` |
|---|---|---|---|
| `get` | exact name of a file | not found. Lists contain the name, also if no such file was put | the storage reports an error, all attempts included |
| `put` | exact name of a file | – | nothing is stored, an error is reported |
| `list` | `T/A/Y/W/`, with `/` at the end | not found | an error is reported |

For `list`, the path names the window that the job asks for, with the decoded asset as in the names of files, also if the prefix in the address becomes another one.

**`wait`** moves the clock of the locks. A lock ends 300 seconds after it was taken.

**`sync`** reports a window and waits until all work is done, including the part that Go does in the background for a first sync. The answer has:

| Field | Meaning |
|---|---|
| `error` | the error text that the call returned, or `""`. Only empty or not empty is compared. Problems that are only logged, also those of a first sync, give `""` |
| `locked` | whether the lock of this tenant, asset, type and window is taken after the step |
| `written` | the files that this step stored, as `[path, encoding, value]`, sorted by path. `encoding` is `plain` or `gzip`, `value` is the JSON value in the file. A failed `put` is not in it |

**`read`** reads bytes like a file of this kind and gives what was understood:

| `kind` | File |
|---|---|
| `window` | learned values of a window, and data that waits |
| `state` | state of the levels |
| `trust` | trusted sources: window and state |
| `monitor` | sources of a window for the detection of scanners |
| `scanners` | state of the detection of scanners |
| `central` | centralised data |
| `decisions` | decisions of tuning |

The answer has `error` (`""` or `damaged`), `encoding` and `value`. `value` is what Go writes when it stores what it has read; in [files](files.md) this is the column "written again". With an error, there are no `encoding` and `value`.

**`never`** answers `value`, a list of booleans: is this key a path that is never learned?

**`ln`** answers `value`, a list of strings with 16 hexadecimal digits in lower case: the bits of the natural logarithm. **`ln_sum`** answers `value`, one such string: the checksum over all integers from `first` to `last`, as defined in [learning](learning.md).

## Storage of the oracle

- The storage is a map from name to bytes.
- A list gives all names that begin with a prefix, byte by byte; `T/A` also finds `T/A2/x`. The order is that of the real storage: names are split at `/` and compared part by part, by bytes. So `T/a/x` comes before `T/a.b`, and `T/a/x` before `T/a/x.1`.
- The real client of SmartSync puts names into an address, and the storage decodes it. The oracle does the same with `url.Parse`: for a file `http://storage/api` + path, of which the decoded path without `/api/` is the name; for a list `http://storage/api/?list-type=2&prefix=T/A/Y/W/`, of which the query field `prefix` is the prefix. If an address cannot be parsed, the call is an error. A list whose address has a space is answered with 400, which is an error too. For names made of letters, digits, `-`, `.`, `_` and `/` this changes nothing.
- Go code chooses gzip or plain when it stores. The oracle keeps this choice as `encoding`; it does not have to pack the bytes in the storage, but it reports a stored file as gzip when the same sequence reads it again.
- Attempts and waiting times of the client are not part of the oracle. A call works or fails.

## Answers

Each step with an answer gives one line, in the order of the steps:

```json
{"id":1,"step":2,"runs":8,"answers":[{"error":"","locked":true,"written":[["T/A/Indicators/Confidence/remote/confidence.data","gzip",{"version":1,"confidence_set":[],"confidence_levels":[],"last_window":14}],["T/A/ScannersDetector/remote/state.data","plain",{"LastMonitors":[{"Monitor":{}}]}]]}]}
{"id":1,"step":3,"runs":8,"answers":[{"error":"","encoding":"plain","value":{"confidence_set":null,"confidence_levels":null}}]}
{"id":2,"step":4,"runs":8,"answers":[{"in":[0,1,2,4,5,6,7],"error":"","locked":true,"written":[]},{"in":[3],"error":"failed","locked":false,"written":[]}]}
```

Go goes through its maps in random order. Therefore the oracle runs the whole sequence `runs` times, each time from an empty storage. `answers` has every different answer once, in the order in which they first occurred. With more than one, `in` lists the runs that gave it, counted from 0; the runs of all answers together are all runs. With one answer, `in` is left out.

Two answers are the same if their canonical forms are equal:

- fields of objects sorted by name;
- numbers compared as 64-bit floating point numbers, bit by bit;
- each list sorted by the canonical text of its elements, with repeated elements kept. The list `LastMonitors` keeps its order, because it is the order of the windows. So does the `value` of `never` and `ln`, where the place names the key or the number;
- `null`, `[]`, `{}` and a missing field are four different things;
- of `error`, only empty or not.

The oracle writes `value` in any order. Both the oracle and `oas-learnd-eval compare` use the canonical form for each comparison.

### Runs

Some orders are rare: a small map of Go starts at a random one of eight places, so one of the two orders of two entries may occur only once in eight times. Sequences whose result depends on an order need more runs. The chance to miss an order that has the chance p is (1 - p)^runs, and it should be below 1 in 1,000,000. In the last row one place matters in each of two `sync` steps, so p is 1/64, and 878 runs are needed. With 512 runs the order would be missing in 3 of 10,000 sequences. The files in `texts` that were recorded with 512 runs stay as they are.

| Sequence | `runs` |
|---|---|
| ordinary: no order matters | 8, `start` may be left out |
| `CentralizedData` together with a `fault` | 64 |
| values that differ only in white space at their ends, or keys with two endings such as `url#/a.html.#base64`; at most two `sync` steps that read or write them | 1024 |

### Comparison

The Rust code runs a sequence once. A sequence is

| Result | When |
|---|---|
| equal | every step has one answer and Rust gives it |
| order-dependent | at least one step has several answers, and there is one run whose answers Rust gives in all steps |
| listed | the difference belongs to an entry in `docs/learnd/differences.md` |
| unexplained | anything else |

If the answer to a step is missing or `runs` is smaller than the step 0 asks for, the comparison is incomplete. The same holds if the numbers in `in` are not all runs, each once, or if there are answers that belong to no step, or no sequence at all, and if the entry `asset-path` would have to explain a difference but cannot be tested. A line with more than 10,000 runs is refused.

Our answers come from our code, or with `--answers` from a file in the form of the oracle. If that file has several runs of a sequence, each of them needs a run of Go that gives the same in all steps. Both files can also be records of `play`, see below. The report names the sequence, the step, the file and the first place in its value that differs. Names that are data, such as sources, are only counted there.

The exit code is 0 if everything is equal or explained, 1 if a file cannot be read or written, 2 if the comparison is incomplete, 3 if something is unexplained, and 4 if only a consent is missing. If several hold, it is the first one of 1, 2, 3, 4.

An entry of the list of differences explains a step only if it is in the file, if its `Where:` has the word `files`, and if `compare` has a rule for it. Each rule changes the answer of Go as below. The result has to be equal to our answer, so the entry accounts for the whole difference of the step.

| Entry | Rule |
|---|---|
| `empty-list` | in the state of the trusted sources and in data that waits, `null` as `value` of a key or of a value becomes `[]`. The same holds for the answer of `read` for the kinds `trust` and `window`, which is what such a file has when it is written again. Nowhere else |
| `trim-order` | our level takes the place of a lower one of Go, for a value that is there with and without white space at its ends in the state that the step has read. That is the state of the agent if the own one has version 0. If the own one is missing, no state is read: it is empty, or that of the agent is copied as it is. Our level has to follow from the highest one of the group in the way in which the level of Go follows from its own one: both stay, both are lowered, or both have the same step. A value with white space can also have our level of the one without |
| `ending-order` | our level takes the place of a lower one of Go, for a value of a key with two endings, if it is our level of this value for the key without the last ending |
| `window-overflow` | both numbers in the name fit into 64 bits and the number of the window does not, and the state has no `last_window`: the file `window_0_1/msrv/carry-on.data` of the type, which only Go has stored, is left out. For `CentralizedData` this holds for both types with levels |
| `asset-path` | the asset, decoded once, has a space or one of `+`, `&`, `#`, `%`. Our code gives the same answers for the whole sequence with the asset `A`, apart from the names of the files. And it gives the answers of Go, or such that differ by another entry only, with a storage that uses the names of Go: those of [http](http.md#routes-of-sync) for a file and for a list. With `--answers` this cannot be tested, so these sequences are counted under a heading of their own, and the comparison is incomplete |

These entries matter here; [differences](../differences.md) has all of them and says how a program reads that file:

- `trim-order`: a file that lists `" a"` before `"a"`. Go then keeps the lower level of `"a"`, in every run. Rust takes the higher one.
- `window-overflow`: a window such as `window_9223372036854775807_1`. For Go it has the number -11, for Rust its name is unknown. If the state has no `last_window`, Go stores data that waits, Rust does not.
- `empty-list`: trusted sources have `"value": null` in files of Go where Rust writes `"value": []`. The same holds for a key without values in data that waits.
- `asset-path`: an asset with a space, `+`, `#` or `%25`, for which Go lists other names. An asset with `&` can have the same result in both.
- `limits`: a file or text over a limit. Go learns it, in Rust the job ends with an error.

## Playing the steps against services

`oas-learnd-eval play` turns the steps into the requests that an agent sends. A service has one storage for all sequences. So the tenant on the wire is the one of the step with the number of the sequence: `T` in sequence 17 is `T17`, in paths, prefixes and `X-Tenant-Id`. The record has `T` again, also in the keys of a list. An agent sends a small gzip file with each question for a file, and `play` does the same.

| Step | Requests |
|---|---|
| `put` | `PUT /api/<path>` with the bytes as body |
| `sync` | `POST /api/sync` with the body `{"assetId":"A","type":"Indicators/Confidence","windowId":"window_1_2"}`; then per learner `GET /api/T/A/Y/internal/lastModified.data`, which is answered with 404, then `GET /api/?list-type=2&prefix=T/A/Y/remote`, then `GET /api/T/A/Y/remote/confidence.data` (for trusted sources `remote/data.data`) |
| `read`, `never`, `ln`, `ln_sum`, `start` | none |
| `wait`, `delete`, `fault`, and a control character in a path or an asset | cannot be played: `play` ends with exit code 1 before the first request |

A learner is one of the types `Indicators/Confidence`, `Indicators/Trust`, `Type/Confidence`, `Type/Trust`. After a `sync` of `CentralizedData`, all four ask. Paths go into the request without encoding, as the agent sends them; `%2F` in an asset is sent as `%2F`, and the name in the storage then has `/`.

`play` writes one line per request. Texts that are no UTF-8 are in `base64` instead of `body`:

```json
{"id":1,"step":2,"request":"POST /api/sync","status":200,"content_type":"application/json; charset=UTF-8","body":""}
```

With `--tree DIR`, a line `{"id":1,"step":2,"tree":[["T/A/...","plain",{}]]}` follows after each `sync` once its work is done. It has all files below `T/`, in the form of `written`. A file that is no JSON has the value `{"base64":"..."}` with its bytes. Links are not followed. The work is done when the files have not changed for the time of `--settle`, 500 ms if it is not given, and after 30 s in any case. Without `--tree`, `play` waits for the time of `--settle` after each `sync`.

`compare` takes two such records as `--oracle` and `--answers`. The requests have to be the same. Status, `Content-Type` and body are compared byte by byte, except the values of `LastModified`, `Timestamp`, `referenceId` and `uptime`. A `tree` is compared like `written`, by its meaning. So is a state, that is the body of `GET /api/.../remote/confidence.data` and `.../remote/data.data` with status 200, because Go writes its lists in a random order. The entries for files hold for it too; status, `Content-Type` and encoding have to be the same.

## What `generate` mixes

`oas-learnd-eval generate --seed 1 --sequences 1000` gives each of these at least 20 times, except the kinds that need a fault. Another seed gives them about as often. The same seed gives the same bytes. With `--playable` there are only `put` and `sync`, and the asset is always `A`: the requests of Go for an asset with other characters differ from ours, and the entry `asset-path` is only for files.

| Group | Kinds |
|---|---|
| Windows | in order; late; the same again while the lock is taken; the same again after `wait` 300; a gap of 1 to 14 windows; over midnight (`window_1_11`, `window_2_0`); unknown names (`remote`, `window_1`, `window_x_1`, `window_9223372036854775807_1`); `abc_1_2` |
| Files | 1 to 6 agents; several parts (`data.data0`, `data.data1`); files put in different order; plain and gzip mixed; a file that is gone after the list; all files gone; no file at all |
| Counts | 0, 1, 2, 3, 4 and 9, 10, 11 sources; ratios next to 0.25 and 0.8; up to 100 sources; levels just below and above 100; values with an empty list of sources; keys without values |
| Decisions | for a parameter and for a source, in the spellings `parameterName`, `parametername`, `source`, `Source`; decisions other than `benign`; decisions that come and go within a sequence |
| Scanners | appear; are forgotten after five windows; are benign; a damaged and an unreadable state or window |
| State at the beginning | none; of the agent in `processed/` (without `version`, `second` not 0, never learned keys); `version` 0 and 1; gzip while the window files are plain; without `last_window`; damaged, one kind of file at a time |
| Types | all five that are learned: the four learners and `CentralizedData`, also with `{}`, `{"unifiedIndicators":null}` and without states; `ScannersDetector` and an unknown type |
| Names | assets with `/`, `+`, `%2F`, `#`, `&`; values that differ only in white space, listed in both orders; keys ending in `.html` and `.#base64`; spaces, Unicode, bytes that are no text; paths that are never learned |
| Settings | `learn_all_paths`, always with a path that is never learned in a window |

With `--faults`, one sequence in ten has one `fault` at a random place. These kinds need a fault and are counted only then, each at least 10 times: a file that is gone after the list, all files gone, a state or a window of the scanners that cannot be read, a failed write, a failed list.

`generate` does not make the following, because the storage of the oracle is a map and the types in Rust do not keep everything that a file can say:

- a name that is a file and a directory, such as `T/A/x` and `T/A/x/y`;
- a part of a path with more than 200 bytes, a path with more than 1 KiB or more than 32 parts, a zero byte in a name;
- a path that is not clean, or an agent called `msrv`. Data that waits is only put as `<window>/msrv/carry-on.data` for the types `Confidence`;
- assets with other special characters than `/`, `+`, `%2F`, `#` and `&`. `texts/09-names` has the others;
- in `monitor` and `scanners` files, indicators with other characters than letters, digits, `_` and `-`;
- in `scanners` files, a boolean other than `true`, or a window without `Monitor`;
- `last_window` below 0, from 1 to 11 or above 1,000,000 in a state, a window of day 0 such as `window_0_1`, and `second` above 2^53. So the entry `window-overflow` only occurs with a state without `last_window`;
- repeated fields (`texts/05-files` has them), and anything over a limit in [files](files.md#limits-of-the-rust-code);
- a damaged state of the levels or of trust together with `CentralizedData`, and an asset with `#` for `CentralizedData`. There the order of the parts would matter without a fault.

A sequence with `window_9223372036854775807_1` has it in its last `sync`. A state that lists `" a"` before `"a"` belongs to the last two `sync` steps. So a listed difference does not go on into many later steps.

## Small sequences

`tools/learnd-oracle/small/` has three sequences written by hand. The answers were computed by hand from the rules in [learning](learning.md).

| Files | Sequence | Result |
|---|---|---|
| `01-all-sources` | 3 of 3 sources send `x` | level 25 |
| `02-half-of-the-sources` | 3 of 6 sources send `x` | level 12.5 |
| `03-first-sync` | no state yet, but one of the agent with level 50; two windows with 3 of 3 sources each | the first window copies the state and does not count: 50. The second one counts: 75 |

Each has `.steps.jsonl` and `.answers.jsonl`.

## Examples of the texts

`tools/learnd-oracle/texts/` has the examples of [files](files.md), [learning](learning.md) and [tuning](tuning.md) in the same form. The answers come from the texts, and the oracle confirms them.

| Files | From |
|---|---|
| `04-logarithm` | the table and the checksums of the logarithm |
| `05-files` | reading: gzip, texts, fields, numbers, repeated fields |
| `06-never` | the table and the list of paths that are never learned |
| `07-learning` | steps of a level, windows, data that waits, scanners, trust, centralised data, locks, faults |
| `08-tuning` | collapse, enough events, levels, trusted sources, texts, decisions, routes, runs |
| `09-names` | the table of asset ids in [http](http.md#routes-of-sync). `services.py` plays the same sequences with the released images |

`build.sh` builds the oracles, `check.sh` runs them with both directories and compares. A directory without steps and cases counts as a failure. `services.py` asks the released images. `.github/scripts/learnd/02-oracle.sh` does all three, and checks that one wrong level is found.

## Cases of `tuning-oracle`

```text
tuning-oracle < cases.jsonl > answers.jsonl
```

It calls the Go code of the tuning service, tag `v1.1.38-3` of its [public repository](https://github.com/benerages/openappsec-smartsync-tuning). The database is replaced: a case has the rows that the queries would give. Everything else is the code of the service.

Each line is one case: `id`, an integer from 1; `runs`, which may be left out and is 8 then; and exactly one of these fields. Any other field ends the program with exit code 1. A field that is left out inside of a case is 0, `""`, false or empty.

| Field | Value | Answer |
|---|---|---|
| `collapse` | list of findings | the findings that stay, in their order |
| `enough` | `severity`, `count`, `requests` with `total`, `high`, `critical`. Without `requests`, Q6 has no row | boolean |
| `level` | `level`, `hours`, `requests`, `previous`, `web`, `ratio`, `suggestions` (list of severities), `decisions` (number), `trusted` (list of values), `wanted` | `{"level":N,"previous":N}` |
| `trusted` | list of values | number |
| `tooltip` | `level`, `hours`, `requests`, `previous`, `trusted`, `wanted` | `{"name":S,"text":S}` |
| `recommendation` | `level`, `suggestions` (list of severities), `missing_requests`, `missing_hours` (booleans), `mode`, `mitigation`, `policy` (text of the file) for the asset `A` | `{"number":N,"name":S,"text":S}` |
| `decide` | `asset`, `request` (the body), and the storage | `{"error":S,"written":{path:value}}` |
| `show` | `what` (`statistics`, `tuning` or `review`), `asset`, and the storage | `{"error":S,"body":value}`, with an error `null` |
| `run` | see below, and the storage | as `decide` |

- A finding has `kind`, `title`, `severity`, `count`, `sources`, `urls`, `attack_types`, `logs`, `asset_name`.
- The storage is `files`, an object from path to text, and the lists `fail_get` and `fail_put` with the paths for which it answers 500. It cleans the path of a request like the [real storage](storage.md#paths), so the names here are clean ones.
- `level` calls `readinessLevel` or `recoverReadiness`. The choice between them is made in the oracle, with the same condition as in a run; `run` goes through the whole code of the service.
- `run` has `now` (seconds since 1970, exact for the whole run), `assets`, `policy` (text of the file, may be left out), `findings` (asset to list of findings), `general` (asset to `count`, `urls`, `sources`, `elapsed`, `begin`, `requests`), `severity` (asset to `total`, `high`, `critical`), `exceptions` (list of `id`, `asset`, `last`, `hits`, `shared`) and `fail_query` (`tuning`, `general`, `severity` or `exceptions`).
- `general` is one row of Q3 together with the begin of Q4 and the number of Q5.
- The tenant is always `T`. A new UUID is written as `new`.

The answer has the form of the other oracle, but always with `value`:

```json
{"id":1,"runs":8,"answers":[{"value":true}]}
```

From the second run on, the findings come in another order, the same in each execution of the program. Here the order of a list counts, and numbers and texts are compared as they are. Of `error`, only empty or not.
