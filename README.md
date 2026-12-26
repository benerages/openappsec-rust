# openappsec-rust

A rewrite of the parts of [open-appsec](https://github.com/openappsec/openappsec)'s agent that process requests, in Rust.

**Work in progress: this does not protect anything yet.** Use [the C++ agent](https://github.com/benerages/openappsec-agent) until a release here says otherwise.

Goals, in this order:

1. Detect and prevent at least what the C++ agent does, with memory-safe code and fixed limits for size, depth and work.
2. Be faster.
3. Use less memory.

It is built and tested on amd64 and arm64.

## About the test data

A web application firewall has to recognise attacks, so the tests, the examples and the patterns contain short texts that look like attacks. They are artificial, they are only compared and searched, and nothing here runs them. Security scanners can report them all the same.

[SECURITY.md](SECURITY.md) says how to report a weakness or anything about this content.

## Build

`rustup` installs the toolchain named in `rust-toolchain.toml`. The programs are static and use no C libraries.

```sh
rustup target add x86_64-unknown-linux-musl  # or aarch64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

[CI](.github/workflows/ci.yml) lists the checks every change must pass.

## How it works

[docs/behaviour](docs/behaviour/README.md) describes what each decoder and each part of the engine computes, with tables and examples. [docs/differences](docs/differences/README.md) lists where this differs from the C++ agent on purpose. The model with the patterns is in [testdata](testdata/README.md).

## Measure a WAF

`oas-eval` sends recorded requests to a server and counts for each class how many it blocks.

The requests come from the public corpus of the [WAF comparison project](https://github.com/openappsec/waf-comparison-project). It is not part of this repository:

| File | SHA-256 |
|---|---|
| [malicious.zip](https://downloads.openappsec.io/waf-comparison-project/malicious.zip) (0.5 MB) | `131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b` |
| [legitimate.zip](https://downloads.openappsec.io/waf-comparison-project/legitimate.zip) (1.2 GB) | `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778` |

```sh
oas-eval import --set sqli --class sqli Malicious/sqli.json sqli.jsonl
oas-eval replay --target http://nginx --cases sqli.jsonl --connections 3 --block-status 403 --source-header X-Lab-Ip --out report.json
```

`import` writes one JSON object per line. Files can be joined with `cat`; `--first-id N` keeps the ids unique. `--set` names the site the requests belong to.

```json
{"id":1,"class":"sqli","site":"shop","method":"POST","uri":"/a?b=c","headers":[["Host","shop.example"],["X-A","1"],["X-A","2"]],"body":{"b64":"/w=="}}
```

URI, header names, header values and body are strings, or `{"b64": "..."}` when they are not UTF-8.

`replay` sends the bytes as they are, with these exceptions:

- It sets `Content-Length` itself and leaves out `Transfer-Encoding` and `Connection`.
- It adds `Host` when it is missing.
- With `--source-header`, every site gets a fixed address in `100.64.0.0/10`, and the header carries it. Requests without a site do not get the header.

In the report, `sent` includes `rejected` and `errors`, and the rate leaves both out:

- `rejected`: The server answered 400, 413 or 414. It did not accept the request, so the WAF may not have seen it.
- `errors`: There was no answer, or its status was 500 or more.

The block status counts as blocked, whatever it is. Every other answer counts as passed. The run is complete only if every request was sent and there were no errors. An incomplete run has `"complete": false` and ends with exit code 2.

## Compare with the C++ parsers

`compare` decodes inputs and compares the fields with the ones the C++ agent found in the same inputs:

```sh
oas-eval compare --oracle oracle.jsonl --cases cases.jsonl --allow docs/differences
```

Both files have one JSON object per line, in the same order:

```json
{"id":1,"parser":"urlencoded","chunks":["YT0x","JmI9Mg=="]}
{"id":1,"fields":[["YQ==","MQ=="],["Yg==","Mg=="]],"error":false}
```

The first line is a case. The second one is the answer, with path and value of each field. The parsers have the names of the tool in the agent's repository that writes the answers. Some need arguments, such as `"args":{"boundary":"Qg=="}` for `multipart`.

`decoder-cases` makes such cases from the requests that `import` writes:

```sh
oas-eval decoder-cases --limit 100000 sqli.jsonl cases.jsonl
```

It takes the query strings, form bodies and JSON bodies. A body counts as JSON because of its content type, or because it starts with `{` or `[`. Every input is there once as a whole and once in three pieces; empty and repeated inputs are left out. `--limit N` ends after N inputs.

The files in [docs/differences](docs/differences/README.md) list the differences that are intended. An input that hits a limit of the decoder is counted as `over a limit`; its fields up to there must be the same, or all of them if the input was malformed before the limit. Any other difference ends with exit code 3. If the only thing left is that somebody has to agree to a listed difference, the exit code is 4. An incomplete run, for example because an answer is missing, ends with exit code 2. The tests compare the inputs in `crates/oas-eval/tests/golden`; [testdata](testdata/README.md) says how they and the answers are made. The whole requests in the files `request*` come from [tools/golden/requests.py](tools/golden/requests.py) and [tools/golden/pieces.py](tools/golden/pieces.py). The first one also describes how to get the answers.

## Compare whole requests

`request_oracle`, a tool in the agent's repository, writes what the C++ code finds in whole requests. [request.md](docs/behaviour/request.md) describes both files and what must be equal.

The engine examines the URI, the headers and the body of a request. The tests compare it with the C++ agent for 6,692 requests in `crates/oas-eval/tests/golden`: 6,392 are equal, 272 differ only as [docs/differences](docs/differences/README.md) lists it, and 28 cannot be compared to the end.

```sh
oas-eval request-cases --held-out held-out.jsonl cases.jsonl requests.jsonl
request_oracle --data DIR < requests.jsonl > answers.jsonl
oas-eval compare-requests --oracle answers.jsonl --cases requests.jsonl --allow docs/differences --model waap.data --classes cases.jsonl
```

`request-cases` makes requests from the cases that `import` writes. The ids stay. Repeated requests are removed. A URI over 32,768 bytes or headers over 102,400 bytes are set aside. Both are counted. `--held-out FILE` writes a tenth of the requests to another file. It depends only on site and id, so it is the same on every run.

`compare-requests` needs the first line of the answers, which names the SHA-256 of `waap.data`. The model can be compressed with gzip. More options:

| Option | Meaning |
|---|---|
| `--policy FILE`, `--learned FILE` | exceptions and learned data, in the form of `policy.json` and `learned.json` in `crates/oas-eval/tests/golden` |
| `--classes CASES` | the cases that the requests were made from. The result then counts for each class what only Rust blocks |
| `--stage values`, `scans`, `scores`, `stage2` or `all` | compares up to this level. The default is `all` |
| `--sequence` | the state goes on from one request to the next, on both sides. The answers have to be made with `--sequence` too. Only the confidence `critical` is compared |
| `--replay scans` or `scores` | gives the inputs that C++ recorded to this step alone |

A run in which more than 1 in 10,000 requests has no usable answer is incomplete, and so is one that has compared no request at all. Requests over a limit of the engine, requests next to a threshold and requests that are equal but for doubtful joins are not equal. The line `not compared` has their number.

The first exit code that fits counts:

| Code | Meaning |
|---|---|
| 2 | the run is incomplete |
| 3 | there is a difference that is not listed, or a request that Rust lets pass because of an earlier difference |
| 4 | somebody has to agree to a listed difference |
| 5 | the run is complete, but some requests were not compared |
| 0 | all requests were compared, and every difference is listed |

With `--sequence`, a listed difference or a limit can change the state, and later requests then have other numbers. `other only because of the state` counts the ones that are the same with the state of C++. Their verdicts are still those with our own state. The state of C++ is computed again from what C++ found in each request, and its numbers are compared after each verdict, also the mean and the variance.

C++ records a long value in parts, and nothing marks the last one. The parts are joined up to the length of the value of Rust. `with joined parts of C++` counts these requests, because two values with the same name can look like the parts of one. A join is doubtful if the value needs fewer records: one for each 65,536 bytes that have begun. Then the last record can also be a value that Rust did not report. `with doubtful joins` counts these requests, whatever their result is, and names the first 20 ids. If nothing else differs, they are under `equal but for doubtful joins` and not under `equal`.

`apply-cases answers.jsonl inputs.jsonl` writes the distinct inputs of all scans, in the form of the golden file `apply`.

`judge` runs Rust alone, once without and once with one or more switches:

```sh
oas-eval judge --cases cases.jsonl --model waap.data --switch long-values=overlapping:64 --confidence high --state fresh
```

It prints the blocked requests of each class, the ids whose verdict the switch changes, and the CPU time. With `--state sequence` the state goes on from request to request, and each site is a client of its own. Several switches stand in one option, with commas between them. A wrong name or value of a switch lists the known ones.

`--from cpp` starts with the behaviour of C++. Without `--switch` it then measures all accepted improvements together. By default both runs have the accepted ones, and the second one has the switches in addition. The output begins with the settings of both runs.

## Run beside the C++ agent

`oas-agent` will judge copies of the requests that the C++ agent examines, and count where the two differ. It decides nothing, and nginx does not wait for it. The program does nothing yet. [observer.md](docs/behaviour/observer.md) describes what it computes, [ring.md](docs/behaviour/ring.md) and [messages.md](docs/behaviour/messages.md) how it gets the requests.

Only `crates/oas-ipc/src/region.rs`, which maps the shared memory, may use `unsafe`.

## Fuzz the decoders

The targets of the decoders cut an input into pieces and check that nothing crashes, that the result is the same as in one piece, and that the output stays within the limits. They need a nightly toolchain and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cargo +nightly fuzz run json -- -max_total_time=900 -dict=fuzz/json.dict
```

`cargo +nightly fuzz list` names all targets; those for the engine load the model. `inspect` and `scan` need the option `-len_control=0`, or a short run sees almost empty requests. CI runs each target for 60 seconds on a pull request and for 2 hours every night. Every finding first becomes a test.

## Measure the decoders

```sh
cargo bench -p oas-decode --target x86_64-unknown-linux-musl
```

This prints the CPU time for one input, without the time of what receives the fields. The workflow `Benchmark` does the same on amd64 and arm64. On the same amd64 machine, compared with the parsers of the C++ agent:

| Input | C++ | Rust |
|---|---|---|
| Query string, 33 bytes | 0.18 µs | 0.16 µs |
| JSON, 9 KB | 18.5 µs | 12.6 µs |
| JSON, 36 KB | 71 µs | 49 µs |

The C++ parsers were built with `-O2` on Alpine and called in a loop, with a receiver that only counts. Their trace messages were compiled out. `parser_oracle` cannot give these numbers, because reading and writing its lines takes most of its time. A receiver that copies every field into its own memory is slower on musl because of its allocator, so receivers should not allocate per field.

## License

Apache 2.0, see [LICENSE](LICENSE). Parts are ported from open-appsec, Copyright (C) 2022 Check Point Software Technologies Ltd.
