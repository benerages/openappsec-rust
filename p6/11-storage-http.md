Task 11: the storage over HTTP. The role `storage`, and the client for a storage in another process. Branch p6/11-storage-http.
Start when phase-6 has no `Stub: learnd 09` in crates/oas-learnd and has crates/oas-learnd-eval/tests/golden/README.md. If one of them is missing, say so and stop.

Files: crates/oas-learnd/src/storage/{routes,remote}.rs; storage/local.rs, only for "The end of an upload"; new crates/oas-learnd/tests/{storage_http,storage_memory}.rs; additions to crates/oas-learnd/tests/process.rs (nobody else has it now); new .github/scripts/learnd/11-storage-http.sh.
Tasks 12 and 15 run at the same time: sync/, tuning/, their tests and scripts. Both use `Storage` and `Remote::new` as they are in the code, so do not change the trait, `Attempts` or `StorageSettings`.

Texts: docs/learnd/behaviour/http.md, "Routes of `storage`", "Requests of the learning service", "Requests of the tuning service" and "Limits of the Rust frame"; storage.md; learning.md, "Paths" and "Storage over HTTP"; differences.md, the entries late-put, asset-path, many-parameters, utc-time, one-process, remote-tenant and limits.

## Interfaces

In the code, to keep:
- `StorageRole::new(Arc<Local>, StorageSettings { time, errors_code, put_bytes })`, and `Role::{route, rest, answer, late}` for it.
- `Remote::new(base, Attempts) -> io::Result<Self>` and `impl Storage for Remote`. An error of `new` ends the start with 78 (start.rs).
- `Local::{open, put, list, file}`, `StorePath::{new, from_agent, is_temporary}`, `path::decode`, which decodes once and gives `None` for a broken escape, and `StoreError`.
- `http::client::Client` of task 9: `get`, `get_once`, `put`, `Answer`, `ClientError`. Only this task uses it.

New, in storage/local.rs:

```rust
impl Local {
    /// Like `Storage::put`. `in_time` is asked last, when the file is complete and right before it gets its name.
    /// If it says no, the old file stays and the unfinished one is removed.
    pub fn put_in_time(&self, path: &StorePath, write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
                       in_time: &mut dyn FnMut() -> bool) -> Result<(), StoreError>;
}
```

`Storage::put` calls it with `true`. If another form works better, take it and say so.

## The role

- `route` knows `/api` and everything below it, for `GET` and `PUT`, also without a tenant: the answer is then the 400 with `1111-005`. `rest` has all other methods below `/api`: 400 without a tenant, else 405. So `POST /api/sync` belongs to `sync` if that role is active. Everything outside of `/api` is `None`: `/health` is another role, and the 404 comes from the frame.
- The path is `Request::target` up to the first `?`. `/api` in front counts before decoding, so `/api%2Fx` is not known here.
- `PUT /api` writes the file `api`. An invalid path is 404 for `GET` and 500 for `PUT`, see "Paths" in storage.md.
- A file is `ReplyBody::File` with what `Local::file` gives. Its bytes are never read into memory here. A file that is gone is 404 with an empty body and `ContentType::Json`; so is every empty answer except 405.
- The list is written directly into one `Vec`. Work and memory are linear in the list, whose limits `Local` has. The table of escapes in http.md holds for the bytes of the name.
- The query: pairs between `&`; a pair with `;` or with a broken escape in its name or value is left out; `+` is a space; the first `prefix` counts, also if it is empty. Read it without storing the other pairs.
- Errors: 500 has the number `{errors_code}-001`. The other two bodies always have `1111`. `referenceId` is `Request::trace`, in the 500 only; the other two have an empty one.
- `late` is the 503 of http.md with `ContentType::Text`. The time is `StorageSettings::time`. Route limits: `put_bytes` for `PUT`; what a `GET` brings is not read.
- Each error of `Local` except "not found" gets one line in the log with its kind, also `Limit` for a list or a name: `Local` writes no line itself. The name of the file may be in it, not more. Successful requests get no line at `info`.

## The end of an upload

The body is read, then the file gets its mode, permanent files are synced, and then it gets its name. The time can end in each of these steps. So the last question before the rename is whether the body still has no error: after the time, a read gives an error, also behind the end of the body (task 9). Then nothing is stored, the unfinished file is gone and the old file is still there. The same holds for a body over the limit (413) and for one that breaks off.

## The storage in another process

- One request for each call. `X-Tenant-Id` has the first name of the path or of the prefix (`remote-tenant`). `X-Trace-Id` and `X-Correlation-Id` have the same new random UUID, for all attempts of one call: `Storage` does not know which calls belong to one job. Give the text of a new entry `remote-trace` for this.
- The path goes behind the base with every byte escaped except letters, digits, `-`, `.`, `_`, `~` and `/`. The prefix too, in `?list-type=2&prefix=`. A `/` at the end of a path stays.
- Status 200 is the file or the list, 404 of a file is `NotFound`, any other status `Status(n)`. `ClientError::Timeout` is `Timeout`, the rest `Io`. An error of `write` is the error of the call, and it is not repeated.
- A list has the form that http.md shows: `Key` and `LastModified` in `Contents`. Read exactly this, in parts of the stream, without a library: the elements in this order, the five names of characters and the numbers `&#x..;` and `&#..;`. Anything else is an error of the kind `InvalidData`. The limits are those of `Local`: 100,000 entries, 64 MiB of paths. A time without the form of `utc-time` or with a zone other than `Z` is read too, as Go can write one.
- An answer for a file is a stream. If its body breaks off, or if it has fewer bytes than announced, `Attempts::Three` asks again, up to 3 attempts for the whole call. The new answer has to begin with the same bytes as those that the reader has given already: count them and keep one checksum of them (`std::hash`), read the same number again and compare. If they are not equal, the reader ends with an error. After a time-out there is no further attempt. With `Attempts::One` the reader ends with `UnexpectedEof`.
- A file has the limit `unpacked_bytes` of the reader that uses it, so none here. An empty body is a file without bytes.
- `new` accepts what `Client::new` accepts: `http://`, a host, a port and a path, and no user part. A `/` at the end of the base is removed.

## Tests in tests/storage_http.rs

With a server of the frame on a free port of 127.0.0.1 and a directory of the test. These names are fixed:

- the_golden_storage_requests_are_equal: the requests of `05-http` with the service `storage`: 276, sent in their order. Leave out 288 and 289, which read what `tuning` has stored, and count them. Status, `Content-Type` and body are equal, `LastModified` has its form. The table from `id` to the entry is that of tests/http.rs; do not copy it, but put it into a module below tests/ if both need it. A request that our frame refuses stores nothing, so 395 has the content of an earlier request: count it for `length-and-chunked`.
- a_missing_tenant_is_told_in_the_words_of_the_role: storage has JSON, `POST /api/sync` in the same process plain words. Use a small role in the test for `sync`, as task 12 may not be merged.
- put_answers_200_without_a_body; delete_is_405, also `POST`, `HEAD` and `OPTIONS`, and 400 without a tenant.
- the_first_prefix_counts: `+` is a space, broken pairs and pairs with `;` are left out, an empty first one lists everything, 10,001 parameters.
- local_and_remote_storage_behave_the_same: one set of tests for `&dyn Storage`, run with `Local` and with `Remote` in front of a `StorageRole`: put, replace, read, an empty file, a missing file, a list and its order, an empty list, a file below a file, a write that fails in the middle, a name of 4 KiB and one byte more, 33 names.
- a_name_with_special_characters_is_the_same_file_on_both_ways: assets with `+`, `&`, `#`, `%2F`, `%`, `?`, `;`, `<`, a space, `é` and 0xFF. A file that an agent has stored with its raw path is found by `Remote`, and the list gives the same names. For names with `?`, `%` and a space, which a raw path cannot have, compare `Local` and `Remote` only.
- an_upload_after_the_timeout_leaves_nothing: once in the middle of the body, once after its last byte and before the rename. Stop the upload at that place with a hook or a body of the test, not with a pause. The old file and its time are unchanged and `.unfinished` is empty. The answer is the 503.
- a_body_over_the_limit_leaves_nothing: the limit, one byte more, with a length and `chunked`.
- requests_are_repeated_as_in_the_table: a server in the test counts: 500 three times, 400 for `GET` once and for `PUT` three times, a broken connection, a list once, `Attempts::One` once. Clock and random numbers as in task 9.
- a_file_that_breaks_off_is_asked_again: after 0, 1 and 100,000 bytes; the second answer is equal, and one that begins in another way is an error; at the third time it is an error.
- a_list_of_another_form_is_an_error, also cut at every byte, and with one entry over the limit.
- the_log_names_each_error_once and has no part of a body.

tests/storage_memory.rs, a program of its own like crates/oas-learn/tests/memory.rs: the_memory_does_not_grow_with_the_file: `PUT` and `GET` of 64 MiB need less than 2 MiB more than those of 64 KiB, for `Local` and through `Remote`.

In tests/process.rs: a_stop_waits_for_an_upload: `SIGTERM` in the middle of a `PUT` with the role `storage`; the rest of the body comes, the answer is 200 with `Connection: close`, the file is there, and the program ends with 0. an_address_with_a_user_part_ends_with_78 for `RP_BASEURL`.

## Script

.github/scripts/learnd/11-storage-http.sh takes `.github/scripts/service-test.sh` of github.com/benerages/openappsec-smartsync-shared-files at the commit 1ea714833e6ca19dad477e3b58695fcf097ce62a (v1.1.38-4), fetched as tools/learnd-oracle/build.sh fetches its code, and runs it unchanged. It takes the name of an image. Build one for the test only: `FROM scratch`, `$BIN/oas-learnd`, `ENV OAS_LEARND_ROLES=storage` and the program as `ENTRYPOINT`. The official image belongs to task 16. The script checks writing, the list, the life of files, a full disk of 256 KiB and the log: at least one line at `info` and none at `debug`. All lines have to say `ok`. It runs on both architectures. Remove the image, the containers and the network at the end, also after an error.

## Limits

`PUT_BYTES` 64 MiB, a list 100,000 entries and 64 MiB of paths, a path 4 KiB and 32 names, 15 s for a request, 2 minutes for one attempt of the client.
Slowest inputs to look at: a list of 100,000 names of characters that are escaped, a query of 60 KiB with `&` only, a `PUT` in parts of 1 byte, a list in parts of 1 byte.
No fuzz target.

Not part of this task: jobs and locks (12), the routes of `tuning` (15), the image (16), comparing with the Go service over many requests (17).

The pull request also says: the numbers of the golden requests (equal, per entry, left out), the lines of the service test, the memory for 64 KiB and 64 MiB, and the exact text for `remote-trace` and for each other new entry.
One commit: "Serve the storage".
