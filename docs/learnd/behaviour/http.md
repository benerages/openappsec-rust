# HTTP of the learning services

This text describes the requests and answers of the three Go services, their environment, and what the agent sends. [storage.md](storage.md) has the rules for files. The work behind `/api/sync` is in `learning.md`, that behind the routes of `tuning` in `tuning.md`.

It was read from the source. `tools/learnd-oracle/services.py` has recorded a part of it with the released images: the general answers, the settings named there, the routes of `storage`, asset ids in paths, the time limits and the end with `SIGTERM`. It runs again on GitHub with each change. The states are:

| Name here | Repository | Tag |
|---|---|---|
| `storage` | openappsec-smartsync-shared-files | `v1.1.38-4` |
| `sync` | openappsec-smartsync | `v1.1.38-5` |
| `tuning` | openappsec-smartsync-tuning | `v1.1.38-3` |
| the agent | openappsec-agent | `v1.1.38-8` |

The router is chi 4.1.2, and the server is `net/http` of Go 1.27.

**Rust:** marks what `oas-learnd` does differently on purpose. A name such as `late-put` is an entry in the list of differences.

`T` is a tenant, `A` an asset and `storage.example.com` a host in all examples.

## Ports and roles

| Service | `SERVER_PORT` | `SERVER_ALTERNATIVE_PORT` |
|---|---|---|
| `storage`, `sync` | 80 | 8080 |
| `tuning` | 80 | not known |

Both ports have the same routes.

**Rust:** One process has one or more roles, set with `OAS_LEARND_ROLES`. All roles share the ports. `tuning` alone opens 8080 only if `SERVER_ALTERNATIVE_PORT` is set. The exact routes of `sync` and `tuning`, method and path together, are looked up first. All other paths below `/api` belong to `storage`:

| Request | Role |
|---|---|
| `POST /api/sync` | `sync` |
| `GET /api/sync` | `storage`: the file `sync` |
| `POST /api/v1/agents/events` | `tuning` |
| `GET /api/v2/assets/A/statistics` | `tuning` |
| `GET /api/T/A/remote/x` | `storage` |

If a role is not active, its routes are not known.

## Environment

The name of a variable is the key of the setting in capitals, with `_` for `.`.

- An empty variable counts as not set, in all three services.
- A duration has the form of Go: `4h`, `1h30m`, `5s`, `1.5s`, `100ms`. A number without a unit is an error, except `0`.
- An integer may also be written as in Go source: `0x50` is 80, `0120` is 80.
- **Rust:** a value that cannot be read ends the process with 78.

### All services

| Variable | Default | Meaning |
|---|---|---|
| `SERVER_PORT` | `80` | port. Go takes 80 for 0 and negative numbers |
| `SERVER_ALTERNATIVE_PORT` | `8080` | second port, not for `tuning`. Go takes 80 here too for 0 and negative numbers |
| `SERVER_TIMEOUT` | `15s`, `tuning` `60s` | time for one request |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `warning`, `error`; Go also knows `trace`, `fatal` and `panic`. Case does not matter |
| `ERRORS_CODE` | see below | first part of the error numbers |
| `ERRORS_FILEPATH` | file in the image | texts of the errors. **Rust:** they are in the code |
| `TRACER_ENABLED`, `TRACER_HOST` | `false`, `localhost:6831` | tracing. **Rust:** not available |

`ERRORS_CODE` is `1111` for `storage` and `108` for `sync`. `tuning` always uses `116`. In `storage` it changes the number in the answers with status 500. The bodies for the time limit and the missing tenant are made while the service starts and keep `1111`.

**Rust:** `SERVER_TIMEOUT` is for `storage` and `sync`. `tuning` has `OAS_LEARND_TUNING_TIMEOUT`, as its default is different.

### `storage`

| Variable | Default |
|---|---|
| `FILESYSTEM_DB_ROOT` | `/db/` |
| `FILESYSTEM_DB_TTL` | `4h` |

### `sync`

| Variable | Default | Meaning |
|---|---|---|
| `APPSEC_MODE` | set in the image | `standalone` or `stand-alone`. **Rust:** any other value ends with 78 |
| `SHARED_STORAGE_HOST` | none | host of the storage. The base address is `http://<host>/api` |
| `RP_BASEURL` | a placeholder. **Rust:** none | complete base address, used if `SHARED_STORAGE_HOST` is not set |
| `FLOCK_TTL` | `5m` | life of a lock |
| `FLOCK_ROOT` | `/tmp/cp/` | directory of the locks. **Rust:** not used, the locks are in memory |
| `LEARN_ALL_PATHS` | none | `true` in any case turns the list of never learned paths off, see `learning.md` |

### `tuning`

| Variable | Default | Meaning |
|---|---|---|
| `SHARED_STORAGE_HOST` | none | host of the storage, required |
| `SCHEDULER_TUNINGINTERVAL` | `24h` | time between two runs |
| `QUERY_DB_HOST` | `db` | database |
| `QUERY_DB_PORT` | `5432` | |
| `QUERY_DB_USER` | `postgres` | |
| `QUERY_DB_PASSWORD` | `pass` | as it is, not encoded for a URL |
| `QUERY_DB_SSLMODE` | `disable` | |
| `QUERY_TENANT` | a fixed id, see `tuning.md` | tenant for data of the storage |
| `QUERY_WARNINGTHRESHOLD` | `5m` | a longer query is a warning in the log |
| `TUNING_THRESHOLD_MINEVENTSCOUNT` | `50` | see `tuning.md` |
| `TUNING_THRESHOLD_MINRATIO` | `10` | **Rust:** new as a variable |
| `POLICY_PATH` | `/etc/cp/conf/local_policy.yaml` | local policy |
| `K8S_NAMESPACE` | none | **Rust:** ends with 78 if it is set with this role |

The database password is in no log line and in no answer.

**Rust only:** `OAS_LEARND_ROLES`, `OAS_LEARND_TUNING_TIMEOUT`, `OAS_LEARND_LEGACY_ROUTES`, `OAS_LEARND_LIMIT_<NAME>`.

If a role needs a storage and neither the role `storage` nor its variable is there, **Rust** ends with 78.

## Start, end and log

| Event | Go | Rust |
|---|---|---|
| start fails | exit code 1 | 78 for a wrong setting or a used port |
| one of two ports cannot be opened | `storage` and `sync` go on with the other one | ends with 78 |
| `SIGINT` | waits for open requests, at most 15 s | as `SIGTERM` |
| `SIGTERM` | ends at once, also with open requests, with exit code 143 | no new requests, running work ends, at most 10 s |

The log has one JSON object per line on the standard error output. The table has the fields of Go:

| Field | Value |
|---|---|
| `eventTime` | UTC with milliseconds, `2026-01-02T03:04:05.678Z` |
| `eventName`, `eventType` | `log`, `Code Related` |
| `eventAudience` | `Internal` |
| `eventAudienceTeam`, `eventFrequency` | empty texts |
| `eventLogLevel` | `debug`, `info`, `warning`, `error` |
| `eventPriority` | `Medium` |
| `eventSeverity` | `Info`; `High` for warnings; `Critical` for errors |
| `eventTags` | `[]` |
| `eventSource` | object: `eventTraceId`, `tenantId`, `agentId`, `issuingFunction`, `issuingFile`, `issuingLine`, `codeLabel`, `eventSpanId`, `eventId`, `fogId`, `fogType`; in `tuning` also `callingService` |
| `eventData` | object: the texts `eventMessage` and `stateKey`, and `messageData`, an object, `{}` without data |

**Rust:** the log goes to standard error too, also the line of a start that fails. So everything that reads the log of the containers today finds it at the same place, and standard output is free for the answers of commands. `eventLogLevel`, `eventSource` and `eventData.eventMessage` keep their place. No level writes keys, values, sources, bodies or paths of learned data (`log-lines`).

## Health

Both routes exist in all three services. They need no header.

`GET /health/live`, status 200:

```json
{"up":true,"timestamp":"2026-01-02T03:04:05.123456789Z"}
```

`GET /health/ready`, status 200:

```json
{"ready":true,"uptime":"1m2.345678901s","checkResults":{},"timestamp":"2026-01-02T03:04:05.123456789Z"}
```

- `timestamp` is RFC 3339 with up to nine digits. Zeros at the end are left out.
- `uptime` is a duration as Go writes it.
- `checkResults` is an empty object, as no service registers a check. With a check that fails, `ready` would be `false` and the status 503.
- `Content-Type` is `application/json; charset=UTF-8`.

**Rust:** one answer for the process, with the same fields. `oas-learnd health` asks for it and ends with 0 or 1.

## General answers

| Case | Status | `Content-Type` | Body |
|---|---|---|---|
| unknown path | 404 | `text/plain; charset=utf-8` | `404 page not found` and LF. `X-Content-Type-Options: nosniff` is set |
| known path, other method | 405 | none | empty, no `Allow` |
| `HEAD` on a route for `GET` | 405 | none | empty |
| a method other than `CONNECT`, `DELETE`, `GET`, `HEAD`, `OPTIONS`, `PATCH`, `POST`, `PUT`, `TRACE` | 405 on every path, before any check of a header | none | empty |

The router uses the path as it was sent, before percent-decoding. It does not clean it and never redirects:

| Path | Result |
|---|---|
| `/api%2Fx` | unknown path, 404 |
| `/api//T/A/x` | the file `T/A/x`, as the storage cleans the path |
| `//api/T/A/x` | 404 |
| `/health/live/` | 404 |
| `/` | 404 |

The path in all tables below is without the query.

## Routes of `storage`

Every request below `/api` needs the header `X-Tenant-Id`. This is checked first, also before the method. Without it, or if it is empty, the answer is 400 (for `HEAD` without the body):

```json
{"messageId":"1111-005","message":"Please add header X-Tenant-Id to your request","referenceId":"","severity":"High"}
```

| Request | Work | Answer |
|---|---|---|
| `GET /api`, `GET /api/` | list | 200 with XML |
| `GET /api/<path>` | read | 200 with the file, 404 with an empty body |
| `PUT /api/<path>` | write | 200 with an empty body |
| `PUT /api/` | write to the root | 500 |
| `PUT /api` | write | 200. The name of the file is `api`, in the root |
| `DELETE`, `POST` and others | | 405 |

`PUT /api` is the same in **Rust**. No client sends it. The file `api` can also be written with `PUT /api/api`, so a rule of its own would only be one more difference.

`storage` has no `/configuration`: 404.

All of these answers except 405 have `Content-Type: application/json; charset=UTF-8`, also the list, the files and the empty ones.

The path of the file is what follows `/api/`. It is percent-decoded once:

| Request path | File |
|---|---|
| `/api/T/A/x` | `T/A/x` |
| `/api/T/a%20b` | `T/a b` |
| `/api/T/a+b` | `T/a+b` |
| `/api/T/a%2Fb` | `T/a/b` |
| `/api/T/a%2520b` | `T/a%20b` |
| `/api/T/a#b` | `T/a#b` |

Status 500 has this body:

```json
{"messageId":"1111-001","message":"Internal Server Error","referenceId":"","severity":"High"}
```

`referenceId` is the first of these headers that is not empty: `X-Trace-Id`, `X-Correlation-Id`, `X-Request-Id`. Without one it is empty.

### List

`GET /api/?list-type=2&prefix=T/A/Indicators/Confidence/remote`

- Only `prefix` is used. `list-type` and all other names are ignored. Without `prefix`, everything is listed.
- If `prefix` appears more than once, the first counts.
- Pairs are separated by `&`. A pair with a `;` or with a broken percent escape is left out.
- `+` is a space, `%2B` is a plus.
- A query with more than 10,000 parameters, separated by `&` and also counted if they are empty, is as one without any. **Rust:** the number of parameters has no limit of its own. The first `prefix` counts, wherever it is; the limit of the head is enough (`many-parameters`).

The answer has no XML header and no LF at the end. It is written here on several lines:

```xml
<ListBucketResult><KeyCount>1</KeyCount>
<Contents><Key>T/A/Indicators/Confidence/remote/confidence.data</Key>
<LastModified>2026-01-02T03:04:05Z</LastModified></Contents></ListBucketResult>
```

An empty list:

```xml
<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>
```

These characters are replaced in `Key`:

| Character | Text |
|---|---|
| `"` | `&#34;` |
| `'` | `&#39;` |
| `&` | `&amp;` |
| `<` | `&lt;` |
| `>` | `&gt;` |
| tab, LF, CR | `&#x9;`, `&#xA;`, `&#xD;` |
| other control characters, U+FFFE, U+FFFF, each byte that is not UTF-8 | U+FFFD |

All others are written as they are.

### Time limit

The limit holds for every route of `storage`, also `/health`. The time to receive the body is part of it. After `SERVER_TIMEOUT` the answer is 503:

```json
{"messageId":"1111-002","message":"Service unavailable - request timeout","referenceId":"","severity":"High"}
```

Its `Content-Type` is `text/plain; charset=utf-8`. In Go, an upload can still be stored after this answer. **Rust:** it is not stored (`late-put`).

## Routes of `sync`

| Request | `X-Tenant-Id` |
|---|---|
| `POST /api/sync` | needed |
| `GET /learning/asset_data` | needed |
| `GET /configuration`, `GET /configuration/<key>`, `POST /configuration` | not used |

Below `/api` and `/learning` the header is checked before the route. Without it the answer is 400 with the body `missing tenant id`, as plain words, and `Content-Type: application/json; charset=UTF-8`. This holds for unknown paths there as well.

**Rust:** if `sync` and `storage` are in one process (`one-process`), the words are those of the role that owns the route: plain for `POST /api/sync`, JSON for all else below `/api`.

Errors have this body, with capitals in the names:

```json
{"Timestamp":"2026-01-02T03:04:05.678Z","Path":"/api/sync","Code":"500","Message":"Internal Server Error"}
```

`Code` is a text. For 400 the message is `Bad Request`. `Path` is the path after percent-decoding, without the query.

In all JSON answers of the three services, `<`, `>`, `&`, U+2028 and U+2029 in a text are written as `\u003c`, `\u003e`, `\u0026`, `\u2028` and `\u2029`. Bytes that are not UTF-8 become U+FFFD.

### `POST /api/sync`

```json
{"assetId":"A","type":"Indicators/Confidence","windowId":"window_20000_3"}
```

| Case | Answer |
|---|---|
| all three fields have a text | 200, empty body, at once. The work follows in the background |
| a field is missing, `null` or empty; the body is `{}` or `null` | 400 |
| the body is empty or not JSON, or it or a field has another type | 500 |
| the type is not known | 200, no work |

The names match without regard to case. Other fields are ignored. The answer says nothing about the result of the work. The work gets a new random UUID as its trace id.

**Rust:** two jobs run at a time and 256 wait. If the queue is full, the answer is 503 (`queue-full`).

### `GET /learning/asset_data`

The request has a JSON body with the same three names.

| Field | Rule |
|---|---|
| `assetId` | needed |
| `type` | may be missing: `^([A-Za-z]+(/[A-Za-z]+)?)$` |
| `windowId` | may be missing: `^((window_[0-9]+(_[0-9]+)?)\|(remote)\|(processed))$`. Only used together with `type` |

The service lists `T/A/`, `T/A/<type>/` or `T/A/<type>/<window>/`, reads all files, and answers 200:

```json
{"Files":[{"Filename":"T/A/Type/Trust/remote/data.data","Data":{}}]}
```

`Data` is the JSON of the file. A field that breaks its rule gives 400. No files, or any failure, gives 500.

### `/configuration`

`GET /configuration` answers with all settings as one JSON object. `GET /configuration/<key>` answers with one; the key matches without regard to case. `/configuration/` is the same as `/configuration`, and `/configuration/a/` is 404. An unknown key gives 404:

```json
{"messageId":"108-000","message":"Requested configuration key is not set","referenceId":"","severity":"High"}
```

The number is `108-000` for `sync`, where `ERRORS_CODE` changes it, and `116-000` for `tuning`.

**Rust:** these routes and `asset_data` only exist with `OAS_LEARND_LEGACY_ROUTES=on`, else 404. `POST /configuration` is then 405 (`read-only-configuration`), and only the keys of a fixed list are known (`settings-list`). Values whose key contains `password` are shown as `***` in every role (`masked-settings`).

### Requests of the learning service

This is how `sync` uses a storage over HTTP. The headers are `X-Tenant-Id`, `X-Trace-Id` and `X-Correlation-Id`. One attempt may take 2 minutes.

| Request | Attempts | Repeated after |
|---|---|---|
| `GET <base>/<path>` | 3 | a status from 500, a connection error, a body that breaks off. Not after a time-out |
| `PUT <base>/<path>` | 3 | every status except 200, also 4xx. Not after a connection error |
| `GET <base>/?list-type=2&prefix=T/A/<type>/<window>/` | 1 | none |

- The waits are 1 s and then 2 s for `GET` and `PUT`, each with 0 to 999 ms added at random.
- `404` for a file is "not found". For `GET`, every other status below 500 except 200 is an error at once.
- An empty body for a file counts as damaged data.

**How an asset id gets into the path.** Go writes the id into the address without encoding it. The storage then decodes it like any other path or query. The result of a job is recorded for all rows except `%20` and the last one:

| In the id | Go, path of a file | Go, prefix of the list | Rust, both |
|---|---|---|---|
| `+` | unchanged | a space | unchanged |
| `&` | unchanged | the prefix ends here | unchanged |
| `#` | the address ends here | the address ends here | unchanged |
| a space | unchanged | the job ends with an error | unchanged |
| `%20` | a space | a space | a space, decoded once |
| `?` | the path ends here | unchanged | the job ends with an error |
| a broken percent escape | the job ends with an error | the prefix is left out | the job ends with an error |
| a control character | the job ends with an error | the job ends with an error | the job ends with an error |

**Rust:** the local storage applies the same rule to the id, one decoding, so that both ways name the same file (`asset-path`). `remote` encodes the path and the prefix.

## Routes of `tuning`

| Request | Answer |
|---|---|
| `POST /api/v1/agents/events`, also with `/` at the end | 200 |
| `POST /api/v1/agents/events/bulk` | 200 |
| `GET /api/v2/assets/<asset>/statistics` | JSON |
| `GET /api/v2/assets/<asset>/tuning` | JSON |
| `POST /api/v2/assets/<asset>/tuning` | 200 |
| `GET /api/v2/assets/<asset>/tuning/review` | JSON |
| `GET /api/v2/assets/<asset>/logs` | CSV |
| `POST /api/v2/process-table` | 200 after the run |
| `POST /api/update-policy-crd`, also with `/` at the end | 200 |
| `GET /configuration`, `GET /configuration/<key>`, `POST /configuration` | as in `sync`; values whose key contains `password` are `***` |

`tuning.md` has the bodies. `X-Tenant-Id` may be missing. It is not used for events: their tenant is in the body, see below. Only `update-policy-crd` needs the header: without it the answer is 400 with `missing tenant ID`. The user of a decision is in `X-User-Id`.

The tenant of an event is its field `tenantId`. If that is empty, it is `k8sClusterId` of its source. If that is empty too, it is `local` for a single event and stays empty in a package. The events of a package are handled in their order, and the first one that fails ends the work with an error.

Errors have this body, with small letters in the names:

```json
{"timestamp":"2026-01-02T03:04:05.678Z","path":"/api/v2/assets/A/tuning","code":"404","message":"Tuning events not found"}
```

| Route | Case | Status | `message` |
|---|---|---|---|
| events | body cannot be read | 500 | `unexpected error handling reading body` |
| events | not JSON, or an empty package | 400 | `Failed to unmarshal log` |
| events | cannot be stored | 500 | `failed to process log` |
| assets | the id cannot be decoded a second time, see below. Not in Rust | 400 | `Bad Request` |
| `tuning`, `tuning/review` | none | 404 | `Tuning events not found` |
| `tuning`, `tuning/review`, `POST tuning` | other failure | 500 | `unexpected error` |
| `POST tuning` | body cannot be read | 500 | `unexpected error handling reading body` |
| `POST tuning` | not JSON | 500 | `unexpected error handling parse request body` |
| `logs` | no id of a suggestion | 400 | `missing tuning id parameter` |
| `logs` | id not known | 404 | `tuning id not found` |
| `logs` | other failure | 500 | `unexpected error` |
| `process-table` | body cannot be read | 500 | `unexpected error handling reading TuningTrigger body` |
| `process-table` | not JSON | 500 | `unexpected error handling Unmarshal TuningTrigger body` |
| `process-table` | no assets | 400 | `missing assets in request body` |
| `process-table` | the run fails | 500 | `unexpected error while process table in TuningTrigger` |
| `update-policy-crd` | failure | 500 | `failed to update crd policy` |

`statistics` answers 200 also without data, see `tuning.md`. The source has the errors `Statistics not found` (404), `MGMT asset not found` (400) and `unexpected error` (500) too, but with local management nothing leads to them.

The CSV answer has `Content-Type: text/csv` and no `Content-Disposition`.

**The asset in the path.** `<asset>` is one segment. It can be empty: `/api/v2/assets//statistics` is the asset with the empty id. A `/` in the id is sent as `%2F`:

| Segment | Asset |
|---|---|
| `app%2Fshop` | `app/shop` |
| `a%20b` | `a b` |
| `a+b` | `a b` |
| `a%2Bb` | `a+b` |
| `50%25` | `50%` |

Go decodes some ids a second time, so it answers the last line with 400 and the message `Bad Request`. Except for `logs`, the answer of the route follows in the same body. **Rust:** always exactly once (`decode-once`), and one answer (`one-answer`).

A path with a broken escape such as `app%zz` does not get to a route, in Go and in Rust: the frame answers 400 with the text `400 Bad Request`, see [Frame](#frame).

**Time limit.** After the limit of 60 s, Go cancels the work, and the handler answers. So `process-table` gives 500 with its message. A status 504 only appears if a handler writes nothing, and all handlers of `sync` and `tuning` write an answer.

### Requests of the tuning service

Every request to the storage is sent once and may take 2 minutes. If the event has no tenant, `X-Tenant-Id` has the fixed value `tenant`. The asset is percent-encoded as one segment, but the storage decodes it, so `app/shop` is a directory `app` with `shop` in it.

| Request | Path below `/api/` |
|---|---|
| `GET`, `PUT` | `<tenant>/<asset>/tuning/decisions.data` |
| `GET` | `<tenant>/<asset>/Indicators/Confidence/processed/confidence.data` |
| `GET`, `PUT` | `<tenant>/<asset>/Tokenizer/patterns.data` |
| `GET`, `PUT` | `svc/<SHA-1 of the asset in hexadecimal digits>/attributes.data` |
| list | `?list-type=2&prefix=svc/` |

The first three have a second form with `.plain` at the end. Reading tries `.plain` first and then the name without it. Writing writes the name without it first and then, if that succeeded, `.plain`. Both have the same bytes, and only status 200 is a success.

`tuning` also has a request with `DELETE`. The storage answers 405.

## Frame

**Rust** has its own frame for HTTP/1.1. The list says what `net/http` does and what the Rust frame does. Rust may be stricter, never more tolerant.

| Topic | Go | Rust |
|---|---|---|
| request line | method, target, version, separated by one space each | same |
| a space in the target | 400 | same |
| control characters or a broken percent escape in the path | 400 | same |
| `<`, `>`, `` ` ``, `#`, bytes from 0x80 in the path | kept as they are | same |
| a broken escape in the query | the pair is left out | same |
| target with `http://host` | accepted, the path counts | same |
| target that neither begins with `/` nor is absolute | 400 | same |
| `Host` | needed for HTTP/1.1, only once and well formed, else 400 | same |
| a version other than HTTP/1.x | 505 | 400 |
| size of the head | 431 above about 1 MiB or 500 header values | 400 above 64 KiB or 64 headers, connection closed |
| two equal `Content-Length` | accepted | 400 (`equal-lengths`) |
| two different `Content-Length` | 400 | 400 |
| `Content-Length` and `chunked` together | `chunked` counts | 400 (`length-and-chunked`) |
| `Transfer-Encoding` other than `chunked`, or `chunked` twice | 501 | 400 |
| `Transfer-Encoding` with HTTP/1.0 | ignored | 400 (`old-chunked`) |
| `Expect: 100-continue` | `100 Continue` when the body is read | same |
| another `Expect` | 417 | 400 |
| body of a `GET` | accepted and ignored, except for `asset_data` | same, up to 1 MiB, then the connection is closed after the answer |
| unread body | up to 256 KiB are discarded, else the connection is closed | see the limits |
| HTTP/1.0 | the connection is closed, except with `Connection: keep-alive` | same |
| LF or CRLF as the end of a line in the head | both | same |
| end of a line in a `chunked` body | only CRLF | same |

An error of the frame has a plain text as its body, `Content-Type: text/plain; charset=utf-8` and `Connection: close`. In Go it has neither `Date` nor `Content-Length`; the body ends with the connection. Bodies are for example `400 Bad Request`, `400 Bad Request: missing required Host header`, `431 Request Header Fields Too Large` and `Unsupported transfer encoding` (501). The answer 417 has an empty body and is otherwise an ordinary one with `Connection: close`. **Rust:** every request that the frame refuses gets 400 with the text `400 Bad Request`, with `Date` and `Content-Length`, and the connection is closed (`frame-status`).

Answers:

- `Date` is always there, except in the errors of Go's frame above.
- Go sends `Content-Length` if the body has at most 2048 bytes. Longer ones are sent `chunked`. **Rust:** every answer has `Content-Length`, also an empty one, and none is `chunked` (`always-length`).
- An empty answer has `Content-Length: 0`. The answer to `HEAD` never has a body, and Go sends no `Content-Length` with it if the handler wrote nothing.
- There is no compression and no `Content-Encoding`. A gzip file is sent as the bytes it has.
- There is exactly one space after the `:` of each header. The agent needs it.

### Limits of the Rust frame

A value of exactly the limit is still allowed (`limits`).

| Limit | Value | Answer |
|---|---|---|
| head | 64 KiB, 64 headers | 400, connection closed |
| decoded path | 4 KiB, 32 names | as an invalid path: `GET` 404, `PUT` 500 |
| `PUT` to the storage | 64 MiB | 413. Up to 8 MiB of the rest are read, then the connection is closed |
| body of `GET` | 1 MiB | connection closed after the answer |
| `/api/sync`, `asset_data` | 64 KiB | 413 |
| events | 16 MiB, 1000 events, 1 MiB for one text, 10,000 elements for one list | 413 |
| `POST tuning`, `process-table` | 8 MiB, 1000 entries | 413 |
| list | 100,000 entries, 64 MiB of paths | 500 |
| CSV | 100,000 rows, 64 MiB | 500 |
| connections | 256 | more wait in the operating system |
| time for the head | 10 s | connection closed |
| idle connection | 60 s | connection closed |

`OAS_LEARND_LIMIT_<NAME>` changes some of them: `HEAD_BYTES`, `HEADERS`, `CONNECTIONS`, `HEAD_TIME` and `IDLE_TIME` of the frame, `PUT_BYTES` and `EVENTS_BYTES`. The others in this table are fixed. `TEXT_BYTES`, `FILE_UNPACKED`, `JOB_MEMORY`, `JOB_FILES`, `JOB_TIME` and `QUERY_TIME` change limits of `sync` and `tuning`. `CONNECTIONS` can be at most 65,536 and `HEADERS` at most 1024; a larger number ends the start with 78 (`bad-settings`).

## What the agent sends

This is the agent with local management. It speaks HTTP without TLS to port 80.

| Variable of the agent | Default | Used for |
|---|---|---|
| `SHARED_STORAGE_HOST` | `appsec-shared-storage-svc` | files |
| `LEARNING_HOST` | `appsec-learning-svc` | `/api/sync` |
| `TUNING_HOST` | `open-appsec-tuning-svc` | events |

### Form of a request

```text
GET /api/T/A/Indicators/Confidence/remote/confidence.data HTTP/1.1
Accept-Encoding: identity
Connection: keep-alive
Content-Length: 25
Content-type: application/json
Host: storage.example.com
X-Tenant-Id: T

```

- The headers are sorted by name. `Content-Length` is always there. An `Authorization` header can be there and is ignored.
- A `GET` for a file has a body too: a small gzip file. It has no meaning for the storage.
- The path is written without any percent-encoding. The asset id can have any character. A path with a space is not a valid request line.
- `Content-type` is `application/json` for all bodies, also for gzip.
- The agent keeps its connection to a host open and uses it for the next request to the same host and port, one request at a time. The files and `/api/sync` go this way too. It makes a new connection if the old one was closed or if an answer did not come in time.
- If sending or receiving fails, the agent sends the same request a second time at once, on a new connection. So the same `PUT` or notice can arrive twice.

### What it needs in an answer

- `HTTP/1.1`, a space and three digits.
- One space after the `:` of a header.
- `Content-Length` or `chunked`. An answer with status 204 has neither.
- Only status 200 is a success. A 404 for a file means that there is no file.
- It reads the lists by the names `Contents`, `Key` and `LastModified`.
- Files with and without gzip. It looks at the first bytes, not at the headers.

It waits up to 10 s for the connection. An answer ends if no data came for 10 s, and after 600 s in any case. Uploads, and the reading of files for its own calculation, are tried three times with 5 s between them. If it cannot connect, requests to this host fail for 60 s before it tries again. After more than 10 failures it pauses the connection for 300 s. Status 429 pauses it for the time in `Retry-After`, or 60 s.

### Order of one learning window

A window is two hours by default. `<path>` is `T/A/<type>`; a double `/` in it is made one. `<type>` is one of `Indicators/Confidence`, `Indicators/Trust`, `Type/Confidence`, `Type/Trust`, `ScannersDetector` and, if it is turned on, `CentralizedData`.

The window is `window_<day>_<n>`: the days since 1970-01-01 and the number of the window within the day, both in UTC.

1. Upload, if there is new data. The types that end in `Confidence` write one or more parts and add the number of the part to the name. The others write one file:

   ```text
   PUT /api/T/A/Indicators/Confidence/window_20000_3/<agent>/<instance>/data.data0
   PUT /api/T/A/Indicators/Confidence/window_20000_3/<agent>/<instance>/data.data1
   PUT /api/T/A/Type/Trust/window_20000_3/<agent>/<instance>/data.data
   ```

   `<instance>` can be missing.

2. It waits 5 minutes for the other agents. As long as it knows no `LastModified`, it then also calculates a state of its own.

3. Notice, if step 1 has sent something:

   ```text
   POST /api/sync
   {"assetId":"A","type":"Indicators/Confidence","windowId":"window_20000_3"}
   ```

   The id in the notice has no `/`.

4. It waits 5 minutes, and then asks up to 10 times, once every 60 s. The first question is

   ```text
   GET /api/<path>/internal/lastModified.data
   ```

   No service writes this file, so the answer is 404. All other questions are

   ```text
   GET /api/?list-type=2&prefix=<path>/remote
   ```

   It compares `LastModified` of the first entry with the last one it knows, as text.

5. If the text is different, it reads the new state and is done:

   ```text
   GET /api/<path>/remote/confidence.data
   GET /api/<path>/remote/data.data
   ```

   The first name is for the types that end in `Confidence`, the second for those that end in `Trust`. After 10 questions without a change it calculates a state of its own.

For the services this means:

- The state must be visible within 15 minutes after the notice, when the last question is asked. The first list is asked for after about 7 minutes.
- An unchanged state that is written again must get a new `LastModified`.
- The first entry of the list has to be the state. The order in [storage.md](storage.md#listing) gives this.

At its start the agent reads the state in `remote` directly. It does not know the time of this state, so the first list after it counts as a change. `ScannersDetector` and `CentralizedData` have no fixed name for the state. They list `<path>/remote`, then `<path>/processed`, then `T/A/<instance>/<type>/processed`, until a list has an entry.

With the setting `backupLocalSync`, which is off by default, an agent also lists `<path>/<window>/`, reads all files in it except its own, and writes `<path>/processed/confidence.data` or `<path>/processed/data.data`.

### Other requests

| Request | When |
|---|---|
| `GET /api/T/A/tuning/decisions.data` | at the start and every 30 minutes |
| `POST /api/v1/agents/events` | one event, if packages are turned off |
| `POST /api/v1/agents/events/bulk` | up to 100 events, also metrics. This is the usual way, also for one event |
| `POST /api/update-policy-crd` | only in Kubernetes |
| `PUT /api/T/A/Monitor/window_<day>_<n>/<agent>/<instance>/data.data` | only with `appsec.sourceRequestsMonitor.enabled`, off by default. The windows are 10 minutes |
