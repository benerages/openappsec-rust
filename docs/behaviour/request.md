# Inspecting a request

`inspect` takes a whole request and returns a `Report`: the best finding after the headers and at the end, the events and the gaps. It has no clock, no random numbers, no shared state and no input or output. The learned state is fixed for the request. The C++ sources are `Waf2Engine.cc`, `Waf2EngineGetters.cc`, `WaapScanner.cc`, `ScanResult.cc`, `UserLimitsPolicy.cc` and `ContentTypeParser.cc` in `components/security_apps/waap/waap_clib`, and `waap_component_impl.cc` one folder above.

How a value is taken apart is in `deep.md`, how one is scanned in `scan.md`, how it is scored in `score.md`, and the verdict in `verdict.md`.

Names of headers, prefixes and content types are compared in any case of ASCII letters.

## Order of work

1. `content-type`: type and boundary, see `header.md`. The boundary is used only for multipart.
2. URI, with the stage `url`.
3. Headers, sorted by the bytes of their names in lower case. The switch `HeaderValues` says which values of a repeated name are examined, see below.
4. First verdict (`best_after_head`).
5. Body.
6. Second verdict (`best`).

The values of a request are examined in this order:

| Order | Values |
|---|---|
| 1 | URL base; segment rescan |
| 2 | URL parameters in order |
| 3 | Headers by name: name, then value; cookies and referer parameters in order |
| 4 | Decision after headers |
| 5 | Body, depth first, in the order the decoders report |
| 6 | Final decision |

Within one value: first a decoded Base64 text that comes in addition, then the fields of the decoder, the pieces of a split or the value itself. A name comes before its value.

The result is the same for every way of cutting the body into pieces. Empty pieces change nothing. One budget counts the whole request, see `limits.md`. Only the input is counted apart: the decoders of the first layer can get up to `body_bytes`, 1 MiB, from URI and headers together, and as much from the body. So the length of the query and the cookies does not reduce the `body_bytes` that are left for the body. The other limits count both together.

## URI

`uri_parts(uri)` finds the first `?` or `;` at position `q`. It looks only up to the first NUL byte, so a URI with a NUL byte before both signs has no rest:

| Case | Base | Rest | Separator |
|---|---|---|---|
| nothing found | whole URI | none | |
| `q` is the last byte | before `q` | none | |
| `?` | before `q` | after `q` | `&` |
| `;`, then `[A-Za-z0-9_*-]*=` | before `q` | after `q` | the next `&` or `;` at or after the `=`, if it is not the last byte; else `&` |
| `;`, then anything else | whole URI | none | |

So `/a;b=1&c=2` has the base `/a`, the rest `b=1&c=2` and the separator `&`. `/a;x/b?c=1` is a base as a whole.

1. The base is a value with the location `url` and an empty name, unless it is empty.
2. The segments are examined, if the conditions below hold.
3. The rest goes to `UrlEncoded` with the separator, unless it is empty. The location is `url_param`. A rest that begins with a NUL byte is examined like any other, entry `query-nul`. Percent escapes are decoded if `is_url_encoded(rest)` and not `has_bad_utf8(rest)`, and `+` is not decoded. The values can be decoded later, one by one, as `select.md` says.

### Segments

This happens if there is a best finding, its score is not 0, its location is this stage, and none of its keywords begins with `/`.

1. Put the best finding aside. From here on every score counts, as with `any_score`.
2. Decode the percent escapes of the base if `is_url_encoded(base)`. `+` stays.
3. The parts between `/` are values. Their location is the stage, and their name is the name of the stage, such as `url`. One `/` at the start begins no segment: `/a/b` has the two segments `a` and `b`, and `//a` has an empty one and `a`.
4. If there is no `/` or a segment gives a finding: the finding put aside is the best one again, and those of the segments are dropped.
5. Otherwise there is no best finding. But if a limit was hit in the segments, the finding put aside stays: what was not examined does not refute it.

## Headers

| Name (whole, any case) | Action |
|---|---|
| `host` | not examined. With `CleanHeaders::None`: the value |
| `cookie` | see below |
| `referer` | see below |
| `authorization` | see below |
| `user-agent` | clean: nothing. Else the value from `without_agent_prefix` |
| `content-type` | clean: nothing. Else the value |
| other | clean: nothing. Else the name, if `name_is_harmless` is false, then the value |

The value of a header has the location `header` and the name of the header. An empty value is not examined. The name of a header is examined if `name_is_harmless` is false: as a value and with itself as its name.

"Clean", with the rules that the switch `CleanHeaders` names:

| Case | Clean |
|---|---|
| the model has a pattern for the name | if it matches, see `signatures.md` |
| `x-newrelic-id`, `x-newrelic-transaction` | if `base64::replace` leaves no text, and exactly one run was decoded or deleted |
| else | no |

With `CleanHeaders::None` no header is clean, also not the two of the second row, and `host` is examined like any other header.

**`cookie`** goes to `UrlEncoded` with the separator `;`, without decoding. The location is `cookie`. An empty header gives no value. White space before the name of a cookie does not belong to the name, so `a=1; b=2` gives `a` and `b`.

**`referer`** is handled like the URI, with the stage `referer`. The base includes scheme and host, and the parameters have the location `referer_param`.

**`authorization`**, by the start of the value:

| Start | Condition | Result |
|---|---|---|
| `bearer ` | no `.` after it | no value |
| | the text up to the first `.`, filled up with `base64::align` and decoded with `base64::replace`, is empty | the whole header value is examined |
| | the decoded text in lower case matches `"alg"\s*:\s*"none"` | fixed finding |
| | else | no value |
| `negotiate ` | the rest, filled up and decoded, leaves no text and is one run | no value |
| | else | the whole header value is examined |
| else | | no value |

The whole prefix `negotiate ` with its space is compared. Entry `negotiate-prefix`.

**Fixed finding:** location `header`, name of the header, text `<name>: <decoded text>` with the decoded text in lower case, score 9.0, keyword `alg:none`, attack type `JWT`. It has no scan, no exceptions and no events. If there is no best finding, it becomes the best one. Otherwise it is merged into it, as below, and the score stays.

### Repeated headers

Names that differ only in case are the same name. The switch `HeaderValues` has two values:

| Value | Examined |
|---|---|
| `Last` | the last value of each name, as in C++ |
| `Every` | each value, as if it were the only one of its name. The values of one name come in the order of the request |

- With `Every`, two equal values of one name are examined once, at the place of the first one. The bytes are compared as they are.
- The search for an equal value counts 32 bytes of work besides the length of the value, for each value of a repeated name. A value that equals the one before it is left out first and counts nothing. If the limit for work is hit in the search, the other values of this name are not examined, and the report has a gap for it.
- What needs one value for the whole request takes the last one with both values of the switch: the content type for the body, and host and referer for the key of the learned state.
- Each value that is examined counts as work like a header of its own. A request without a repeated name gives the same report with `Last` and `Every`.
- If more than one referer is examined, the best finding so far is put aside before each one, wherever it comes from. Afterwards it is the best one again, unless the referer gave a higher score. So the segments of a referer drop only its own finding. A single referer is examined as with `Last`.
- The best finding of an earlier `authorization` is put aside in the same way before the next value. So a token without a signature is not merged into it, and the higher score counts. The finding of another header is not put aside: the token is merged into it as with `Last`.

## Body

The body is one value with the location `body` and an empty name. The content type is used for three things: the boundary for multipart, the place of GraphQL for the types GraphQL and JSON (`select.md`), and the keywords of WBXML (`score.md`). The decoder is chosen from the content in all other cases.

Of a body that is decoded as multipart without an error, only the name and the data of each part are values. File names, the content type of a part and its other headers are not examined, and the report has no gap for them. This is `PartHeaders::Ignored`, the value of `Switches::CPP`.

With `PartHeaders::Examined`, file names and unusual headers of a part are values too. They have the location `body` and the names `<name of the part>.filename` and `<name of the part>.header`, and they come before the data of the part. A finding has this name. See `multipart.md`.

## Examining a leaf

Each leaf of `deep.md` goes through these steps. `depth` is 0 for a value of the request itself.

1. In `cookie`: a name that contains `fnserr`, `__fn1522082288` or `_fn_nsess` ends here (`OwnCookie`), and one that contains `_ga`, `_gid` or `_gat` too (`AnalyticsCookie`).
2. `x-chkp-csrf-token` in `cookie`, `header` or `body`: event `CsrfToken`. The steps go on.
3. In `cookie` at depth 0: a pair of equal quotes `"` or `'` around the value is removed.
4. Event `ParamHit`, unless an exception skips the field. The note `TypeSample` of the deep decoder becomes an event under the same condition.
5. `local_file_path` is the only learned type, and the value begins with `http://` or `https://` in lower case: a finding with score 10 and the keyword `url_instead_of_file`. The value is done.
6. The value is the text `08a80340-06d3-11ea-9f87-0242ac11000f`, or the note `XmlEntity` came from the XML decoder: a finding with score 10, the text `<!ENTITY` and the keyword `xml_entity`. The value is done. For the note, the trace gets a value with the text of this step and `SkipReason::FixedFinding`. The own values of the element follow.
7. Scan of the name, if one of the cases below holds. A suspicious name goes on to "From a scan to a finding".
8. Scan of the value, with the stage of the location and with `binary` and `split` of the leaf.
9. In `url_param`, if the scans of name and value both have keywords, the one of the name is merged into the one of the value.
10. A suspicious value goes on to "From a scan to a finding".

Steps 5 and 6 are left out if an exception ignores the field.

The name that step 7 tests and scans is the key of the leaf (`deep.md`), also for `name_is_harmless`. For `?q=aGVsbG8gd29ybGQ%3d` it is `q`, which needs no scan, and not `q.#base64`.

A long value has one leaf for each of its parts, and all of them have the same name. The name goes through step 7 and the steps after it for each part, but it is scanned only once: the scans of the last two names are kept, and an equal text in the same stage gets the same result. Names that differ are each scanned in full, also if they have a long start in common, as in a document with many fields under one long path. The limits `work_bytes` and `output_bytes` bound this, because each field counts its path as output and its full name as work. This holds also for a list whose items have one name, and for a value that is the same text as its name. The trace is told each result.

With `ValueWork::Bounded`, all scans of a request together have limits for work and for texts, and the scans of names have a smaller one for work, see `limits.md`. A scan gets the smaller one of its own share and of what is left. If no work is left, it ends at once as `Incomplete(Work)`, and the report has a gap for the value of the request. The names can use up only their own part, so the values are still scanned then. A scan of a name that was kept counts nothing. A value that is the same text as its name does not take the result of a scan that ended at a limit: it is scanned with its own share.

| The name is scanned if | Conditions |
|---|---|
| its encoding is unusual | key depth 2, `url_param`, `unescape(key)` differs from the key, and `is_url_encoded` is false for key or value |
| it is a segment | key depth 2, `url`, the name is not empty, and the key is not `url.id` |
| it has unusual bytes | depth 0, `cookie`, `referer_param`, `url_param` or `body`, and `name_is_harmless` is false |

## From a scan to a finding

1. Ask the exceptions for the field. The result is an id that ignores it, or a set of indicators that do not count.
2. `score_field` gives `score` and `score_unfiltered`. The event `Indicators` follows, unless the field is ignored. If `score_field` ends at a limit, the score is the highest that one of the keywords has alone, the list of scored keywords is empty, and the report has a gap. The findings before it stay.
3. If an exception ignores the field: event `ExceptionUsed` with its id and both scores. `FieldRule` has no id for an exception that only takes out indicators, so there is no event for it.
4. `score > 1.0`: event `Detection`.
5. The field is ignored, or it is part of a CSP report: no finding.
6. Otherwise the result is offered as the best finding.

The text of a finding is `Findings::unescaped`. If the name was merged into the value (step 9), the text is `<name>?<value>`, both unescaped, and the score comes from the united lists.

**CSP report:** the score is below 8, the location is `body`, the outermost decoder is JSON, and the key is `csp-report.blocked-uri` or `csp-report.script-sample`, or it is `csp-report.original-policy` and the text matches `default-src\s+[^\w]+.*report-uri\s+[^\w]+`.

### Exceptions

An exception has conditions on these keys:

| Key | Compared with |
|---|---|
| `paramName` | the name of the field, and the name in its filter key |
| `paramValue` | the value after `unescape` |
| `paramLocation` | the location |
| `url`, `hostName`, `method` | the request |
| `sourceIP`, `sourceIdentifier` | the client, as ranges of addresses |
| `indicator`, `keyword` | one keyword or pattern of the finding |

- Conditions can be joined with `and` and `or`, and a condition can be negated. Values are patterns that must match the whole text. A key without a value in the request does not match, also if it is negated.
- An exception with the action `ignore` and a condition on `indicator` does not ignore the field. The indicators that matched do not count for the score.
- If several exceptions apply to a field, all of them count: their indicators are united. Entry `exception-union`.
- An ignored field is scanned all the same. A field that is skipped (`FieldExceptions::skips`) is scanned and scored too, but teaches nothing: no `ParamHit` and no `TypeSample`.

Exceptions for the whole request (`accept`, `reject`, no log) belong to the verdict.

## The best finding

- A result is a finding if its score is at least 1.4 (as `f32`, so 1.399999976158142), or if every score counts.
- It becomes the best one if there is none yet or if its score is greater. Of two equal scores the first stays.
- Only the best finding goes to the verdict. The others leave their events.

**Merging `new` into `old`:** location and name become those of `new`. Keywords, regexes, patterns, parts and attack types are united without repeats. The text becomes `<new>?<old>`, or `<new>?<new>` if the old one is empty. The score and the filtered keywords stay those of `old`.

### Attack types

`Finding::attack_types` is a set, built as in `buildAttackTypes`:

1. The types of the names of all patterns of the finding, from `attack_types`. An unknown name gives `General`.
2. The keyword `xml_entity` gives `XML External Entity`, and `url_instead_of_file` gives `URL instead of file`.
3. The fixed finding has `JWT`.
4. `General` is dropped as soon as there is another type.

## Events and gaps

The report has the events in the order of the scans. Nothing is changed during the inspection; the caller applies them.

| Event | Content |
|---|---|
| `Indicators` | filter key and keywords, before anything is filtered |
| `ParamHit` | filter key |
| `TypeSample` | filter key and value |
| `Detection` | location, name and score |
| `ExceptionUsed` | id and both scores |
| `CsrfToken` | location and value |

A `Gap` has the location and the name of a value that was not examined completely, and a reason:

| Reason | Meaning |
|---|---|
| `Limit` | a limit was hit. The report is not complete |
| `SkippedContent` | the content of a file or of sensor data was skipped by a rule, see `skipped.md`. The report is still complete |

A finding from a value with a gap counts like any other.

- A gap for a limit has the location and name of the value of the request, not of the value inside it that hit the limit. Two gaps in a row are never the same.
- If the pairs of a query or a cookie end at a limit, the ones up to there are examined, and then the whole query or cookie as one value without a name.
- Each header and each segment of a path counts 4096 bytes of work besides its length, because it takes time also if it is empty.
- The name of each leaf counts as work, and so does its key for each time that an event gets it. After the limit for work, the other leaves are not examined.

## User limits

Limits of URI, headers, body, object depth and method are a policy. The caller checks them before or beside the inspection; they are no part of `inspect`.

| Limit | Exceeded if |
|---|---|
| URI | its length is above the maximum |
| headers | the sum of the lengths of all names and values is above the maximum |
| body | its length is above the maximum |
| object depth | more objects, arrays or elements are open at once than allowed |
| method | it is not one of the methods below, in upper case, and other methods are not allowed |

Methods: `GET` `POST` `DELETE` `PATCH` `PUT` `CONNECT` `OPTIONS` `HEAD` `TRACE` `MKCOL` `COPY` `MOVE` `PROPFIND` `PROPPATCH` `LOCK` `UNLOCK` `VERSION-CONTROL` `REPORT` `INDEX` `CHECKOUT` `CHECKIN` `UNCHECKOUT` `MKWORKSPACE` `UPDATE` `LABEL` `MERGE` `BASELINE-CONTROL` `MKACTIVITY` `ORDERPATCH` `ACL` `SEARCH` `MKREDIRECTREF` `BIND` `UNBIND`.

The verdict of the policy is `block` in prevent mode, unless an exception accepts the request.

## Comparison format

`oas-eval` compares whole requests with the answers of the tool `request_oracle`, which runs the C++ code. Both files have one JSON object per line, in the same order. Bytes are Base64.

A request:

```json
{"id":1,"method":"R0VU","uri":"L3NlYXJjaD9xPTE=","headers":[["SG9zdA==","ZXhhbXBsZS5jb20="]],"chunks":["YT1i"],"source":"192.0.2.1"}
```

| Field | Rule |
|---|---|
| `id` | unsigned number of 64 bits |
| `method`, `uri` | bytes |
| `headers` | names as sent, in order, repeats are allowed |
| `chunks` | the body in parts of 65536 bytes. No chunk means no body. Empty chunks are an error |
| `source` | address of the client, by default `192.0.2.1` |
| `source_identifier` | optional; takes the place of the address |

Unknown fields and wrong types are an error.

The first line of the answers describes the run. `oas-eval` refuses answers for another `waap.data`, which it compares by its SHA-256:

```json
{"tool":"request_oracle","format":1,"agent":"v1.1.38-8","arch":"x86_64","pcre2":"10.x","waap_data":"<sha256>","state":"fresh","isolate":"fork","char_signed":true}
```

Then one line for each request:

```json
{"id":1,
 "values":[{"stage":"head","rescan":false,"kind":"scanned",
   "location":"url_param","name":"cQ==","depth":0,"binary":false,"split":null,"flags":null,
   "value":"MQ==","skipped":false,
   "scans":[{"of":"value","input":"MQ==","suspicious":false,
     "keywords":[],"regexes":[],"patterns":{},"unescaped":"MQ==",
     "scored":null}]}],
 "best":{"head":null,"body":null},
 "stage2":{"head":{"threat":0,"final":0,"reputation":0,"fp_factor":0,"mean":0,"variance":0},"end":null},
 "limits":{"head":"inspect","body":"inspect","which":null},
 "verdict":{"critical":"pass","high":"pass","medium":"pass"},
 "blocked_at":{"critical":null,"high":null,"medium":null},
 "notes":[],"regex_errors":0,"error":null}
```

| Field | Content |
|---|---|
| `values` | all records in scan order. This order is part of the comparison |
| `stage` | `head`, `body` |
| `scans[].of` | `name` or `value` |
| `scans[].input` | the text that was scanned. For a cookie in quotes it is shorter than `value` |
| `scans[].scored` | `null`, or `{keywords, filtered, after_filter, pairs, parts, coefs, score, score_unfiltered, ignored, reported, accepted}` |
| `best.head`, `best.body` | `{location, param, sample, score, keywords, filtered, after_filter, pairs, parts, attack_types, origin}`; `null` if none |
| `best.*.origin` | index of the record it comes from, or `jwt` |
| `stage2.head`, `stage2.end` | threat 0 to 4, final score and so on |
| `verdict` | per confidence `pass`, `block` |
| `blocked_at` | `head`, `body`, `end` or `null` |
| `regex_errors` | number of pattern searches that ended with an error. A record with errors is not evidence for "nothing found" |
| `error` | `null`, or why there is no complete answer |

The lists `keywords`, `regexes`, `filtered`, `after_filter` and the keys and texts of `patterns` are sorted by bytes and keep repeated entries. `pairs`, `parts` and `coefs` are in their own order.

### The three confidences from one run

The answers come from a run with `critical`. `T1` is the threat after the headers and `T2` the one at the end:

| Case | Verdict for a confidence that blocks from `L` |
|---|---|
| a user limit was exceeded | block, where it was exceeded |
| `T1 >= L` | block at `head` |
| else `T2 >= L` | block at `end` |
| else | pass |

This holds for a new state for each request. For a sequence of requests with a state that goes on, each confidence needs its own run. The answers then have only one confidence, and `critical` is the one that is compared.

In a sequence the first line has `"isolate":"sequence"`. A run with exceptions has the SHA-256 of their file there, in `policy`; it has to be the same on both sides. If a user limit ends a request before a verdict, this verdict does not change the state.

### What must be equal

The first level that differs is reported, and later ones are not compared, because they follow from it.

| Level | Equal |
|---|---|
| `Values` | order, location, name and bytes of all values |
| `Scans` | suspicious or not; keywords, regexes and patterns as sorted lists with repeats |
| `Scores` | keywords, filtered and scored lists as sorted lists, pairs in order, scores within 1e-9 of their size |
| `Best` | location, name, text, keywords |
| `Stage2` | threat; final score, reputation and factor within 1e-9 |
| `Verdict` | block or pass for each confidence |

| Result | Meaning |
|---|---|
| `Equal` | all levels are equal |
| `DoubtfulParts` | no level differs, but records of C++ were joined to a value that needs fewer of them, see below. This is not equal |
| `Explained` | listed differences explain everything, see below |
| `Differs` | the first level that differs, and the place |
| `NearThreshold` | rounding decides about the threat: it differs, and the final scores of both sides are within 1e-9 of the same limit 1, 3 or 6 |
| `OverALimit` | Rust hit a limit |
| `Unusable` | the answer has an error, or a pattern ended with an error. This is never equal |

C++ records a long value in several parts, and nothing marks the last one. The parts are joined up to the length of the value of Rust. An empty record is the last part only if C++ has more empty records there than Rust has empty values. A value needs one record for each 65,536 bytes that have begun. If more were joined, the last one can also be a value of its own that Rust did not report. All parts with bytes need the same kinds of scans, of the name and of the value; otherwise `Scans` differs.

A request is `Explained` only if all of these hold:

1. The listed entries explain each difference in the list of values.
2. The inputs that C++ scanned give the same result in `scan` and in `score_field`. Only for the entry `score-key-nul` may a score be higher.
3. It is not a request that C++ blocks and Rust lets pass.

To check the first point, `oas-eval` finds the values of a request a second time, with code that uses neither `Deep` nor the inspection: once as Rust must have them, and once as C++ has them under the listed entries. Every record of both sides must be there, in the same order, and nothing else. Entries of single decoders can take part, because their differences show inside requests too. Each value of Rust is then given to `scan` and `score_field` directly. Findings, scores and the best finding, after the headers and at the end, must be exactly the recorded ones. Whether the segments of a path were examined and whether the request ended after the headers is taken from the records. For the segments it must be the same on both sides.

The kind of configuration does not change the verdict.
