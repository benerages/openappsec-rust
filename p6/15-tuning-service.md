Task 15: the service `tuning`. Files, runs, routes and the CSV. Branch p6/15-tuning-service.
Start when phase-6 has no `Stub: learnd 09` and no `Stub: learnd 14` in crates/oas-learnd, and has crates/oas-learnd/tests/golden_tuning.rs. If one of them is missing, say so and stop.

Files: crates/oas-learnd/src/tuning/{mod,files,job,routes,csv}.rs; tuning/{db,query,event}.rs, only for "Additions to finished modules"; new crates/oas-learnd/tests/tuning_http.rs; tests/{golden_tuning,tuning_rules,database}.rs and tests/cases/mod.rs, only for what this task adds; new .github/scripts/learnd/15-tuning-service.sh.
Tasks 11 and 12 run at the same time: storage/, sync/, tests/process.rs, their tests and scripts. `Remote` can still be a stub; only the service test at the end needs it.

Texts: docs/learnd/behaviour/tuning.md, parts 1, 8 to 12 and "Limits"; http.md, "Routes of `tuning`" and "Requests of the tuning service"; steps.md, "Cases of `tuning-oracle`"; differences.md, the entries from collapse-order to settings-list, and utc-time, one-process, limits.

## Interfaces

In the code, to keep:
- `TuningRole::new(storage, TuningSettings, legacy, jobs)`, called within the runtime, and `stop`.
- event.rs: `rows(body, Form, &EventLimits) -> Result<Vec<Row>, EventError>`.
- collapse.rs: `collapse`, `enough`, `attack_types`, `Finding`, `FindingKind`, `SeverityCounts`.
- decide.rs: `TuneEvent::{read, write}`, `Lists`, `merged`, `decide`, `has_decision`, `suggestion`.
- level.rs: `next_level`, `learn_ratio`, `trusted_sources`. texts.rs: `level_tooltip`, `recommendation`, `LOG_COLUMNS`, `log_query`.
- db.rs and query.rs: `Database::new(settings, QueryLimits)`, and `async` `store`, `findings`, `general(now)`, `severities`, `exceptions`, `logs`. They write the lines for errors and slow queries themselves, so do not write a second one. `DbError::{Connect, NoTable, Refused, Lost, Time, Limit}`.
- settings.rs has `/configuration`, finished.

New: a trait for the calls of `Database` that this task uses, implemented by `Database` and by a double in the tests, and a public constructor of `TuningRole` that takes it and a clock. Tests are outside of the crate, so both have to be `pub`. A method can return a boxed future. Do not add a dependency for this.

Work on files, `rows`, `collapse`, `serde_json` of large files and the CSV runs on threads for work. The calls of the database are `async`; from a thread for work use a handle of the runtime. A clock that stands still in a test does not move on by itself while a thread for work is busy, so such a test moves it with `tokio::time::advance`.

## Additions to finished modules

Each with a test, and with the exact text for its entry in differences.md in the pull request:
- `QueryLimits` gets `bytes`, 64 MiB: the bytes of all texts that one call of `findings` or `exceptions` keeps. Over it is `Limit`.
- `3D000` while reading is `NoTable`, like `42P01`: there is no event yet. The logs of a suggestion are 404 then, and a run ends with its error as before, with one line at `info` and not as an error of the database.
- `eventTime` is checked before an event is stored: the queries read it as a time, so it has to be one that they can read: a date that exists, `T`, hours, minutes and seconds, and possibly a fraction. Otherwise the answer is 500, as for a time without its partition (`event-time`). `log.eventTime` and `agentLog.eventTime` give the column, so check the value of the column. The test a_time_without_milliseconds_needs_its_partition stays as it is.
- `EventLimits` gets `all_elements`, 200,000: the elements of all lists of known fields in one request. Over it is 413. `elements`, for one list, stays.

## Files

- Everything in part 9. A file is read whole, at most `Limits::unpacked_bytes` after unpacking and 64 MiB as it is stored; over it counts as "cannot be read". The reader of the confidence file and of the decisions is stricter than the core: a gzip file that is cut off, or has other bytes after its end, is an error here.
- `NaN` becomes `-100` in the bytes as they are stored, so not inside of gzip.
- `decisions`: `NotFound` for the name without `.plain` means that there are none. If that name cannot be read for another reason, or is damaged, it is an error, also if `.plain` was missing. Test each pair of states of the two files.
- `attributes.data` is kept as a JSON value, so that unknown fields stay at every depth. Its known fields are found without regard to case, and a field with another spelling is changed in its place and not added a second time.
- One lock for each asset, held from reading to writing: a run, a decision, the exceptions and the policy take it. The locks are kept only while somebody uses them. Nobody holds two of them. An `async` task does not hold one while it waits for the database.
- The writes of a decision: `decisions.data`, `decisions.data.plain`, `tuningEvents`, `tuningEventsDecided`, the last two as two writes of the file. After the first error the rest is not written, and the answer is 500. The same request again gives the state that it would have given at once.
- The asset comes from the request, decoded once, and is then taken literally: `StorePath::new` of tenant, asset and file name, without a second decoding. So `a%2Fb` stays as it is, and `app/shop` is `shop` in the directory `app`. The cleaned path has to begin with the tenant and at least one name of the asset, as in task 12; otherwise the file counts as one that cannot be read or written.

## A run

- Part 10, in its order. First all queries of steps 1 to 3, then the files.
- One run at a time. The lock for this and the place in `jobs` are taken before the first query, first the lock, then the place. The place is kept until the last file is written, as start.rs takes all places at the end. `stop` starts no new run, ends a running one between two assets, and does not close the semaphore, as `sync` uses it too.
- By schedule: the multiples of `interval` since 0001-01-01T00:00:00 UTC, no run at the start. The next time is calculated from the clock after each run, so that a change of the clock is seen. At most 30 minutes for one run. All assets.
- By request: `TuningSettings::time`, from the head on, with the waiting for the lock and the place. After it the queries end, no further file is written, and the frame has sent `late`.
- The findings of an asset are put into groups by kind and title once, and the decisions are looked up in a map by kind and title: the work is linear in the findings and the decisions.
- `now` is taken once for each run, and random numbers for the ids come in as an argument.
- An asset whose file cannot be written gives a line and the run goes on. The line at the end has the number of assets, suggestions and errors and the time, and no title.

## Routes

- `route` has the table of part 11 with method and path together; `rest` has the known paths with another method, 405, and below `/api/update-policy-crd` the check of the tenant first. With `legacy` off, that path is not known.
- The asset is one part of the path as it was sent. It is decoded once, with `+` as a space. A `/` in it is `%2F`.
- Errors are those of the two tables. `late` gives the 500 of the route, and for `statistics` the 200 with `notReady`. 413 comes from the frame, and from here for too many events, entries or elements.
- Events: `rows` first, then one `store` after the other, for a bulk too. The first error ends it with 500, and the events before it stay.
- A decision or a run has at most 8 MiB and 1000 entries. Statistics and suggestions have only the known fields.
- CSV: all rows are written into one `Vec` of at most 64 MiB, then the answer begins. So an error is a 500 and not a part of a file. At most 2 of these answers are made at a time; more wait within their time, and then get the 500 of the route. At most 4 bodies with events are read at a time in the same way.
- The user in `X-User-Id` and the body of a decision are not written into the log.

## Tests in tests/tuning_http.rs

With the double of the database, a storage in memory that can fail at a chosen call and can wait, and a clock of the test. These names are fixed:

- the_golden_tuning_requests_are_equal: the 67 requests of `05-http` with the service `tuning`, with 271 for `storage` before them, and the files that 288 and 289 read afterwards. `#[ignore]`, with a real database, run by the script. Differences: `decode-once` and `one-answer` for 264, `settings-list` if one shows up. The same requests without a database run in the ordinary test, as far as they do not need one: count them.
- an_asset_with_an_encoded_slash_is_found: `app%2Fx`, for each route.
- statistics_never_fail: each error of the storage gives 200 with `notReady`.
- no_suggestions_are_null_or_empty_like_in_go: the table of "Suggestions and review", and what a run writes.
- an_error_has_one_answer: `app%25zz` is the asset `app%zz` with one body.
- plain_is_read_first_and_written_last.
- the_learn_ratio_comes_from_the_file_of_the_agent: `.plain`, then without; `NaN`; a missing, damaged or cut gzip file is 0.
- a_slash_at_the_end_counts_only_where_go_removes_it: `process-table` and `POST tuning` remove one, `GET` does not.
- the_policy_route_reports_the_assets: 400 without a tenant, 500 with YAML, nothing is deleted, and the answer when the first or the last asset cannot be written.
- the_configuration_can_only_be_read: `POST` is 405. passwords_are_masked_in_the_configuration.
- three_writes_of_a_decision_repair_themselves: an error at each write, then the same request again.
- a_run_and_a_decision_do_not_lose_each_other: with the storage waiting between reading and writing, in both orders.
- a_failed_query_leaves_the_old_suggestions: each of the first three groups; no file is written. a_failed_query_for_exceptions_keeps_the_new_suggestions, with the answer 500.
- a_run_over_http_ends_after_its_time: 500 after 60 s of the clock, and later no file changes; by schedule it goes on, up to 30 minutes.
- two_runs_do_not_overlap; the second one by request is 500 after its 60 s.
- the_run_starts_at_midnight_utc; also for an interval of 90 minutes and of 5 hours, after a run that was longer than the interval, and none at the start.
- a_bulk_that_fails_in_the_middle_keeps_the_first_events.
- the_csv_is_equal: `<nil>`, each row of the table of values, one line feed without rows. a_csv_over_the_limit_is_500: rows and bytes, at the limit and one more.
- unknown_fields_of_attributes_stay, at every depth, after a run, a decision and the policy.
- the_events_have_their_limits: 1000 and 1001, 10,000 and 10,001 elements, 200,000 and 200,001 in all, 16 MiB, once for a single event and once for a bulk.
- a_run_ends_between_two_assets_when_it_is_stopped, and gives its place back.
- the_log_has_no_content: titles, sources, bodies, the user and the password of a test are in no line.

The recorded cases: tests/golden_tuning.rs and texts/08-tuning now also answer the 90 cases that are left: `decide` 10, `run` 55, `show` 25. Fill the double from the case (`findings`, `general`, `severity`, `exceptions`, `fail_query`) and the storage from `files`, `fail_get` and `fail_put`. Go is asked several times with the findings in different orders, and our answer is one of them. Then `left` is empty: change the numbers in the test and the comment next to it, and nothing else in the counts. Expected: 0 unexplained.

## Script

.github/scripts/learnd/15-tuning-service.sh:
1. starts `postgres:18-alpine` as 14-database.sh does, and runs the ignored test of tests/tuning_http.rs, on both architectures. The database of the ignored test is new.
2. runs `.github/scripts/service-test.sh` of github.com/benerages/openappsec-smartsync-tuning, commit a2fb84151faaf808f909516bb92213cf84d35bde (v1.1.38-3), unchanged, fetched as tools/learnd-oracle/build.sh fetches code. It takes an image: build one for the test only, `FROM scratch` with `$BIN/oas-learnd` and `ENV OAS_LEARND_ROLES=tuning`. It uses the released image of the storage and a database, and looks at suggestions, decisions, exceptions, the lines of the CSV, `/configuration`, at most 10 connections and the log. All lines have to say `ok`. If an image has no version for aarch64, the script says so there and does only step 1.
Step 2 needs `Remote`. Merge phase-6 into your branch when task 11 is there. If it is not there when all else is done, leave step 2 out, open the pull request and say that it is missing.
Containers get `--memory`, a tmpfs for their data and names that are used once; the script removes what it has started, also after an error.

## Limits

The table "Limits" in tuning.md, and those above. No fuzz target of its own: `event` has the events. If you write a reader for `attributes.data` or the policy, test it with every cut and with 10,000 levels of depth.
Slowest inputs to look at: 100,000 findings of one asset with 1000 decisions, 100,000 assets with one finding, a CSV of 100,000 rows with quotes only, `attributes.data` of 64 MiB, a bulk of 1000 events with one long list each. Measure the memory of a run and of a bulk of 16 MiB in a test program of its own.

Not part of this task: the client (11), the image (16), comparing two running services (17), the test of the agent with the decisions (19).

The pull request also says: the counts of the cases and requests (equal, order-dependent, per entry, unexplained), the lines of the service test, the time and memory of the largest run, and the exact texts for `event-time` and each other new or changed entry.
One commit: "Serve the suggestions".
