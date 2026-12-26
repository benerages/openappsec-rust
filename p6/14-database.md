Task 14: the database of `tuning`. Connections, table, partitions, queries. Branch p6/14-database. Tasks 8 and 13 are merged.

Files: crates/oas-learnd/src/tuning/{db,schema,query}.rs; new crates/oas-learnd/tests/database.rs; new .github/scripts/learnd/14-database.sh; new tools/learnd-oracle/database/main.go; docs/learnd/behaviour/tuning.md, parts 3 and 4, if the database shows something else.
Do not change the other files of `tuning` or tools/learnd-oracle/{build,check}.sh. Tasks 6, 7 and 9 run at the same time.

Texts: docs/learnd/behaviour/tuning.md, parts 2, 3 and 4, "Numbers for the statistics" in part 10, "Limits"; differences.md, the entries large-numbers, no-request-row, attack-type-order and limits.

## Interfaces

In the code: `DatabaseSettings` in tuning/mod.rs (host, port, user, password, `warning_time`, `query_time`), `Row`, `Value` and `columns()` in event.rs, `Finding`, `FindingKind`, `SeverityCounts` and `attack_types` in collapse.rs, `LOG_COLUMNS` in texts.rs, `utc` in log.rs. New, for task 15:

```rust
pub struct Database { /* private */ }
impl Database {
    pub fn new(settings: DatabaseSettings, limits: QueryLimits) -> Self;             // opens no connection
    pub async fn store(&self, row: &Row) -> Result<(), DbError>;
    pub async fn findings(&self) -> Result<Vec<(String, Vec<Finding>)>, DbError>;    // Q1 four times and Q2, at the same time
    pub async fn general(&self, now: SystemTime) -> Result<Vec<(String, General)>, DbError>;   // Q3, Q4 and Q5, joined
    pub async fn severities(&self) -> Result<Vec<(String, SeverityCounts)>, DbError>;          // Q6
    pub async fn exceptions(&self) -> Result<Vec<Exception>, DbError>;                         // Q7
    pub async fn logs(&self, asset: &str, kind: FindingKind, title: &str, severity: &str,
                      each: &mut (dyn FnMut(&[Option<String>]) -> Result<(), DbError> + Send)) -> Result<(), DbError>;   // Q8
}
pub struct QueryLimits { pub rows: u32, pub log_numbers: u64 }                       // DEFAULT: 100,000 and 5 million
pub struct General { pub begin: i64, pub requests: i64, pub web_requests: i64, pub urls: i64, pub sources: i64, pub elapsed_hours: i64 }
pub struct Exception { pub id: String, pub asset: String, pub last_hit: String, pub hits: i64, pub shared_hits: i64 }
pub enum DbError { Connect, NoTable, Refused(String), Lost, Time, Limit }            // Refused: only the five characters of SQLSTATE
```

Lists are sorted by the asset, by bytes. An asset that is `NULL` is `<nil>`, and so is the name of an asset. `NoTable` is SQLSTATE `42P01`, which is a 404 for the logs of a suggestion.

## Rules

- **Values are always parameters.** The only parts of SQL that change are the four fixed variants of Q1 and the digits of a partition: year, month and day are read as numbers and written as numbers.
- `tokio-postgres` checks the kind of a parameter. So numbers and the four columns with a conversion go in as text and are converted in the SQL, `$n::text::integer`; PostgreSQL then refuses the same values as with Go. `eventTags` is the text of an array literal (part 2), `exceptionIdList` is `text[]`.
- One fixed `INSERT` names all columns, with `NULL` where there is no value.
- Session: `datestyle` and `extra_float_digits` of part 3 in the `options` of the connection. No time zone is set, the one of the server counts.
- The address is built with the methods of `Config`, not as a text, so that the password can have any character.
- What is missing is created as in the table of part 3, at most 4 times for one event. `3D000` appears when a connection is opened, not at the insert. The connection that creates the database names no database and is closed at once.
- The partition is made from `Row::partition_time`. Without it, or if it does not have the form of part 3, the result is an error. The name has the next day.
- A pool of your own with at most 10 connections. A connection that nobody used for 5 minutes is closed. Opening one takes at most 10 s.
- A connection goes back to the pool only if its work is done. If a call is dropped before its end, as with the 60 s of a request, or if `query_time` is over, the query is cancelled in the server (`cancel_token`) and the connection is closed.
- Rows of a query are read in parts of at most 1000 with `query_portal`, so that the limits hold before all is in memory. `log_numbers` counts over the five queries of one call of `findings`. Exactly the limit is allowed.
- If `log_ids` has a `NULL`, the finding has no numbers. Without a row in Q5, `requests` is 0. Sums stop at the largest number of 64 bits.
- A query that takes longer than `warning_time` gets a line with its name (`q1 url` to `q8`) and the time.
- The log and `DbError` never have the text of an error of PostgreSQL, as it can have a value. SQLSTATE, the name of the query and the kind are enough.
- Everything here is `async` and runs on the threads of the network without blocking them. Task 15 calls it from threads for work with a handle of the runtime.
- tokio has no macros: wait for several queries with `poll_fn`, or with tasks.

## Tests in tests/database.rs

With `#[ignore]`, run by the script. They share one server, so the script uses `--test-threads=1`, and each test begins without the database. These names are fixed:

- the_table_is_the_table_of_go: made by Rust and by the released image of the service. Compare names, types, order and partitioning in `pg_catalog`, also those of a partition.
- the_partition_has_the_name_of_the_next_day: `2026-12-25T10:00:00.000` gives `appsec_2026_12_26` with the bounds `2026-12-25` and `2026-12-26`; `2026-12-31` gives `appsec_2027_1_1`; `2026-01-08` gives `appsec_2026_1_9`; `2028-02-28` gives `appsec_2028_2_29`.
- a_missing_database_table_or_partition_is_created_once: two `Database` values with 8 events each at the same time, once from nothing, once without the table, once without the partition. All 16 rows are there.
- the_rows_are_equal_to_those_of_go: 2000 made-up events, sent to the released image and through `rows` and `store`. All columns of all rows and the partitions are equal. Among them each field of fields.tsv once, `agentLog` alone and next to `log`, 0 and empty texts, Unicode, quotes, and events that both refuse.
- each_query_gives_the_rows_of_go: Q1 to Q8 on 200 made-up sets of rows, with the server in UTC and in Europe/Zurich, against the Go code. Attack types are compared as a set. The sets are around the numbers in the queries: 2 and 3 sources, URLs and parameters; 7, 14 and 120 days; both severities; `NULL` in each column that is used. Times stay at least 10 minutes away from a bound, and away from half hours of age, because the two programs do not ask at the same moment.
- titles_with_quotes_and_backslashes_are_only_text: `'`, `"`, `\`, `%`, `$1`, `;`, `--` and a line feed, for the title, the asset and the severity in Q8, and stored in an event.
- a_time_without_milliseconds_needs_its_partition: `2026-12-25T10:00:00` is stored if the partition is there and is an error if it is missing. Also `T1:00:00.000`, a comma, two and four digits, `2026-02-29`, and an event with only `agentLog.eventTime`.
- the_four_converted_columns_are_equal: `exceptionIdList` with quotes and an empty list; `eventTags` `["a","b \"c\""]` and `[]`; `id` 7 and -7; `interfaceDirection` `"1"`, `" 1"` and `"x"`, of which the last is an error.
- a_number_over_32_bits_is_an_error: 2147483647 is stored, 2147483648 is not. Later events are stored.
- at_most_ten_connections: 100 calls at the same time, counted in `pg_stat_activity`; after a call that was dropped the count goes down again, and its query does not run on.
- a_lost_database_is_an_error_and_comes_back: end the connections with `pg_terminate_backend` and refuse new ones with `ALTER DATABASE ... ALLOW_CONNECTIONS false`, from a connection to the database `postgres`. After `true`, the next call works without a restart.
- a_result_over_the_limit_ends_the_run: small limits in the test; rows and numbers at the limit and one more.

Without a database:
- any_character_can_be_in_the_password: all of ASCII from 0x20 to 0x7E, `é`, a space at both ends. The script also uses such a password for its server.
- the_queries_are_those_of_the_text: the blocks `sql q1` to `sql q7` of tuning.md, without white space, are equal to the queries of query.rs.

## Go side and script

tools/learnd-oracle/database/main.go calls the Go code of the tuning service, tag v1.1.38-3, commit a2fb84151faaf808f909516bb92213cf84d35bde: `query.NewAdapter` with the driver of `lib/pq` and the queries of `internal/pkg/query/pg`. It gets the address of the server and prints what `TuneLogQuery`, `GeneralLogQuery`, `SeverityLogQuery`, `ExceptionsLogQuery` and `GetTuningLogs` give, as JSON. The code is not changed: build it as tools/learnd-oracle/build.sh does, with an overlay in `golang:1.27-alpine`, but in 14-database.sh, so that the other script does not get longer.

.github/scripts/learnd/14-database.sh:
- starts `postgres:18-alpine` as tools/learnd-oracle/services.py does, with `--rm`, `--memory 1g`, `--tmpfs /var/lib/postgresql`, a port of `127.0.0.1` that docker chooses, and names that begin with `learnd-14-` and are used once. One server with `-c timezone=UTC`, one with `-c timezone=Europe/Zurich`, and one more for the released image `ghcr.io/benerages/openappsec-smartsync-tuning:1.1.38-3`, because the name of the database is fixed;
- waits until the server answers over the network, runs the tests, and removes everything at the end, also after an error;
- the image and the Go program are for x86_64. On aarch64 the comparisons with Go do not run, and the script says which. All other tests run on both.

Tests get the addresses in variables. If one is missing, an ignored test fails with the name of the variable.

## Limits

100,000 rows for one query, 5 million numbers of logs for one call of `findings`, 5 min for a query, 10 connections. The time of a run and the size of a CSV belong to task 15.
Slowest inputs to look at: a finding with a million numbers, 100,000 findings, a text of 1 MiB in many columns. No fuzz target.

Not part of this task: files, routes, runs, the schedule and the CSV (15).

The pull request also says: the numbers of compared events and rows for each query and time zone, the time of an insert and of a package of 100 next to the Go service in the same run, what happens to a connection when a call is dropped, and which statements the pool sends that Go does not.
One commit: "Store events and ask for suggestions".

Notes from the review of task 13
- Tasks 8 and 13 are in phase-6. Use `super::texts::log_column(kind)` and `super::texts::capital(severity)` for Q8.
- `partition_time` is `Some("")` if there is a `log` without `eventTime`. This ends like a time without the right form.
- The repository is github.com/oas-waf/openappsec-rust. The Go services and their images stay under benerages.
