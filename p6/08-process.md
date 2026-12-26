Task 8: the process. Settings, start, end, log, health. Branch p6/08-process.

Files: crates/oas-learnd/src/{main,config,log,health,settings}.rs; new crates/oas-learnd/src/start.rs, a module of the program (`mod start;` in main.rs, not in lib.rs); new crates/oas-learnd/tests/process.rs. No fuzz target and no script.
Tasks 3, 4, 5, 10 and 13 run at the same time. The module `storage` belongs to task 10. Do not wait for it.

Texts: docs/learnd/behaviour/http.md, from the beginning to the end of "Health", and "`/configuration`" below "Routes of `sync`"; storage.md, "Settings"; tuning.md, part 12; learning.md, "Limits"; differences.md, the entries one-process, start-checks, bad-settings, other-settings, stop-signal, log-lines, read-only-configuration and masked-settings. If something in http.md, tuning.md or differences.md has to change, name the lines in the pull request: other tasks work with these files.

What you use, as it is in the code: `http::{serve, HttpLimits, Role, Request, Route, Reply, ReplyBody, ContentType}`, `storage::local::Local::new(&Path, Duration)`, `storage::remote::{Remote::new(&str, Attempts), Attempts}`, `storage::routes::{StorageRole::new(Arc<Local>, StorageSettings), StorageSettings}`, `sync::{SyncSettings, JOBS}`, `sync::routes::SyncRole::new(storage, SyncSettings, time, legacy, jobs)` and `stop()`, `tuning::{TuningSettings, DatabaseSettings, Criteria}`, `tuning::routes::TuningRole::new(storage, TuningSettings, legacy, jobs)` and `stop()`. They are stubs with fixed signatures. main.rs is written once, against them, so that later tasks do not have to change it.

## What this task makes

```rust
// config.rs; no type here has Debug, because of the password
pub struct Config { pub level: log::Level, pub ports: Vec<u16>, pub legacy: bool, pub http: HttpLimits,
                    pub storage: Option<StorageConfig>, pub sync: Option<SyncConfig>, pub tuning: Option<TuningConfig>,
                    pub notes: Vec<&'static str> }              // lines for the log
pub struct StorageConfig { pub root: PathBuf, pub life: Duration, pub settings: StorageSettings }
pub struct SyncConfig { pub remote: Option<String>, pub settings: SyncSettings, pub time: Duration }
pub struct TuningConfig { pub remote: Option<String>, pub settings: TuningSettings }
impl Config { pub fn read(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, ConfigError>; }
pub struct ConfigError { pub variable: &'static str, pub problem: &'static str }
pub fn parse_duration(text: &str) -> Option<Duration>;
// log.rs, besides `Level` and `write`
pub fn set_level(level: Level);
pub fn line(level: Level, now: SystemTime, message: &str) -> String;
pub struct Utc { pub year: i64, pub month: u8, pub day: u8, pub hour: u8, pub minute: u8, pub second: u8, pub nanos: u32 }
pub fn utc(time: SystemTime) -> Utc;
// health.rs
pub struct HealthRole; impl HealthRole { pub fn new() -> Self; }
pub fn live(now: SystemTime) -> String;  pub fn ready(now: SystemTime, uptime: Duration) -> String;
pub fn ask(port: u16, time: Duration) -> bool;
// settings.rs
pub struct SettingsRole; impl SettingsRole { pub fn new(variable: &dyn Fn(&str) -> Option<OsString>, sync: bool, tuning: bool) -> Self; }
```

Tests cannot set variables of their own process, since that needs unsafe code. This is why `read` gets a function. The whole program is tested as a child process with `env!("CARGO_BIN_EXE_oas-learnd")` and `env_clear()`.
`utc` is for later tasks too: `Date`, `LastModified`, the name of a partition. It has no dependency and is right for all days from 1970-01-01 to 9999-12-31, also for leap years.

## Settings

An empty variable counts as not set. Only the variables of roles that are on are read, besides those of all services. A value that cannot be read, or is out of its range, ends the start with 78 and one line with the name of the variable and what is expected. The line never has the value.

| Variable | Default | Allowed |
|---|---|---|
| `OAS_LEARND_ROLES` | all three | names of `storage`, `sync`, `tuning`, separated by commas, spaces around them allowed. Any other or empty name is an error, a repeated one is not |
| `OAS_LEARND_LEGACY_ROUTES` | `on` | `on`, `off` |
| `SERVER_PORT`, `SERVER_ALTERNATIVE_PORT` | 80, 8080 | whole numbers up to 65535; 0 and negative ones are 80, as in Go. With only `tuning`, the second one is opened only if it is set. Two equal ports are opened once |
| `SERVER_TIMEOUT` | `15s` | time of `storage` and `sync` |
| `OAS_LEARND_TUNING_TIMEOUT` | `60s` | time of `tuning` |
| `LOG_LEVEL` | `info` | see http.md. `trace` is `debug`; `fatal` and `panic` are `error` |
| `ERRORS_CODE` | 1111 for `storage`, 108 for `sync` | a text |
| `FILESYSTEM_DB_ROOT`, `FILESYSTEM_DB_TTL` | `/db/`, `4h` | |
| `APPSEC_MODE` | none | with `sync`: `standalone` or `stand-alone` |
| `SHARED_STORAGE_HOST`, `RP_BASEURL` | none | without `storage`: `sync` needs one of them, and the first one goes first, as `http://<host>/api`. `tuning` needs `SHARED_STORAGE_HOST`; `RP_BASEURL` is not enough for it. With `storage` both are passed over, with one line in the log |
| `FLOCK_TTL` | `5m` | |
| `LEARN_ALL_PATHS` | off | `true` in any case turns it on, any other text is off |
| `QUERY_DB_HOST`, `_PORT`, `_USER`, `_PASSWORD` | `db`, 5432, `postgres`, `pass` | the password has any characters |
| `QUERY_DB_SSLMODE` | `disable` | only this |
| `QUERY_TENANT`, `QUERY_WARNINGTHRESHOLD`, `POLICY_PATH` | see tuning.md | |
| `SCHEDULER_TUNINGINTERVAL` | `24h` | |
| `TUNING_THRESHOLD_MINEVENTSCOUNT` | 50 | a whole number from 0 |
| `TUNING_THRESHOLD_MINRATIO` | 10 | a finite number above 0 |
| `K8S_NAMESPACE` | none | ends with 78 if it is set with `tuning` |

- Limits, each with the default of the constant in the code: `OAS_LEARND_LIMIT_` and `HEAD_BYTES`, `HEADERS`, `CONNECTIONS`, `HEAD_TIME`, `IDLE_TIME` (`HttpLimits`); `PUT_BYTES` 64 MiB; `EVENTS_BYTES` 16 MiB; `TEXT_BYTES`, `FILE_UNPACKED`, `JOB_MEMORY`, `JOB_FILES` (`Limits`, for `sync` and `tuning`); `JOB_TIME` 120 s; `QUERY_TIME` 5 min. All are above 0. The limits that have no field in a type of settings yet stay constants of their modules.
- Every duration above has to be more than 0. A duration has the form of Go: a sum of decimal numbers, each with one of `ns`, `us`, `µs`, `μs`, `ms`, `s`, `m`, `h`. The only text without a unit is `0`. One `+` at the beginning is allowed, as in Go.
- Whole numbers may be written as in Go source: `0x50` and `0120` are 80. `QUERY_DB_PORT` is decimal.
- `TRACER_ENABLED`, `TRACER_HOST`, `ERRORS_FILEPATH` and `FLOCK_ROOT` are not used. If `TRACER_ENABLED` is `true`, one line in the log says that there is no tracing.

## Start and end

1. `oas-learnd health` only reads `SERVER_PORT`, asks `127.0.0.1` for `GET /health/ready` with `std::net::TcpStream` and ends with 0 for status 200, otherwise with 1, also if there is no whole answer within 5 s or `SERVER_PORT` cannot be read, because Docker knows only 0 and 1 here. Any other argument ends with 78 and one line about the use.
2. Read the settings, set the level of the log, then open the ports, then build the roles, in this order. So a used port is known before anything touches the storage. A listener is on `[::]` and takes IPv4 too. If the system has no IPv6, it is on `0.0.0.0`.
3. `Local::new` fails: 78, and the line has the directory and the command that helps: `chown -R 10003:10003 <directory>`, as 10003 is the user of our image.
4. One runtime with 2 threads for the network. Work runs on the threads for blocking work of tokio, at most `connections + 32` of them, so that each connection can have one and jobs and queries have theirs.
5. One `Local` for all roles, if `storage` is on. Otherwise a `Remote` for each role: `Attempts::Three` for `sync`, `Attempts::One` for `tuning`. `sync` and `tuning` share `Arc<Semaphore>` with `JOBS` places.
6. The order of the roles for `serve` is health, `tuning`, `storage`, `sync`, settings. `serve` asks for a route in this order: `tuning` has exact paths, `storage` has the rest below `/api` without `POST`, and the words for a missing tenant below `/api` are those of `storage`. Settings only if `sync` or `tuning` is on and the legacy routes are too. Write the reason at the list.
7. `SIGTERM` and `SIGINT` do the same: `true` into the channel of `serve`, `stop()` of `sync` and `tuning`, then wait for `serve` for at most 9 s. `docker stop` waits 10 s, so everything is over before. Then `Runtime::shutdown_background`, because dropping a runtime waits for its blocking threads without an end. The exit code is 0. If work was left, one line says so. A second signal during this time ends at once.
8. An error of `serve` ends with 1 and a line.
9. A panic hook writes one line with file and line of the source, and not the message of the panic, as it can have content. Requests and jobs catch their panics themselves in later tasks.

start.rs has the steps 5 to 7 in a form that a test can use: the futures for the server and the signal come in as arguments.

The log goes to standard error, one JSON object per line, with all fields of the table in http.md in every line. Texts that we do not have are `""`, `issuingLine` too. `eventTime` has three digits for milliseconds. One line is one call of `write`. The start writes a line with the version, the roles and the ports.

`health::HealthRole` has exactly `/health/live` and `/health/ready` for `GET`. `rest` gives 405 with an empty body for other methods. `ready` is always true once the process serves. It asks neither the database nor a storage in another process.

`/configuration` is as in http.md and tuning.md. With `tuning` it is the object of part 12. With `sync` it is, with keys in lower case, `errors` (`code` 108, `filepath`), `flock` (`root` `/tmp/cp/`, `ttl` `5m`), `log`, `rp` (`baseurl` `http://<s3-bucket>/`), `server` (`alternative_port` 8080, `configurationserver`, `port` 80, `timeout` `15s`) and `tracer`. Go also shows `kafka` and `redis`; they are not ported. With both roles it is one object with the keys of both, and those of `sync` go first. The number of the error is 108 (or `ERRORS_CODE`) with `sync`, else 116. Only the listed keys are known, any other one is 404.

## Tests

In tests/process.rs, the one about the signal in start.rs. These names are fixed:

- durations_have_the_form_of_go: `4h`, `1h30m`, `5s`, `1.5s`, `100ms`, `.5s`, `1h1m1s1ms1us1ns`, `0`, `2562047h47m16.854775807s`, `+5s`. Errors: `5`, `s`, `1d`, `1 s`, ` 5s`, `5S`, `1h-2m`, `-5s`, `2562047h47m16.854775808s`.
- an_empty_variable_counts_as_not_set: every variable of the table as `""` gives the same settings as none.
- a_bad_number_ends_with_78: `SERVER_PORT` `x` and `65536`, `TUNING_THRESHOLD_MINEVENTSCOUNT` `1.5` and `-1`, `TUNING_THRESHOLD_MINRATIO` `abc`, `NaN`, `inf`, `-1` and `0`, `FLOCK_TTL` `5` and `0`, a limit of 0. The line names the variable.
- an_unknown_role_ends_with_78: `storage,learn`, `storage,` and `Storage`.
- cloud_and_kubernetes_settings_end_with_78: `APPSEC_MODE=x` with `sync`; `K8S_NAMESPACE=a` with `tuning`; both are nothing for `storage` alone. `QUERY_DB_SSLMODE=require` with `tuning`.
- a_role_without_its_storage_ends_with_78: `sync` with neither variable, `tuning` with only `RP_BASEURL`. `sync` with either of them can be read, and with both `SHARED_STORAGE_HOST` counts.
- tuning_alone_opens_only_port_80: the ports are `[80]`; with `SERVER_ALTERNATIVE_PORT=8081` they are `[80, 8081]`; with `tuning,sync` they are `[80, 8080]`; `SERVER_PORT=0` is 80; `SERVER_PORT=8080` alone with `storage` is `[8080]`.
- a_used_port_ends_with_78: the test holds a port. The line names the number, so it is not another reason for 78. Once for each of the two ports.
- sigterm_finishes_running_work_within_ten_seconds: with a clock of the test. A server that needs 3 s after the signal ends after 3 s. One that never ends is left after 9 s, and blocking work that hangs does not hold the process.
- the_log_is_one_json_object_per_line: `eventLogLevel`, `eventSource`, `eventData.eventMessage`, for each level; a message with a line feed and a quote is still one line.
- the_log_has_no_content_at_any_level: a mark in the password, in the user part of `RP_BASEURL` and in the value of each variable that ends the start. With `LOG_LEVEL=debug`, the mark is nowhere in the output. Keys, sources and bodies follow in the tasks that handle them.
- health_answers_like_go: both bodies of http.md byte by byte. `uptime` 62.345678901 s is `1m2.345678901s`, 0 is `0s`, 1.5 ms is `1.5ms`, 1 h is `1h0m0s`. The time `…05.120Z` is written `05.12Z`, a whole second `05Z`.
- the_health_command_works_without_a_shell: against a small server in the test: 200 is 0; 503, a closed connection, half an answer and no server are 1.

More: the_settings_are_shown_as_in_go (the object of tuning.md with an empty environment; `SERVER_PORT=81` gives `"port":"81"`; `query.db.host` in any case gives `"db"`; `/configuration/` is `/configuration`, `/configuration/a/` is 404; the password is `***`; `POST` is 405; an unknown key has the body of http.md), dates_are_right_for_every_day (compare with a second, simple count of days).

What can be tested of the whole program now: all ends with 78 and the command `health`. As long as `Local::new` and `http::serve` are stubs, the program cannot serve. So test the signal with a server of the test in start.rs. Task 9 adds the tests of the serving program to tests/process.rs.
A free port for a test: bind to port 0, note the number, close it, and try again with another one if it was taken in between.

## Not part of this task

Reading requests and sending answers (9), the storage (10, 11), jobs (12), events and runs (13 to 15), the image (16), new switches (22), changes to Cargo.toml and lib.rs.

The pull request also says: the exit codes, the list of variables that are new in Rust, what a later task has to test with the whole program, and these new entries for differences.md if you agree with them: `settings-list` (`/configuration` of `sync` without `kafka` and `redis`, one object for two roles).
One commit: "Start the learning services as one program".
