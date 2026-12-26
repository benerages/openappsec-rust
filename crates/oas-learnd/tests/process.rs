//! Settings, start, log and health. The program runs as a child process, because a test cannot set
//! variables of its own process.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use oas_learnd::config::{Config, ConfigError, parse_duration};
use oas_learnd::health::{HealthRole, ask, live, ready};
use oas_learnd::http::{ContentType, Headers, Method, ReplyBody, Request, Role};
use oas_learnd::log::{Level, Utc, line, utc};
use oas_learnd::settings::SettingsRole;
use serde_json::{Value, json};

/// A text that has to stay out of the log.
const MARK: &str = "mark7319";

type Variables<'a> = &'a [(&'a str, &'a str)];

fn read(variables: Variables<'_>) -> Result<Config, ConfigError> {
    Config::read(&|name| find(variables, name))
}

fn find(variables: Variables<'_>, name: &str) -> Option<OsString> {
    variables
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| OsString::from(value))
}

fn good(variables: Variables<'_>) -> Config {
    match read(variables) {
        Ok(config) => config,
        Err(error) => panic!("{variables:?}: {}: {}", error.variable, error.problem),
    }
}

fn wrong(variables: Variables<'_>) -> &'static str {
    match read(variables) {
        Ok(_) => panic!("{variables:?} can be read"),
        Err(error) => error.variable,
    }
}

struct Ended {
    code: Option<i32>,
    output: String,
}

impl Ended {
    fn messages(&self) -> Vec<String> {
        self.output
            .lines()
            .map(|line| {
                let line: Value = serde_json::from_str(line).expect("one object per line");
                line["eventData"]["eventMessage"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }
}

/// Runs the program with only these variables. One that does not end is a failure.
fn run(arguments: &[&str], variables: Variables<'_>) -> Ended {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oas-learnd"))
        .args(arguments)
        .env_clear()
        .envs(variables.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let begin = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if begin.elapsed() > Duration::from_secs(60) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the program did not end");
        }
        thread::sleep(Duration::from_millis(5));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.stdout.is_empty(), "the log goes to standard error");
    Ended {
        code: output.status.code(),
        output: String::from_utf8(output.stderr).unwrap(),
    }
}

/// Runs the program with two free ports. Another process can take one in between, so there is more
/// than one try.
fn run_with_ports(variables: Variables<'_>) -> Ended {
    let mut ended = None;
    for _ in 0..5 {
        let (first, second) = (free_port().to_string(), free_port().to_string());
        let mut all = vec![
            ("SERVER_PORT", first.as_str()),
            ("SERVER_ALTERNATIVE_PORT", second.as_str()),
        ];
        all.extend(variables);
        let now = run(&[], &all);
        let used = now.output.contains("cannot be opened");
        ended = Some(now);
        if !used {
            break;
        }
    }
    ended.unwrap()
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// A path below a file. Nobody can make a directory there, not even root.
fn no_directory() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_oas-learnd"))
        .join("db")
        .into_os_string()
        .into_string()
        .unwrap()
}

#[test]
fn durations_have_the_form_of_go() {
    let nanos = Duration::from_nanos;
    for (text, value) in [
        ("4h", Duration::from_secs(4 * 3600)),
        ("1h30m", Duration::from_secs(5400)),
        ("5s", Duration::from_secs(5)),
        ("1.5s", Duration::from_millis(1500)),
        ("100ms", Duration::from_millis(100)),
        (".5s", Duration::from_millis(500)),
        ("1.s", Duration::from_secs(1)),
        ("1h1m1s1ms1us1ns", nanos(3_661_001_001_001)),
        ("1µs", nanos(1000)),
        ("1μs", nanos(1000)),
        ("0", Duration::ZERO),
        ("+0", Duration::ZERO),
        ("0s", Duration::ZERO),
        ("2562047h47m16.854775807s", nanos(i64::MAX.unsigned_abs())),
        ("+5s", Duration::from_secs(5)),
    ] {
        assert_eq!(parse_duration(text), Some(value), "{text}");
    }
    for text in [
        "",
        "+",
        ".",
        ".s",
        "5",
        "s",
        "1d",
        "1 s",
        " 5s",
        "5S",
        "1h-2m",
        "-5s",
        "++5s",
        "1..5s",
        "2562047h47m16.854775808s",
        "99999999999999999999h",
    ] {
        assert_eq!(parse_duration(text), None, "{text}");
    }
    let long = format!("0.{}s", "9".repeat(100_000));
    assert!(parse_duration(&long).is_some());
    assert!(parse_duration(&"1ns".repeat(100_000)).is_some());
}

const ALL: &[&str] = &[
    "OAS_LEARND_ROLES",
    "OAS_LEARND_LEGACY_ROUTES",
    "SERVER_PORT",
    "SERVER_ALTERNATIVE_PORT",
    "SERVER_TIMEOUT",
    "OAS_LEARND_TUNING_TIMEOUT",
    "LOG_LEVEL",
    "ERRORS_CODE",
    "FILESYSTEM_DB_ROOT",
    "FILESYSTEM_DB_TTL",
    "APPSEC_MODE",
    "SHARED_STORAGE_HOST",
    "RP_BASEURL",
    "FLOCK_TTL",
    "LEARN_ALL_PATHS",
    "QUERY_DB_HOST",
    "QUERY_DB_PORT",
    "QUERY_DB_USER",
    "QUERY_DB_PASSWORD",
    "QUERY_DB_SSLMODE",
    "QUERY_TENANT",
    "QUERY_WARNINGTHRESHOLD",
    "POLICY_PATH",
    "SCHEDULER_TUNINGINTERVAL",
    "TUNING_THRESHOLD_MINEVENTSCOUNT",
    "TUNING_THRESHOLD_MINRATIO",
    "K8S_NAMESPACE",
    "TRACER_ENABLED",
    "TRACER_HOST",
    "ERRORS_FILEPATH",
    "FLOCK_ROOT",
    "OAS_LEARND_LIMIT_HEAD_BYTES",
    "OAS_LEARND_LIMIT_HEADERS",
    "OAS_LEARND_LIMIT_CONNECTIONS",
    "OAS_LEARND_LIMIT_HEAD_TIME",
    "OAS_LEARND_LIMIT_IDLE_TIME",
    "OAS_LEARND_LIMIT_PUT_BYTES",
    "OAS_LEARND_LIMIT_EVENTS_BYTES",
    "OAS_LEARND_LIMIT_TEXT_BYTES",
    "OAS_LEARND_LIMIT_FILE_UNPACKED",
    "OAS_LEARND_LIMIT_JOB_MEMORY",
    "OAS_LEARND_LIMIT_JOB_FILES",
    "OAS_LEARND_LIMIT_JOB_TIME",
    "OAS_LEARND_LIMIT_QUERY_TIME",
];

/// All settings as a text. The types have no `Debug`.
fn describe(config: &Config) -> String {
    let storage = config.storage.as_ref().unwrap();
    let sync = config.sync.as_ref().unwrap();
    let tuning = config.tuning.as_ref().unwrap();
    let settings = &tuning.settings;
    let database = &settings.database;
    format!(
        "{:?}",
        (
            (config.level, &config.ports, config.legacy, config.http),
            &config.notes,
            (&storage.root, storage.life, &storage.settings),
            (&sync.remote, sync.settings, sync.time),
            (&tuning.remote, &settings.tenant, settings.criteria),
            (settings.interval, settings.time, settings.events_bytes),
            (settings.limits, &settings.policy),
            (&database.host, database.port, &database.user),
            &database.password,
            (database.warning_time, database.query_time),
        )
    )
}

#[test]
fn an_empty_variable_counts_as_not_set() {
    let none = describe(&good(&[]));
    for name in ALL {
        assert!(describe(&good(&[(name, "")])) == none, "{name}");
    }
    let all: Vec<_> = ALL.iter().map(|name| (*name, "")).collect();
    assert!(describe(&good(&all)) == none);
}

#[test]
fn the_defaults_are_those_of_the_table() {
    let config = good(&[]);
    assert_eq!(config.level, Level::Info);
    assert_eq!(config.ports, [80, 8080]);
    assert!(config.legacy);
    assert_eq!(config.http, oas_learnd::http::HttpLimits::DEFAULT);
    assert!(config.notes.is_empty());
    let storage = config.storage.unwrap();
    assert_eq!(storage.root, PathBuf::from("/db/"));
    assert_eq!(storage.life, Duration::from_secs(4 * 3600));
    assert_eq!(storage.settings.time, Duration::from_secs(15));
    assert_eq!(storage.settings.errors_code, "1111");
    assert_eq!(storage.settings.put_bytes, 64 << 20);
    let sync = config.sync.unwrap();
    assert_eq!(sync.remote, None);
    assert_eq!(sync.time, Duration::from_secs(15));
    assert_eq!(sync.settings.switches, oas_learn_core::Switches::GO);
    assert_eq!(sync.settings.limits, oas_learn_core::Limits::DEFAULT);
    assert!(!sync.settings.learn_all_paths);
    assert_eq!(sync.settings.lock, Duration::from_secs(300));
    assert_eq!(sync.settings.job_time, Duration::from_secs(120));
    let tuning = config.tuning.unwrap();
    assert_eq!(tuning.remote, None);
    let settings = tuning.settings;
    assert_eq!(settings.time, Duration::from_secs(60));
    assert_eq!(settings.interval, Duration::from_secs(24 * 3600));
    assert_eq!(settings.tenant, "d62213d2-7dda-4b14-9003-b0a407809f91");
    assert_eq!(settings.criteria, oas_learnd::tuning::Criteria::DEFAULT);
    assert_eq!(settings.events_bytes, 16 << 20);
    assert_eq!(settings.limits, oas_learn_core::Limits::DEFAULT);
    assert_eq!(
        settings.policy,
        PathBuf::from("/etc/cp/conf/local_policy.yaml")
    );
    let database = settings.database;
    assert_eq!((database.host.as_str(), database.port), ("db", 5432));
    assert_eq!(database.user, "postgres");
    assert!(database.password == "pass");
    assert_eq!(database.warning_time, Duration::from_secs(300));
    assert_eq!(database.query_time, Duration::from_secs(300));
}

#[test]
fn every_setting_gets_to_its_place() {
    let config = good(&[
        ("OAS_LEARND_ROLES", " storage, sync ,tuning,sync"),
        ("OAS_LEARND_LEGACY_ROUTES", "off"),
        ("SERVER_PORT", "0x51"),
        ("SERVER_ALTERNATIVE_PORT", "0122"),
        ("SERVER_TIMEOUT", "1s"),
        ("OAS_LEARND_TUNING_TIMEOUT", "2s"),
        ("LOG_LEVEL", "Warn"),
        ("ERRORS_CODE", "7"),
        ("FILESYSTEM_DB_ROOT", "/data"),
        ("FILESYSTEM_DB_TTL", "3s"),
        ("APPSEC_MODE", "stand-alone"),
        ("FLOCK_TTL", "4s"),
        ("LEARN_ALL_PATHS", "TRUE"),
        ("QUERY_DB_HOST", "192.0.2.1"),
        ("QUERY_DB_PORT", "0050"),
        ("QUERY_DB_USER", "u"),
        ("QUERY_DB_PASSWORD", " p@:/%ä\n"),
        ("QUERY_DB_SSLMODE", "disable"),
        ("QUERY_TENANT", "t"),
        ("QUERY_WARNINGTHRESHOLD", "5s"),
        ("POLICY_PATH", "/policy"),
        ("SCHEDULER_TUNINGINTERVAL", "6s"),
        ("TUNING_THRESHOLD_MINEVENTSCOUNT", "0"),
        ("TUNING_THRESHOLD_MINRATIO", "0.5"),
        ("OAS_LEARND_LIMIT_HEAD_BYTES", "1"),
        ("OAS_LEARND_LIMIT_HEADERS", "2"),
        ("OAS_LEARND_LIMIT_CONNECTIONS", "3"),
        ("OAS_LEARND_LIMIT_HEAD_TIME", "4s"),
        ("OAS_LEARND_LIMIT_IDLE_TIME", "5s"),
        ("OAS_LEARND_LIMIT_PUT_BYTES", "6"),
        ("OAS_LEARND_LIMIT_EVENTS_BYTES", "7"),
        ("OAS_LEARND_LIMIT_TEXT_BYTES", "8"),
        ("OAS_LEARND_LIMIT_FILE_UNPACKED", "9"),
        ("OAS_LEARND_LIMIT_JOB_MEMORY", "1_0"),
        ("OAS_LEARND_LIMIT_JOB_FILES", "0b1011"),
        ("OAS_LEARND_LIMIT_JOB_TIME", "12s"),
        ("OAS_LEARND_LIMIT_QUERY_TIME", "13s"),
    ]);
    let second = Duration::from_secs;
    assert_eq!(config.level, Level::Warning);
    assert_eq!(config.ports, [81, 82]);
    assert!(!config.legacy);
    let http = config.http;
    assert_eq!((http.head_bytes, http.headers, http.connections), (1, 2, 3));
    assert_eq!((http.head_time, http.idle_time), (second(4), second(5)));
    let storage = config.storage.unwrap();
    assert_eq!(storage.root, PathBuf::from("/data"));
    assert_eq!(storage.life, second(3));
    assert_eq!(storage.settings.time, second(1));
    assert_eq!(storage.settings.errors_code, "7");
    assert_eq!(storage.settings.put_bytes, 6);
    let sync = config.sync.unwrap();
    assert_eq!(sync.time, second(1));
    assert!(sync.settings.learn_all_paths);
    assert_eq!(sync.settings.lock, second(4));
    assert_eq!(sync.settings.job_time, second(12));
    let limits = oas_learn_core::Limits {
        text_bytes: 8,
        unpacked_bytes: 9,
        memory_bytes: 10,
        files: 11,
    };
    assert_eq!(sync.settings.limits, limits);
    let settings = config.tuning.unwrap().settings;
    assert_eq!(settings.limits, limits);
    assert_eq!(settings.time, second(2));
    assert_eq!(settings.interval, second(6));
    assert_eq!(settings.tenant, "t");
    assert_eq!(settings.policy, PathBuf::from("/policy"));
    assert_eq!(settings.criteria.min_events, 0);
    assert!((settings.criteria.min_ratio - 0.5).abs() < f64::EPSILON);
    assert_eq!(settings.events_bytes, 7);
    let database = settings.database;
    assert_eq!((database.host.as_str(), database.port), ("192.0.2.1", 50));
    assert_eq!(database.user, "u");
    assert!(database.password == " p@:/%ä\n");
    assert_eq!(database.warning_time, second(5));
    assert_eq!(database.query_time, second(13));
}

#[test]
fn a_level_has_several_names() {
    for (text, level) in [
        ("trace", Level::Debug),
        ("DEBUG", Level::Debug),
        ("info", Level::Info),
        ("warning", Level::Warning),
        ("error", Level::Error),
        ("fatal", Level::Error),
        ("panic", Level::Error),
    ] {
        assert_eq!(good(&[("LOG_LEVEL", text)]).level, level, "{text}");
    }
    assert_eq!(wrong(&[("LOG_LEVEL", "loud")]), "LOG_LEVEL");
}

const BAD: Variables<'_> = &[
    ("SERVER_PORT", "x"),
    ("SERVER_PORT", "65536"),
    ("SERVER_PORT", "08"),
    ("SERVER_PORT", "0x+5"),
    ("SERVER_PORT", "8__0"),
    ("SERVER_PORT", "80 "),
    ("SERVER_ALTERNATIVE_PORT", "99999999999999999999"),
    ("TUNING_THRESHOLD_MINEVENTSCOUNT", "1.5"),
    ("TUNING_THRESHOLD_MINEVENTSCOUNT", "-1"),
    ("TUNING_THRESHOLD_MINRATIO", "abc"),
    ("TUNING_THRESHOLD_MINRATIO", "NaN"),
    ("TUNING_THRESHOLD_MINRATIO", "inf"),
    ("TUNING_THRESHOLD_MINRATIO", "-1"),
    ("TUNING_THRESHOLD_MINRATIO", "0"),
    ("FLOCK_TTL", "5"),
    ("FLOCK_TTL", "0"),
    ("SERVER_TIMEOUT", "0s"),
    ("QUERY_DB_PORT", "0x50"),
    ("QUERY_DB_PORT", "+80"),
    ("OAS_LEARND_LEGACY_ROUTES", "yes"),
    ("OAS_LEARND_LIMIT_CONNECTIONS", "0"),
    ("OAS_LEARND_LIMIT_PUT_BYTES", "0"),
    ("OAS_LEARND_LIMIT_TEXT_BYTES", "4294967296"),
    ("OAS_LEARND_LIMIT_JOB_TIME", "0"),
    ("OAS_LEARND_LIMIT_CONNECTIONS", "65537"),
    ("OAS_LEARND_LIMIT_HEADERS", "1025"),
];

#[test]
fn a_bad_number_ends_with_78() {
    for (name, value) in BAD {
        assert_eq!(wrong(&[(name, value)]), *name, "{value}");
    }
    for (name, value) in [BAD[0], BAD[8], BAD[13], BAD[14], BAD[20]] {
        let ended = run(&[], &[(name, value)]);
        assert_eq!(ended.code, Some(78), "{name}");
        let messages = ended.messages();
        assert_eq!(messages.len(), 1, "{name}");
        assert!(messages[0].contains(name), "{name}");
    }
}

#[test]
fn the_largest_limits_of_the_frame_are_good() {
    let http = good(&[
        ("OAS_LEARND_LIMIT_CONNECTIONS", "65536"),
        ("OAS_LEARND_LIMIT_HEADERS", "1024"),
    ])
    .http;
    assert_eq!((http.connections, http.headers), (65_536, 1024));
}

#[test]
fn an_unknown_role_ends_with_78() {
    for roles in ["storage,learn", "storage,", "Storage"] {
        let variables = [("OAS_LEARND_ROLES", roles)];
        assert_eq!(wrong(&variables), "OAS_LEARND_ROLES");
        let ended = run(&[], &variables);
        assert_eq!(ended.code, Some(78), "{roles}");
        assert!(ended.messages()[0].contains("OAS_LEARND_ROLES"), "{roles}");
    }
}

#[test]
fn cloud_and_kubernetes_settings_end_with_78() {
    let both = [("APPSEC_MODE", "x"), ("K8S_NAMESPACE", "a")];
    for (role, name, value) in [
        ("storage,sync", "APPSEC_MODE", "x"),
        ("storage,tuning", "K8S_NAMESPACE", "a"),
        ("storage,tuning", "QUERY_DB_SSLMODE", "require"),
    ] {
        let variables = [("OAS_LEARND_ROLES", role), (name, value)];
        assert_eq!(wrong(&variables), name);
        let ended = run(&[], &variables);
        assert_eq!(ended.code, Some(78), "{name}");
        assert!(ended.messages()[0].contains(name), "{name}");
    }
    good(&[("OAS_LEARND_ROLES", "storage"), both[0], both[1]]);
}

#[test]
fn a_role_without_its_storage_ends_with_78() {
    let host = ("SHARED_STORAGE_HOST", "storage.example.com");
    let base = ("RP_BASEURL", "http://other.example.com/base");
    let sync = ("OAS_LEARND_ROLES", "sync");
    let tuning = ("OAS_LEARND_ROLES", "tuning");
    for variables in [&[sync][..], &[tuning, base], &[tuning]] {
        assert_eq!(wrong(variables), "SHARED_STORAGE_HOST");
        let ended = run(&[], variables);
        assert_eq!(ended.code, Some(78));
        assert!(ended.messages()[0].contains("SHARED_STORAGE_HOST"));
    }
    let remote = |variables: Variables<'_>| good(variables).sync.unwrap().remote.unwrap();
    assert_eq!(remote(&[sync, host]), "http://storage.example.com/api");
    assert_eq!(remote(&[sync, base]), "http://other.example.com/base");
    assert_eq!(
        remote(&[sync, base, host]),
        "http://storage.example.com/api"
    );
    let config = good(&[tuning, host, base]);
    assert_eq!(
        config.tuning.unwrap().remote.unwrap(),
        "http://storage.example.com/api"
    );
    let config = good(&[host, base]);
    assert_eq!(config.sync.unwrap().remote, None);
    assert_eq!(config.tuning.unwrap().remote, None);
    assert_eq!(config.notes.len(), 1);
}

#[test]
fn an_address_of_another_kind_ends_with_78() {
    let ended = run_with_ports(&[
        ("OAS_LEARND_ROLES", "sync"),
        ("RP_BASEURL", "ftp://storage.example.com/"),
    ]);
    assert_eq!(ended.code, Some(78));
    assert!(ended.messages().last().unwrap().contains("RP_BASEURL"));
}

#[test]
fn a_directory_that_cannot_be_used_ends_with_78() {
    let root = no_directory();
    let variables = [
        ("OAS_LEARND_ROLES", "storage"),
        ("FILESYSTEM_DB_ROOT", root.as_str()),
    ];
    let ended = run_with_ports(&variables);
    assert_eq!(ended.code, Some(78));
    let messages = ended.messages();
    assert_eq!(messages.len(), 2);
    assert!(messages[0].contains(env!("CARGO_PKG_VERSION")));
    assert!(messages[0].contains("storage"));
    assert!(messages[1].contains(&format!("chown -R 10003:10003 {root}")));
    let quiet = run_with_ports(&[variables[0], variables[1], ("LOG_LEVEL", "error")]);
    assert_eq!(quiet.messages().len(), 1);
}

#[test]
fn a_variable_without_use_gets_a_line() {
    assert_eq!(good(&[("TRACER_ENABLED", "true")]).notes.len(), 1);
    assert!(good(&[("TRACER_ENABLED", "false")]).notes.is_empty());
}

#[test]
fn an_unknown_argument_ends_with_78() {
    for arguments in [&["serve"][..], &["health", "x"], &[""], &["--help"]] {
        let ended = run(arguments, &[]);
        assert_eq!(ended.code, Some(78), "{arguments:?}");
        assert_eq!(ended.messages().len(), 1);
    }
}

#[test]
fn tuning_alone_opens_only_port_80() {
    let host = ("SHARED_STORAGE_HOST", "storage.example.com");
    let ports = |roles, more: Variables<'_>| {
        let mut variables = vec![("OAS_LEARND_ROLES", roles), host];
        variables.extend(more);
        good(&variables).ports
    };
    assert_eq!(ports("tuning", &[]), [80]);
    assert_eq!(
        ports("tuning", &[("SERVER_ALTERNATIVE_PORT", "8081")]),
        [80, 8081]
    );
    assert_eq!(ports("tuning,sync", &[]), [80, 8080]);
    assert_eq!(ports("tuning", &[("SERVER_PORT", "0")]), [80]);
    assert_eq!(ports("tuning", &[("SERVER_PORT", "-7")]), [80]);
    assert_eq!(ports("storage", &[("SERVER_PORT", "8080")]), [8080]);
    assert_eq!(ports("storage", &[("SERVER_ALTERNATIVE_PORT", "0")]), [80]);
}

#[test]
fn a_used_port_ends_with_78() {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let used = listener.local_addr().unwrap().port().to_string();
    let root = no_directory();
    for (held, other) in [
        ("SERVER_PORT", "SERVER_ALTERNATIVE_PORT"),
        ("SERVER_ALTERNATIVE_PORT", "SERVER_PORT"),
    ] {
        let named = (0..5).any(|_| {
            let free = free_port().to_string();
            let ended = run(
                &[],
                &[(held, &used), (other, &free), ("FILESYSTEM_DB_ROOT", &root)],
            );
            assert_eq!(ended.code, Some(78));
            let messages = ended.messages();
            assert_eq!(messages.len(), 1);
            messages[0].contains(&format!("port {used} "))
        });
        assert!(named, "{held}");
    }
}

#[test]
fn the_log_is_one_json_object_per_line() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_millis(1_767_323_045_078);
    for (level, name, severity) in [
        (Level::Error, "error", "Critical"),
        (Level::Warning, "warning", "High"),
        (Level::Info, "info", "Info"),
        (Level::Debug, "debug", "Info"),
    ] {
        let message = "one \"line\"\nand more";
        let text = line(level, now, message);
        assert!(!text.contains('\n'));
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            json!({
                "eventTime": "2026-01-02T03:04:05.078Z",
                "eventName": "log",
                "eventType": "Code Related",
                "eventAudience": "Internal",
                "eventAudienceTeam": "",
                "eventFrequency": "",
                "eventLogLevel": name,
                "eventPriority": "Medium",
                "eventSeverity": severity,
                "eventTags": [],
                "eventSource": {
                    "eventTraceId": "", "tenantId": "", "agentId": "", "issuingFunction": "",
                    "issuingFile": "", "issuingLine": "", "codeLabel": "", "eventSpanId": "",
                    "eventId": "", "fogId": "", "fogType": "", "callingService": "",
                },
                "eventData": { "eventMessage": message, "messageData": {}, "stateKey": "" },
            })
        );
    }
}

#[test]
fn the_log_has_no_content_at_any_level() {
    let root = no_directory();
    let user = format!("http://{MARK}:{MARK}@storage.example.com/");
    let clean = |ended: Ended| {
        assert_eq!(ended.code, Some(78));
        assert!(!ended.output.is_empty());
        assert!(!ended.output.contains(MARK), "{}", ended.output);
    };
    clean(run_with_ports(&[
        ("LOG_LEVEL", "debug"),
        ("QUERY_DB_PASSWORD", MARK),
        ("RP_BASEURL", &user),
        ("FILESYSTEM_DB_ROOT", &root),
    ]));
    let other = format!("ftp://{MARK}:{MARK}@storage.example.com/");
    clean(run_with_ports(&[
        ("LOG_LEVEL", "debug"),
        ("OAS_LEARND_ROLES", "sync"),
        ("RP_BASEURL", &other),
    ]));
    // These take any text, or end the start only by being there without a storage.
    let any = [
        "ERRORS_CODE",
        "FILESYSTEM_DB_ROOT",
        "SHARED_STORAGE_HOST",
        "RP_BASEURL",
        "LEARN_ALL_PATHS",
        "QUERY_DB_HOST",
        "QUERY_DB_USER",
        "QUERY_DB_PASSWORD",
        "QUERY_TENANT",
        "POLICY_PATH",
        "TRACER_ENABLED",
        "TRACER_HOST",
        "ERRORS_FILEPATH",
        "FLOCK_ROOT",
    ];
    for name in ALL.iter().filter(|name| !any.contains(name)) {
        let mut variables = vec![(*name, MARK)];
        if *name != "LOG_LEVEL" {
            variables.push(("LOG_LEVEL", "debug"));
        }
        let ended = run(&[], &variables);
        assert!(ended.output.contains(name), "{name}");
        clean(ended);
    }
    clean(run(&[MARK], &[("LOG_LEVEL", "debug")]));
}

#[test]
fn health_answers_like_go() {
    let at = |millis| SystemTime::UNIX_EPOCH + Duration::from_millis(millis);
    let now = SystemTime::UNIX_EPOCH + Duration::from_nanos(1_767_323_045_123_456_789);
    assert_eq!(
        live(now),
        r#"{"up":true,"timestamp":"2026-01-02T03:04:05.123456789Z"}"#
    );
    assert_eq!(
        ready(now, Duration::from_nanos(62_345_678_901)),
        r#"{"ready":true,"uptime":"1m2.345678901s","checkResults":{},"timestamp":"2026-01-02T03:04:05.123456789Z"}"#
    );
    assert!(live(at(1_767_323_045_120)).contains("T03:04:05.12Z"));
    assert!(live(at(1_767_323_045_000)).contains("T03:04:05Z"));
    for (uptime, text) in [
        (Duration::ZERO, "0s"),
        (Duration::from_nanos(7), "7ns"),
        (Duration::from_nanos(1100), "1.1µs"),
        (Duration::from_micros(1500), "1.5ms"),
        (Duration::from_secs(1), "1s"),
        (Duration::from_millis(60_050), "1m0.05s"),
        (Duration::from_secs(3600), "1h0m0s"),
        (Duration::from_secs(90_061), "25h1m1s"),
    ] {
        let body = ready(now, uptime);
        assert!(body.contains(&format!(r#""uptime":"{text}","#)), "{body}");
    }

    let role = HealthRole::new();
    let json = ContentType::Json;
    let (status, kind, body) = send(&role, Method::Get, "/health/live?a=b").unwrap();
    assert_eq!((status, kind), (200, json));
    assert!(body.starts_with(r#"{"up":true,"#));
    let (status, kind, body) = send(&role, Method::Get, "/health/ready").unwrap();
    assert_eq!((status, kind), (200, json));
    assert!(body.starts_with(r#"{"ready":true,"#));
    for method in [Method::Post, Method::Put, Method::Other] {
        let answer = send(&role, method, "/health/live");
        assert_eq!(answer, Some((405, ContentType::None, String::new())));
    }
    for path in ["/health/live/", "/health", "/Health/live", "/"] {
        assert_eq!(send(&role, Method::Get, path), None, "{path}");
        assert_eq!(send(&role, Method::Post, path), None, "{path}");
    }
}

/// Asks a role as `serve` does.
fn send(role: &dyn Role, method: Method, target: &str) -> Option<(u16, ContentType, String)> {
    let request = Request {
        method,
        target: target.as_bytes(),
        headers: Headers(&[]),
        trace: None,
    };
    let route = role.route(&request).or_else(|| role.rest(&request))?;
    let reply = role.answer(route, &request, &mut std::io::empty());
    let body = match reply.body {
        ReplyBody::Empty => Vec::new(),
        ReplyBody::Bytes(bytes) => bytes,
        ReplyBody::File { .. } => panic!("a file"),
    };
    Some((
        reply.status,
        reply.content_type,
        String::from_utf8(body).unwrap(),
    ))
}

/// Answers one connection with these parts and a pause after each.
fn server(parts: Vec<Vec<u8>>, pause: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"GET /health/ready HTTP/1.1\r\n"));
        for part in parts {
            // The other side can be gone already.
            if stream.write_all(&part).is_err() {
                return;
            }
            thread::sleep(pause);
        }
    });
    port
}

const FULL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

#[test]
fn the_health_command_works_without_a_shell() {
    for (answer, code) in [
        (FULL, 0),
        (
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            1,
        ),
        (b"", 1),
        (b"HTTP/1.1 200 OK\r\nContent-Le", 1),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{", 1),
    ] {
        let port = server(vec![answer.to_vec()], Duration::ZERO).to_string();
        let ended = run(&["health"], &[("SERVER_PORT", &port)]);
        let text = String::from_utf8_lossy(answer);
        assert_eq!(ended.code, Some(code), "{text}");
    }
    let port = free_port().to_string();
    let ended = run(&["health"], &[("SERVER_PORT", &port)]);
    assert_eq!(ended.code, Some(1));
    assert_eq!(run(&["health"], &[("SERVER_PORT", "x")]).code, Some(1));
}

#[test]
fn an_answer_about_the_health_has_one_time_limit_for_all_of_it() {
    let long = Duration::from_secs(60);
    let bytes = |answer: &[u8]| answer.iter().map(|byte| vec![*byte]).collect::<Vec<_>>();
    assert!(ask(server(bytes(FULL), Duration::ZERO), long));
    // Each byte comes in time, but the whole answer takes 50 times as long as it can.
    let time = Duration::from_millis(40);
    assert!(!ask(server(bytes(FULL), time), time));
    let mut endless = b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n".to_vec();
    endless.resize(1 << 20, b' ');
    assert!(!ask(server(vec![endless], Duration::ZERO), long));
}

fn shown(variables: Variables<'_>, sync: bool, tuning: bool) -> SettingsRole {
    SettingsRole::new(&|name| find(variables, name), sync, tuning)
}

fn value(role: &SettingsRole, path: &str) -> Value {
    let (status, kind, body) = send(role, Method::Get, path).unwrap();
    assert_eq!((status, kind), (200, ContentType::Json), "{path}");
    serde_json::from_str(&body).unwrap()
}

#[test]
fn the_settings_are_shown_as_in_go() {
    let role = shown(&[], false, true);
    let all = concat!(
        r#"{"errors":{"code":108,"filepath":"configs/error-responses.json"},"#,
        r#""etcd":{"dir":"waapTuning","hosts":"http://smartsync-server-svc","timeout":"10s"},"#,
        r#""kuberneteslistener":{"period":"30s"},"log":{"level":"info"},"#,
        r#""policy":{"path":"/etc/cp/conf/local_policy.yaml"},"#,
        r#""query":{"db":{"host":"db","password":"***","port":"5432","sslmode":"disable","user":"postgres"},"#,
        r#""schema":{"path":"configs/tableSchema.json"},"#,
        r#""tenant":"d62213d2-7dda-4b14-9003-b0a407809f91","warningthreshold":"5m"},"#,
        r#""rp":{"baseurl":"http://open-appsec-shared-storage-svc/api","policyurl":"http://policy"},"#,
        r#""scheduler":{"taskinterval":"60m","tokenizerinterval":"24h","tuninginterval":"24h"},"#,
        r#""schemavalidator":{"schemafilepath":"api/tuningAPISchema.json"},"#,
        r#""server":{"configurationserver":"","port":80,"querytimeout":"10s","timeout":"60s"},"#,
        r#""tracer":{"enabled":false,"host":"localhost:6831"},"#,
        r#""tuning":{"filename":"tuning_decisions","threshold":{"mineventscount":50,"minratio":10}}}"#,
    );
    for path in ["/configuration", "/configuration/", "/configuration?a=b"] {
        let answer = send(&role, Method::Get, path);
        assert_eq!(answer, Some((200, ContentType::Json, all.to_owned())));
    }
    for path in [
        "/configuration/query.db.host",
        "/configuration/Query.DB.Host",
    ] {
        assert_eq!(value(&role, path), "db");
    }
    let unknown = |code: &str| {
        let text = format!(
            r#"{{"messageId":"{code}-000","message":"Requested configuration key is not set","referenceId":"","severity":"High"}}"#
        );
        Some((404, ContentType::Json, text))
    };
    for key in ["other", "shared_storage.host", "server.", "quer", "a%2Fb"] {
        let answer = send(&role, Method::Get, &format!("/configuration/{key}"));
        assert_eq!(answer, unknown("116"), "{key}");
    }
    for path in ["/configuration/a/", "/configuration//", "/configurations"] {
        assert_eq!(send(&role, Method::Get, path), None, "{path}");
        assert_eq!(send(&role, Method::Post, path), None, "{path}");
    }
    for path in ["/configuration", "/configuration/", "/configuration/log"] {
        let answer = send(&role, Method::Post, path);
        assert_eq!(answer, Some((405, ContentType::None, String::new())));
    }

    let role = shown(
        &[
            ("SERVER_PORT", "81"),
            ("SERVER_TIMEOUT", "7s"),
            ("OAS_LEARND_TUNING_TIMEOUT", "8s"),
            ("QUERY_DB_PASSWORD", MARK),
            ("SHARED_STORAGE_HOST", "storage.example.com"),
            ("QUERY_TENANT", ""),
            ("ERRORS_CODE", "9"),
        ],
        false,
        true,
    );
    let all = value(&role, "/configuration");
    assert_eq!(
        all["server"],
        json!({"configurationserver": "", "port": "81", "querytimeout": "10s", "timeout": "8s"})
    );
    assert_eq!(all["query"]["db"]["password"], "***");
    assert_eq!(all.get("shared_storage"), None);
    assert_eq!(value(&role, "/configuration/server.port"), "81");
    assert_eq!(value(&role, "/configuration/server")["port"], 80);
    assert_eq!(value(&role, "/configuration/query.db")["password"], "***");
    assert_eq!(value(&role, "/configuration/query.db.password"), "***");
    assert_eq!(
        value(&role, "/configuration/shared_storage.host"),
        "storage.example.com"
    );
    assert_eq!(
        send(&role, Method::Get, "/configuration/other"),
        unknown("116")
    );

    let role = shown(&[], true, false);
    let (_, _, all) = send(&role, Method::Get, "/configuration").unwrap();
    assert_eq!(
        all,
        concat!(
            r#"{"errors":{"code":108,"filepath":"configs/error-responses.json"},"#,
            r#""flock":{"root":"/tmp/cp/","ttl":"5m"},"log":{"level":"info"},"#,
            r#""rp":{"baseurl":"http://\u003cs3-bucket\u003e/"},"#,
            r#""server":{"alternative_port":8080,"configurationserver":"","port":80,"timeout":"15s"},"#,
            r#""tracer":{"enabled":false,"host":"localhost:6831"}}"#,
        )
    );
    assert_eq!(
        send(&role, Method::Get, "/configuration/other"),
        unknown("108")
    );
    let role = shown(&[("ERRORS_CODE", "9")], true, true);
    assert_eq!(
        send(&role, Method::Get, "/configuration/other"),
        unknown("9")
    );
    let all = value(&role, "/configuration");
    assert_eq!(all["server"]["timeout"], "15s");
    assert_eq!(all["server"]["querytimeout"], "10s");
    assert_eq!(
        all["rp"],
        json!({"baseurl": "http://<s3-bucket>/", "policyurl": "http://policy"})
    );
    assert_eq!(all["flock"]["ttl"], "5m");
}

#[test]
fn dates_are_right_for_every_day() {
    let leap = |year: i64| (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mut days = 0;
    for year in 1970..=9999 {
        let february = if leap(year) { 29 } else { 28 };
        let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        for (month, length) in (1..).zip(months) {
            for day in 1..=length {
                let seconds = days * 86_400;
                let first = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
                let last = first + Duration::new(86_399, 999_999_999);
                let mut date = Utc {
                    year,
                    month,
                    day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    nanos: 0,
                };
                assert_eq!(utc(first), date);
                (date.hour, date.minute, date.second) = (23, 59, 59);
                date.nanos = 999_999_999;
                assert_eq!(utc(last), date);
                days += 1;
            }
        }
    }
    assert_eq!(days, 2_932_897);
}

/// Far above what any step needs.
const LONG: Duration = Duration::from_secs(60);

/// The program while it serves, with a directory of its own.
struct Serving {
    child: Child,
    ports: [u16; 2],
    root: PathBuf,
}

impl Serving {
    /// Starts with these roles and waits for the first line of the log, which comes after the ports are
    /// open. Another process can take a free port in between, so there is more than one try.
    fn start(roles: &str) -> Self {
        for _ in 0..5 {
            let ports = [free_port(), free_port()];
            let name = format!("process-{}-{}", std::process::id(), ports[0]);
            let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
            let mut child = Command::new(env!("CARGO_BIN_EXE_oas-learnd"))
                .env_clear()
                .env("OAS_LEARND_ROLES", roles)
                .env("FILESYSTEM_DB_ROOT", &root)
                .env("SERVER_PORT", ports[0].to_string())
                .env("SERVER_ALTERNATIVE_PORT", ports[1].to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            let mut log = BufReader::new(child.stderr.take().unwrap());
            log.read_line(&mut line).unwrap();
            // The program can always write its log.
            thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
            let serving = Self { child, ports, root };
            if line.contains(" starts, ") {
                return serving;
            }
            assert!(line.contains("cannot be opened"), "{line}");
        }
        panic!("no free ports");
    }

    fn signal(&self, name: &str) {
        let id = self.child.id().to_string();
        let status = Command::new("sh")
            .args(["-c", "kill \"$0\" \"$1\"", name, &id])
            .status();
        assert!(status.unwrap().success());
    }

    fn code(&mut self) -> Option<i32> {
        let begin = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(begin.elapsed() < LONG, "the program did not end");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The status and the body of the answer. The connection ends after it.
    fn ask(&self, address: IpAddr, port: u16, line: &str) -> (u16, String) {
        // The program listens before it has built its roles, so the answer can take a moment.
        let mut stream = TcpStream::connect((address, port)).unwrap();
        stream.set_read_timeout(Some(LONG)).unwrap();
        let request = format!("{line} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        (head[9..12].parse().unwrap(), body.to_owned())
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const IPV4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const IPV6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

#[test]
fn the_program_serves_on_both_ports() {
    let serving = Serving::start("storage");
    let mut addresses = vec![IPV4];
    if TcpListener::bind((IPV6, 0)).is_ok() {
        addresses.push(IPV6);
    }
    for address in addresses {
        for port in serving.ports {
            let (status, body) = serving.ask(address, port, "GET /health/live");
            assert_eq!(status, 200, "{address}");
            assert!(body.starts_with(r#"{"up":true,"#));
        }
    }
}

#[test]
fn the_health_command_asks_the_program() {
    let mut serving = Serving::start("storage");
    let port = serving.ports[0].to_string();
    let code = || run(&["health"], &[("SERVER_PORT", &port)]).code;
    assert_eq!(code(), Some(0));
    serving.signal("-TERM");
    assert_eq!(serving.code(), Some(0));
    assert_eq!(code(), Some(1));
}

#[test]
fn sigterm_ends_the_program_with_0() {
    for signal in ["-TERM", "-INT"] {
        // Directly after the start.
        let mut serving = Serving::start("storage");
        serving.signal(signal);
        assert_eq!(serving.code(), Some(0), "{signal}");

        // With a connection that waits for its next request.
        let mut serving = Serving::start("storage");
        let mut stream = TcpStream::connect((IPV4, serving.ports[0])).unwrap();
        stream.set_read_timeout(Some(LONG)).unwrap();
        stream
            .write_all(b"GET /health/live HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        assert!(stream.read(&mut [0; 4096]).unwrap() > 0);
        serving.signal(signal);
        assert_eq!(serving.code(), Some(0), "{signal}");
    }
}

#[test]
fn an_unknown_path_is_asked_last() {
    let serving = Serving::start("storage");
    let port = serving.ports[0];
    let missing = (404, "404 page not found\n".to_owned());
    for (line, status) in [
        ("GET /health/ready", 200),
        ("PUT /health/ready", 405),
        ("FOO /other", 405),
    ] {
        assert_eq!(serving.ask(IPV4, port, line).0, status, "{line}");
    }
    // The last three belong to roles that are not active.
    for line in [
        "GET /health/ready/",
        "GET /other",
        "GET /",
        "GET /learning/asset_data",
        "GET /configuration",
        "POST /configuration",
    ] {
        assert_eq!(serving.ask(IPV4, port, line), missing, "{line}");
    }
}
