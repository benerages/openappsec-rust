//! The database of the role `tuning`.
//!
//! Most of these tests need servers, so `.github/scripts/learnd/14-database.sh` runs them. It gives the
//! addresses in variables. The servers are shared: the tests run one after the other, and each begins
//! without the database.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::env;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oas_learnd::log::{self, Level, utc};
use oas_learnd::tuning::DatabaseSettings;
use oas_learnd::tuning::collapse::FindingKind;
use oas_learnd::tuning::db::{Database, DbError, QueryLimits};
use oas_learnd::tuning::event::{EventLimits, Form, Row, rows};
use oas_learnd::tuning::query::{Q2, Q3, Q4, Q5, Q6, Q7, q1};
use oas_learnd::tuning::texts::LOG_COLUMNS;
use serde_json::{Value, json};
use tokio_postgres::{Client, Config, NoTls};

const NAME: &str = "i2datatubeschemasecurityeventlogsv03";
const KINDS: [FindingKind; 4] = [
    FindingKind::Url,
    FindingKind::Source,
    FindingKind::ParameterName,
    FindingKind::ParameterValue,
];
const MINUTE: Duration = Duration::from_secs(60);

/// Servers, by the variables with their addresses.
const UTC: &str = "LEARND_DATABASE_UTC";
const ZURICH: &str = "LEARND_DATABASE_ZURICH";
/// The server that the service in Go uses.
const GO: &str = "LEARND_DATABASE_GO";

// ---- helpers

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("the variable {name} is not set"))
}

fn settings(server: &str) -> DatabaseSettings {
    let address = variable(server);
    let (host, port) = address.rsplit_once(':').unwrap();
    DatabaseSettings {
        host: host.to_owned(),
        port: port.parse().unwrap(),
        user: "postgres".to_owned(),
        password: variable("LEARND_DATABASE_PASSWORD"),
        warning_time: 5 * MINUTE,
        query_time: 5 * MINUTE,
    }
}

fn run<T>(test: impl Future<Output = T>) -> T {
    // Many calls here end with an error on purpose, and each has a line.
    log::set_level(Level::Error);
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    let runtime = runtime.worker_threads(2).enable_all().build().unwrap();
    runtime.block_on(test)
}

/// A connection of the test itself.
async fn connect(server: &str, name: &str) -> Client {
    let settings = settings(server);
    let mut config = Config::new();
    config.host(&settings.host).port(settings.port).dbname(name);
    config.user(&settings.user).password(&settings.password);
    let (client, connection) = config.connect(NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

/// Removes the database.
async fn reset(server: &str) {
    let client = connect(server, "postgres").await;
    let drop = format!("DROP DATABASE IF EXISTS {NAME} WITH (FORCE)");
    client.batch_execute(&drop).await.unwrap();
}

fn database(server: &str) -> Database {
    Database::new(settings(server), QueryLimits::DEFAULT)
}

fn row(event: &Value) -> Row {
    let body = serde_json::to_vec(event).unwrap();
    let rows = rows(&body, Form::One, &EventLimits::DEFAULT);
    rows.unwrap_or_else(|error| panic!("{error:?}")).remove(0)
}

fn event_at(time: &str, index: i64) -> Value {
    json!({"log": {"eventTime": time, "eventName": "Web Request", "eventData": {"logIndex": index}}})
}

fn refused(code: &str) -> Result<(), DbError> {
    Err(DbError::Refused(code.to_owned()))
}

/// The first column of all rows, as texts.
async fn texts(client: &Client, sql: &str) -> Vec<String> {
    let rows = client.query(sql, &[]).await.unwrap();
    rows.iter().map(|row| row.get(0)).collect()
}

async fn number(client: &Client, sql: &str) -> i64 {
    client.query_one(sql, &[]).await.unwrap().get(0)
}

/// Waits until a number of the database has this value.
async fn wait_for(client: &Client, sql: &str, value: i64) {
    let begin = Instant::now();
    loop {
        let now = number(client, sql).await;
        if now == value {
            return;
        }
        assert!(begin.elapsed() < MINUTE, "{sql}: {now}, not {value}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The connections to the database, without the one that asks.
fn connections(condition: &str) -> String {
    format!(
        "SELECT count(*) FROM pg_stat_activity WHERE datname='{NAME}' AND pid<>pg_backend_pid() {condition}"
    )
}

/// Numbers that are the same in each run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(end).unwrap()).unwrap()
    }

    fn one<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())].clone()
    }

    /// True once in `times`.
    fn once_in(&mut self, times: usize) -> bool {
        self.below(times) == 0
    }
}

// ---- without a database

/// Answers one connection as a server that asks for the password as a text, and gives what it got.
fn password_server(listener: &TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().unwrap();
    let message = |stream: &mut TcpStream| {
        let mut length = [0; 4];
        stream.read_exact(&mut length).unwrap();
        let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
        let mut content = vec![0; length - 4];
        stream.read_exact(&mut content).unwrap();
        content
    };
    message(&mut stream);
    stream.write_all(b"R\0\0\0\x08\0\0\0\x03").unwrap();
    let mut kind = [0];
    stream.read_exact(&mut kind).unwrap();
    assert_eq!(&kind, b"p");
    let mut password = message(&mut stream);
    assert_eq!(password.pop(), Some(0));
    let fields = b"SFATAL\0VFATAL\0C28P01\0Mno\0\0";
    let length = u32::try_from(fields.len() + 4).unwrap().to_be_bytes();
    stream
        .write_all(&[b"E", &length[..], fields].concat())
        .unwrap();
    password
}

#[test]
fn any_character_can_be_in_the_password() {
    let ascii: String = (0x20..0x7f_u8).map(char::from).collect();
    for password in [format!(" {ascii}é "), "é".to_owned(), " ".to_owned()] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let database = Database::new(
            DatabaseSettings {
                host: "127.0.0.1".to_owned(),
                port: listener.local_addr().unwrap().port(),
                user: "user".to_owned(),
                password: password.clone(),
                warning_time: MINUTE,
                query_time: MINUTE,
            },
            QueryLimits::DEFAULT,
        );
        let server = thread::spawn(move || password_server(&listener));
        let answer = run(database.severities());
        assert_eq!(answer.unwrap_err(), DbError::Refused("28P01".to_owned()));
        assert_eq!(server.join().unwrap(), password.as_bytes());
    }
}

#[test]
fn a_server_that_is_not_there_is_an_error() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let database = Database::new(
        DatabaseSettings {
            host: "127.0.0.1".to_owned(),
            port,
            user: "user".to_owned(),
            password: "example".to_owned(),
            warning_time: MINUTE,
            query_time: MINUTE,
        },
        QueryLimits::DEFAULT,
    );
    let answer = run(database.exceptions());
    assert_eq!(answer.err(), Some(DbError::Connect));
    let row = row(&event_at("2026-12-25T10:00:00.000", 1));
    assert_eq!(run(database.store(&row)), Err(DbError::Connect));
}

#[test]
fn the_queries_are_those_of_the_text() {
    let text = include_str!("../../../docs/learnd/behaviour/tuning.md");
    let block = |name: &str| {
        let (_, block) = text.split_once(&format!("```sql {name}\n")).unwrap();
        block.split_once("```").unwrap().0.to_owned()
    };
    let plain = |sql: &str| sql.split_whitespace().collect::<String>();
    let (_, table) = text
        .split_once("| `{field}` | `{name}` | `{having}` |\n")
        .unwrap();
    let mut names = Vec::new();
    for line in table.lines().skip(1).take(4) {
        let cells: Vec<_> = line.split('`').collect();
        let (field, name, having) = (cells[1], cells[3], cells[5]);
        let expected = block("q1")
            .replace("{field}", field)
            .replace("{name}", name)
            .replace("{having}", having);
        let kind = FindingKind::from_name(name).unwrap();
        assert_eq!(plain(&q1(kind)), plain(&expected), "{name}");
        names.push(name);
    }
    assert_eq!(names, KINDS.map(FindingKind::name));
    for (name, query) in [
        ("q2", Q2),
        ("q3", Q3),
        ("q4", Q4),
        ("q5", Q5),
        ("q6", Q6),
        ("q7", Q7),
    ] {
        assert_eq!(plain(query), plain(&block(name)), "{name}");
    }
}

// ---- the table

/// The relations of the database, with their columns, indexes and partitioning.
async fn catalog(client: &Client) -> Vec<String> {
    let mut facts = texts(
        client,
        "SELECT concat_ws(' ', c.relname, c.relkind, c.relispartition, c.relnatts, c.relhasindex, c.relchecks, \
           pg_get_partkeydef(c.oid), pg_get_expr(c.relpartbound, c.oid)) \
         FROM pg_class c WHERE c.relnamespace='public'::regnamespace ORDER BY c.relname",
    )
    .await;
    facts.extend(
        texts(
            client,
            "SELECT concat_ws(' ', c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, \
               a.atthasdef, a.attidentity, a.attgenerated, a.attcollation::regcollation, a.attisdropped) \
             FROM pg_attribute a JOIN pg_class c ON a.attrelid=c.oid \
             WHERE c.relnamespace='public'::regnamespace AND a.attnum>0 ORDER BY c.relname, a.attnum",
        )
        .await,
    );
    facts
}

/// Sends a request to the service in Go and gives the status.
fn go_post(path: &str, body: &[u8]) -> u16 {
    let mut stream = TcpStream::connect(variable("LEARND_TUNING")).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: tuning.example.com\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(&[head.as_bytes(), body].concat()).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    let status = str::from_utf8(&answer[9..12]).unwrap();
    status.parse().unwrap()
}

fn go_event(event: &Value) -> u16 {
    go_post("/api/v1/agents/events", &serde_json::to_vec(event).unwrap())
}

/// Lets the service in Go begin without a table. Its old connections end with the old database.
async fn reset_go() -> Client {
    reset(GO).await;
    let begin = Instant::now();
    while go_event(&event_at("2026-01-01T10:00:00.000", 1)) != 200 {
        assert!(begin.elapsed() < MINUTE, "the service stores nothing");
    }
    let client = connect(GO, NAME).await;
    client.batch_execute("DROP TABLE appsec").await.unwrap();
    client
}

#[test]
#[ignore = "needs servers"]
fn the_table_is_the_table_of_go() {
    run(async {
        let go = reset_go().await;
        reset(UTC).await;
        let database = database(UTC);
        for time in ["2026-12-25T10:00:00.000", "2026-02-28T10:00:00.000"] {
            let event = event_at(time, 1);
            assert_eq!(go_event(&event), 200);
            assert_eq!(database.store(&row(&event)).await, Ok(()));
        }
        let ours = catalog(&connect(UTC, NAME).await).await;
        assert_eq!(ours, catalog(&go).await);
        // three relations, and the columns of each
        assert_eq!(ours.len(), 3 + 3 * 157);
    });
}

#[test]
#[ignore = "needs servers"]
fn the_partition_has_the_name_of_the_next_day() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let expected = [
            ("2026-12-25", "2026-12-26", "appsec_2026_12_26"),
            ("2026-01-08", "2026-01-09", "appsec_2026_1_9"),
            ("2026-12-31", "2027-01-01", "appsec_2027_1_1"),
            ("2028-02-28", "2028-02-29", "appsec_2028_2_29"),
        ];
        for (day, ..) in expected {
            let row = row(&event_at(&format!("{day}T10:00:00.000"), 1));
            assert_eq!(database.store(&row).await, Ok(()), "{day}");
        }
        let client = connect(UTC, NAME).await;
        let partitions = texts(
            &client,
            "SELECT relname || ' ' || pg_get_expr(relpartbound, oid) FROM pg_class WHERE relispartition ORDER BY relname",
        );
        let expected = expected
            .map(|(from, to, name)| format!("{name} FOR VALUES FROM ('{from}') TO ('{to}')"));
        assert_eq!(partitions.await, expected);
    });
}

#[test]
#[ignore = "needs servers"]
fn a_missing_database_table_or_partition_is_created_once() {
    run(async {
        reset(UTC).await;
        let databases = [Arc::new(database(UTC)), Arc::new(database(UTC))];
        // Which error the slower ones get depends on the moment, so each case is there several times.
        let tables = ["DROP TABLE appsec", "DROP TABLE appsec_2026_12_26"].repeat(50);
        for missing in [vec![""], tables].concat() {
            if !missing.is_empty() {
                let client = connect(UTC, NAME).await;
                client.batch_execute(missing).await.unwrap();
            }
            let calls: Vec<_> = (0..16)
                .map(|index| {
                    let database = Arc::clone(&databases[index % 2]);
                    let index = i64::try_from(index).unwrap() + 1;
                    let row = row(&event_at("2026-12-25T10:00:00.000", index));
                    tokio::spawn(async move { database.store(&row).await })
                })
                .collect();
            for call in calls {
                assert_eq!(call.await.unwrap(), Ok(()), "{missing}");
            }
            let client = connect(UTC, NAME).await;
            let count = "SELECT count(distinct logindex) * 100 + count(*) FROM appsec";
            assert_eq!(number(&client, count).await, 1616, "{missing}");
        }
    });
}

// ---- the rows

/// The fields of an event: place, name and kind.
fn fields() -> Vec<(&'static str, &'static str, &'static str)> {
    let lines = include_str!("../src/tuning/fields.tsv").lines().skip(1);
    lines
        .map(|line| {
            let cells: Vec<_> = line.split('\t').collect();
            (cells[0], cells[1], cells[2])
        })
        .filter(|(.., kind)| *kind != "object")
        .collect()
}

/// Puts a value into an event. With `agent`, it goes to `agentLog`.
fn put(event: &mut Value, place: &str, name: &str, agent: bool, value: Value) {
    let mut target = event;
    if place != "." {
        for part in place.split('.') {
            let part = if agent && part == "log" {
                "agentLog"
            } else {
                part
            };
            target = &mut target[part];
        }
    }
    target[name] = value;
}

/// Made-up events. Some of them are refused.
fn made_up_events(count: usize) -> Vec<Value> {
    let time = "2026-12-25T10:00:00.000";
    let fields = fields();
    let mut events = Vec::new();
    for agent in [false, true] {
        for (number, (place, name, kind)) in fields.iter().enumerate() {
            let mut event = json!({"log": {"eventTime": time}});
            let value = match (*name, *kind) {
                ("eventTime", _) => json!("2026-12-25T11:00:00.000"),
                ("interfaceDirection", _) => json!("7"),
                (_, "text") => json!(format!("text {number}")),
                (_, "number") => json!(number + 1),
                (_, "list") => json!([format!("a {number}"), "b"]),
                _ => json!({"a": [1, null, "b"]}),
            };
            put(&mut event, place, name, agent, value);
            events.push(event);
        }
    }
    let texts = [
        "",
        "a",
        "a/",
        "/",
        "é ✓ 𝄞",
        "it's",
        "say \"x\"",
        "\\",
        "{\"a\",b}",
        "$1",
        "%",
        "a\nb\t",
        " a ",
        "NULL",
    ];
    let numbers = [0, 1, -1, 7, i64::from(i32::MAX), i64::from(i32::MIN)];
    let times = [
        time,
        time,
        time,
        "2026-12-25T23:59:59.999",
        "2026-12-24T1:00:00.000",
        "2026-12-23T10:00:00,000",
        "2026-12-25T10:00:00",
        "2026-12-22T10:00:00",
        "2026-02-29T10:00:00.000",
        "2026-12-21T10:00:00.+12",
        "",
        "x",
    ];
    let mut random = Random(14);
    while events.len() < count {
        let mut event = json!({});
        let (log, agent_log) = random.one(&[(true, false), (true, true), (false, true)]);
        if log {
            event["log"] = json!({"eventTime": random.one(&times)});
        }
        if agent_log {
            event["agentLog"] = json!({"eventTime": random.one(&times)});
        }
        for _ in 0..random.below(20) {
            let (place, name, kind) = random.one(&fields);
            if name == "eventTime" {
                continue;
            }
            let value = match (name, kind) {
                ("interfaceDirection", _) => {
                    json!(random.one(&["1", " 1", "-3 ", "0x1f", "", "x"]))
                }
                (_, "text") if random.once_in(300) => json!("a\0b"),
                (_, "text") => json!(random.one(&texts)),
                (_, "number") if random.once_in(100) => json!(i64::from(i32::MAX) + 1),
                (_, "number") if random.once_in(100) => json!("a wrong kind"),
                (_, "number") => json!(random.one(&numbers)),
                (_, "list") => {
                    let list: Vec<_> = (0..random.below(4)).map(|_| random.one(&texts)).collect();
                    json!(list)
                }
                _ => json!([1.5]),
            };
            let agent = agent_log && (!log || random.once_in(2));
            put(&mut event, place, name, agent, value);
        }
        events.push(event);
    }
    events
}

#[test]
#[ignore = "needs servers"]
fn the_rows_are_equal_to_those_of_go() {
    run(async {
        let go = reset_go().await;
        reset(UTC).await;
        let database = database(UTC);
        let mut answers = BTreeMap::new();
        for (number, event) in made_up_events(2000).iter().enumerate() {
            let body = serde_json::to_vec(event).unwrap();
            let status = match rows(&body, Form::One, &EventLimits::DEFAULT) {
                Err(_) => 400,
                Ok(rows) => match database.store(&rows[0]).await {
                    Ok(()) => 200,
                    Err(DbError::Refused(_)) => 500,
                    Err(error) => panic!("event {number}: {error:?}"),
                },
            };
            assert_eq!(status, go_event(event), "event {number}: {event}");
            *answers.entry(status).or_insert(0) += 1;
        }
        println!("events by status, the same in Go: {answers:?}");
        assert_eq!(answers.values().sum::<i32>(), 2000);
        assert!(answers[&200] > 1000 && answers[&400] > 10 && answers[&500] > 100);

        let client = connect(UTC, NAME).await;
        // each row with all columns, as one text
        let all = "SELECT tableoid::regclass::text || ' ' || row_to_json(appsec)::text COLLATE \"C\" FROM appsec ORDER BY 1";
        let (ours, theirs) = (texts(&client, all).await, texts(&go, all).await);
        assert_eq!(ours.len(), theirs.len());
        for (ours, theirs) in ours.iter().zip(&theirs) {
            assert_eq!(ours, theirs);
        }
        assert_eq!(catalog(&client).await, catalog(&go).await);
        println!("rows with equal columns and partitions: {}", ours.len());

        measure(&database).await;
    });
}

/// Prints how long both need for the same events. Go also reads a request for each.
async fn measure(database: &Database) {
    let event = event_at("2026-12-25T10:00:00.000", 1);
    let package = json!({ "logs": vec![event.clone(); 100] });
    let (one, package) = (
        serde_json::to_vec(&event).unwrap(),
        serde_json::to_vec(&package).unwrap(),
    );
    let parts = [
        ("an event", "", &one, Form::One, 200_u32),
        ("a package of 100", "/bulk", &package, Form::Many, 10),
    ];
    for (name, path, body, form, times) in parts {
        let begin = Instant::now();
        for _ in 0..times {
            for row in rows(body, form, &EventLimits::DEFAULT).unwrap() {
                assert_eq!(database.store(&row).await, Ok(()));
            }
        }
        let ours = begin.elapsed() / times;
        let begin = Instant::now();
        for _ in 0..times {
            let status = go_post(&format!("/api/v1/agents/events{path}"), body);
            assert_eq!(status, 200);
        }
        println!("{name}: {ours:?}, in Go {:?}", begin.elapsed() / times);
    }
}

#[test]
#[ignore = "needs servers"]
fn a_time_without_milliseconds_needs_its_partition() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let log = |time: &str| json!({"log": {"eventTime": time}});
        let agent_log = |time: &str| json!({"agentLog": {"eventTime": time}});
        let missing = || refused("23514");
        for (event, expected) in [
            (log("2026-12-25T10:00:00.000"), Ok(())),
            (log("2026-12-25T10:00:00"), Ok(())),
            (log("2026-12-25"), Ok(())),
            (log("2026-12-26T10:00:00"), missing()),
            (log("2026-12-27T1:00:00.000"), Ok(())),
            (log("2026-12-28T10:00:00,000"), Ok(())),
            (log("2026-12-29T10:00:00.12"), missing()),
            (log("2026-12-29T10:00:00.1234"), missing()),
            (log("2026-12-29T10:00:00.12a"), missing()),
            (log("2026-12-29T10:00:00.-12"), missing()),
            (log("2026-12-29T010:00:00.000"), missing()),
            (log("2026-12-29T24:00:00.000"), missing()),
            (log("2026-12-29T10:60:00.000"), missing()),
            (log("2026-12-29T10:00:60.000"), missing()),
            (log("2026-12-29T10:00:00.000Z"), missing()),
            (log("2026-12-29 10:00:00.000"), missing()),
            (log("2026-12-29T10:00:00.+12"), Ok(())),
            (log("2026-12-30T10:00:00.-00"), Ok(())),
            (log("2026-02-29T10:00:00.000"), missing()),
            (log("2026-00-10T10:00:00.000"), missing()),
            (log("2026-13-10T10:00:00.000"), missing()),
            (log("2026-04-31T10:00:00.000"), missing()),
            (log("2026-04-00T10:00:00.000"), missing()),
            (log("1900-02-29T10:00:00.000"), missing()),
            (log("2000-02-29T10:00:00.000"), Ok(())),
            // the end is before the begin as a text
            (log("9999-12-31T10:00:00.000"), refused("42P17")),
            (log("２026-12-31T10:00:00.000"), missing()),
            (log(""), missing()),
            (json!({"log": {}}), missing()),
            (agent_log("2026-12-25T10:00:00.000"), Ok(())),
            (agent_log("2026-12-31T10:00:00.000"), missing()),
        ] {
            assert_eq!(database.store(&row(&event)).await, expected, "{event}");
        }
    });
}

#[test]
#[ignore = "needs servers"]
fn the_four_converted_columns_are_equal() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let lists = json!(["a", "b \"c\"", "\\", "", "d,e"]);
        for (id, exceptions, tags, direction) in [
            (7, lists.clone(), lists, "1"),
            (-7, json!([]), json!([]), " 1"),
        ] {
            let event = json!({"id": id, "log": {"eventTime": "2026-12-25T10:00:00.000", "eventTags": tags,
                "eventSource": {"exceptionIdList": exceptions}, "eventData": {"interfaceDirection": direction}}});
            assert_eq!(database.store(&row(&event)).await, Ok(()));
        }
        let event = json!({"log": {"eventTime": "2026-12-25T10:00:00.000", "eventData": {"interfaceDirection": "x"}}});
        assert_eq!(database.store(&row(&event)).await, refused("22P02"));
        let client = connect(UTC, NAME).await;
        let rows = client
            .query(
                "SELECT id, exceptionidlist, eventtags, interfacedirection FROM appsec ORDER BY id DESC",
                &[],
            )
            .await
            .unwrap();
        let rows: Vec<(String, Vec<String>, String, i32)> = rows
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
            .collect();
        let list = ["a", "b \"c\"", "\\", "", "d,e"].map(str::to_owned);
        let literal = r#"{"a","b \"c\"","\\","","d,e"}"#;
        let expected = [
            ("7".to_owned(), list.to_vec(), literal.to_owned(), 1),
            ("-7".to_owned(), Vec::new(), "{}".to_owned(), 1),
        ];
        assert_eq!(rows, expected);
    });
}

#[test]
#[ignore = "needs servers"]
fn a_number_over_32_bits_is_an_error() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let time = "2026-12-25T10:00:00.000";
        let (first, last) = (i64::from(i32::MIN), i64::from(i32::MAX));
        for (index, expected) in [
            (last, Ok(())),
            (last + 1, refused("22003")),
            (first, Ok(())),
            (first - 1, refused("22003")),
            (i64::MAX, refused("22003")),
            (5, Ok(())),
        ] {
            assert_eq!(database.store(&row(&event_at(time, index))).await, expected);
        }
        let client = connect(UTC, NAME).await;
        let sum = "SELECT sum(logindex) FROM appsec";
        assert_eq!(number(&client, sum).await, last + first + 5);
    });
}

// ---- the queries

/// The Go code of the queries. It answers each line with one line.
struct Oracle {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Oracle {
    fn new(server: &str) -> Self {
        let settings = settings(server);
        let mut child = Command::new(variable("LEARND_DATABASE_ORACLE"))
            .env("QUERY_DB_HOST", settings.host)
            .env("QUERY_DB_PORT", settings.port.to_string())
            .env("QUERY_DB_USER", settings.user)
            .env("QUERY_DB_PASSWORD", settings.password)
            .env("QUERY_SCHEMA_PATH", variable("LEARND_DATABASE_SCHEMA"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn ask(&mut self, logs: &[Value]) -> Value {
        writeln!(self.input, "{}", json!({ "logs": logs })).unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Rows around the numbers in the queries. A column that is missing is `NULL`.
fn made_up_rows(random: &mut Random) -> Vec<Value> {
    let now = SystemTime::now();
    let (sources, urls, parameters) = (
        2 + random.below(3),
        2 + random.below(3),
        2 + random.below(3),
    );
    let assets = ["app.example.com", "it's \"x\"\\", ""];
    // An asset is only seen some time ago in some sets.
    let ages = [0, 0, 0, 0, 7 * 24, 14 * 24, 113 * 24, 120 * 24];
    let age = ages.map(|_| random.one(&ages));
    let mut rows = Vec::new();
    let used = 1 + random.below(assets.len());
    for _ in 0..20 + random.below(180) {
        let asset = random.below(used);
        let mut row = json!({});
        let hours = age[asset] + random.one(&[0, 1, 5, 30, 7 * 24 - 2, 7 * 24 - 1, 7 * 24]);
        let hours = u64::try_from(hours).unwrap() + random.next() % 2;
        // At least 10 minutes away from full and half hours, also in a zone with other hours.
        let minutes = random.one(&[10, 15, 40, 45]) + random.next() % 5;
        let mut time = now - Duration::from_secs(hours * 3600 + minutes * 60);
        if random.once_in(20) {
            time = now + Duration::from_secs(3 * 3600 + 15 * 60);
        }
        let mut set = |name: &str, value: Value, random: &mut Random| {
            if !random.once_in(40) {
                row[name] = value;
            }
        };
        set("eventtime", json!(format!("{}.000", utc(time))), random);
        set("assetid", json!(assets[asset]), random);
        set(
            "assetname",
            json!(format!("name {}", random.below(2))),
            random,
        );
        set(
            "agentid",
            json!(format!("agent {}", random.below(2))),
            random,
        );
        set("logindex", json!(random.below(30)), random);
        let exceptions = random.one(&[
            json!(null),
            json!([]),
            json!(["e1"]),
            json!(["e1", "e2"]),
            json!(["e2", "e2", null]),
        ]);
        set("exceptionidlist", exceptions, random);
        if random.once_in(4) {
            let name = random.one(&["WAAP Telemetry", "waap telemetry", "Telemetry"]);
            set("eventname", json!(name), random);
            for column in ["reservedngena", "reservedngeni", "reservedngenj"] {
                let count = random.one(&[0, 1, 50, i32::MAX]);
                set(column, json!(count), random);
            }
        } else {
            let name = if random.once_in(30) {
                "Other"
            } else {
                "Web Request"
            };
            set("eventname", json!(name), random);
            let practice = random.one(&[
                "Web Application",
                "Web API",
                "Web Application",
                "Web API",
                "IPS",
            ]);
            set("practicesubtype", json!(practice), random);
            let severity = random.one(&["High", "High", "Critical", "Critical", "Medium"]);
            set("eventseverity", json!(severity), random);
            let source = random.below(sources);
            set("httpsourceid", json!(format!("192.0.2.{source}")), random);
            let url = random.below(urls);
            set(
                "httpuripath",
                json!(["", "/a", "/b'\\", "/c", "/d"][url]),
                random,
            );
            let types = random.one(&[
                "General",
                "SQL Injection, General",
                "Cross Site Scripting, SQL Injection",
                "A,B",
            ]);
            set("waapincidenttype", json!(types), random);
            let sample = random.one(&["", "x", "x", "é"]);
            set("matchedsample", json!(sample), random);
            if url == 1 {
                set("matchedlocation", json!("body"), random);
            } else {
                let place = random.one(&["body", "url"]);
                set("matchedlocation", json!(place), random);
                let parameter = ["q", "r", "", "s", "t"][random.below(parameters)];
                set("matchedparameter", json!(parameter), random);
            }
            set("sourceport", json!(random.below(65536)), random);
        }
        rows.push(row);
    }
    rows
}

/// A finding as in both programs. Attack types and numbers are sets.
fn finding(
    asset: &str,
    texts: [&str; 4],
    numbers: [&Value; 3],
    types: &Value,
    logs: &Value,
) -> String {
    let mut types: Vec<String> = serde_json::from_value(types.clone()).unwrap();
    types.sort();
    let mut logs: Vec<i64> = serde_json::from_value(logs.clone()).unwrap();
    logs.sort_unstable();
    format!("{asset:?} {texts:?} {numbers:?} {types:?} {logs:?}")
}

/// Compares the answers of both programs and counts the rows of each query.
async fn compare(
    database: &Database,
    oracle: &mut Oracle,
    random: &mut Random,
    counts: &mut BTreeMap<&str, usize>,
) {
    let mut count = |name, rows| *counts.entry(name).or_insert(0) += rows;
    let findings = database.findings().await.unwrap();
    assert!(findings.is_sorted_by(|a, b| a.0 < b.0));

    let mut asks = Vec::new();
    for (asset, findings) in &findings {
        for finding in findings.iter().take(3) {
            asks.push((
                asset.clone(),
                finding.kind,
                finding.title.clone(),
                finding.severity.to_lowercase(),
            ));
        }
    }
    asks.push((
        String::new(),
        FindingKind::Url,
        "/a".to_owned(),
        "high".to_owned(),
    ));
    asks.push((
        "app.example.com".to_owned(),
        random.one(&KINDS),
        "x".to_owned(),
        "critical".to_owned(),
    ));
    let logs: Vec<_> = asks
        .iter()
        .map(|(asset, kind, title, severity)| {
            json!({"asset": asset, "eventType": kind.name(), "eventTitle": title, "severity": severity})
        })
        .collect();
    let go = oracle.ask(&logs);

    let mut ours = Vec::new();
    for (asset, list) in &findings {
        for f in list {
            ours.push(finding(
                asset,
                [f.kind.name(), &f.title, &f.severity, &f.asset_name],
                [&json!(f.count), &json!(f.sources), &json!(f.urls)],
                &json!(f.attack_types),
                &json!(f.log_ids),
            ));
        }
    }
    let assets = |name: &str| go[name].as_object().unwrap().iter();
    let mut theirs = Vec::new();
    for (asset, list) in assets("findings") {
        for f in list.as_array().unwrap() {
            let text = |name: &str| f[name].as_str().unwrap();
            theirs.push(finding(
                asset,
                [
                    text("ExtraFieldName"),
                    text("ExtraFieldValue"),
                    text("Severity"),
                    text("AssetName"),
                ],
                [&f["Count"], &f["SourcesCount"], &f["URLsCount"]],
                &f["AttackTypes"],
                &f["LogIDs"],
            ));
        }
    }
    ours.sort();
    theirs.sort();
    assert_eq!(ours, theirs);
    let kind = |name: &str| {
        ours.iter()
            .filter(|f| f.contains(&format!("[\"{name}\"")))
            .count()
    };
    let without_parameter = assets("findings")
        .flat_map(|(_, list)| list.as_array().unwrap())
        .filter(|f| f["ParametersCount"] == 0 && f["ExtraFieldName"] == "url")
        .count();
    count("q1 url", kind("url") - without_parameter);
    count("q2", without_parameter);
    count("q1 source", kind("source"));
    count("q1 parameterName", kind("parameterName"));
    count("q1 parameterValue", kind("parameterValue"));

    let general = database.general(SystemTime::now()).await.unwrap();
    assert_eq!(general.len(), assets("general").count());
    for ((asset, ours), (other, theirs)) in general.iter().zip(assets("general")) {
        assert_eq!(asset, other);
        let theirs = &theirs[0];
        let begin = theirs["StartupTime"].as_i64().unwrap();
        // It is counted from the present time if there is no telemetry.
        assert!((ours.begin - begin).abs() < 60, "{} {begin}", ours.begin);
        let ours = [
            ours.requests,
            ours.web_requests,
            ours.urls,
            ours.sources,
            ours.elapsed_hours,
        ];
        let theirs = [
            "TotalRequests",
            "Count",
            "URLsCount",
            "SourcesCount",
            "ElapsedTime",
        ];
        assert_eq!(
            ours,
            theirs.map(|name| go_number(&go["general"][asset][0], name))
        );
    }
    count("q3 to q5", general.len());

    let severities = database.severities().await.unwrap();
    assert_eq!(severities.len(), assets("severities").count());
    for ((asset, ours), (other, theirs)) in severities.iter().zip(assets("severities")) {
        assert_eq!(asset, other);
        let names = [
            "TotalRequests",
            "HighSeverityRequests",
            "CriticalSeverityRequests",
        ];
        assert_eq!(
            [ours.total, ours.high, ours.critical],
            names.map(|name| go_number(&theirs[0], name))
        );
    }
    count("q6", severities.len());

    let exceptions = database.exceptions().await.unwrap();
    assert!(exceptions.is_sorted_by(|a, b| (&a.asset, &a.id) < (&b.asset, &b.id)));
    let mut ours: Vec<_> = exceptions
        .iter()
        .map(|e| json!([e.asset, e.id, e.last_hit, e.hits, e.shared_hits]).to_string())
        .collect();
    let mut theirs: Vec<_> = assets("exceptions")
        .flat_map(|(_, list)| list.as_array().unwrap())
        .map(|e| {
            json!([
                e["AssetID"],
                e["ExceptionID"],
                e["LastHitEvent"],
                e["HitCountPerAsset"],
                e["HitCountPerException"]
            ])
            .to_string()
        })
        .collect();
    ours.sort();
    theirs.sort();
    assert_eq!(ours, theirs);
    count("q7", ours.len());

    for ((asset, kind, title, severity), theirs) in asks.iter().zip(go["logs"].as_array().unwrap())
    {
        let mut ours: Vec<Vec<String>> = Vec::new();
        let mut each = |row: &[Option<String>]| {
            let text = |value: &Option<String>| value.clone().unwrap_or("<nil>".to_owned());
            ours.push(row.iter().map(text).collect());
            Ok(())
        };
        let done = database.logs(asset, *kind, title, severity, &mut each);
        assert_eq!(done.await, Ok(()));
        let mut rows: Vec<Vec<String>> =
            serde_json::from_value(theirs["Rows"].clone()).unwrap_or_default();
        ours.sort();
        rows.sort();
        assert_eq!(ours, rows, "{asset} {title}");
        if !rows.is_empty() {
            assert_eq!(
                theirs["ColumnNames"],
                json!(LOG_COLUMNS.map(|(_, title)| title))
            );
        }
        count("q8", rows.len());
    }
}

fn go_number(object: &Value, name: &str) -> i64 {
    object[name].as_i64().unwrap()
}

/// A table that takes rows of any time.
async fn open_table(server: &str) -> (Database, Client) {
    reset(server).await;
    let database = database(server);
    let row = row(&event_at("2026-01-01T10:00:00.000", 1));
    assert_eq!(database.store(&row).await, Ok(()));
    let client = connect(server, NAME).await;
    client
        .batch_execute("TRUNCATE appsec; CREATE TABLE appsec_default PARTITION OF appsec DEFAULT")
        .await
        .unwrap();
    (database, client)
}

async fn insert(client: &Client, rows: &[Value]) {
    let insert =
        "INSERT INTO appsec SELECT * FROM json_populate_recordset(NULL::appsec, $1::text::json)";
    let count = client.execute(insert, &[&json!(rows).to_string()]).await;
    assert_eq!(count.unwrap(), u64::try_from(rows.len()).unwrap());
}

#[test]
#[ignore = "needs servers"]
fn each_query_gives_the_rows_of_go() {
    run(async {
        let zone = |server: &'static str, name: &'static str| async move {
            let (database, client) = open_table(server).await;
            assert_eq!(texts(&client, "SHOW timezone").await, [name]);
            let mut oracle = Oracle::new(server);
            let mut random = Random(14);
            let mut counts = BTreeMap::new();
            for _ in 0..200 {
                client.batch_execute("TRUNCATE appsec").await.unwrap();
                let rows = made_up_rows(&mut random);
                insert(&client, &rows).await;
                compare(&database, &mut oracle, &mut random, &mut counts).await;
            }
            println!("{name}: rows of 200 sets, the same in Go: {counts:?}");
            assert_eq!(counts.len(), 9);
            assert!(counts.values().all(|count| *count > 30), "{counts:?}");
        };
        let utc = tokio::spawn(zone(UTC, "UTC"));
        let zurich = tokio::spawn(zone(ZURICH, "Europe/Zurich"));
        utc.await.unwrap();
        zurich.await.unwrap();
    });
}

#[test]
#[ignore = "needs servers"]
fn titles_with_quotes_and_backslashes_are_only_text() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let texts = [
            "'",
            "\"",
            "\\",
            "%",
            "$1",
            ";",
            "--",
            "\n",
            "It'S \"A\" \\ % $1; -- \nX",
            "' Or ''='",
            "\\'",
            "'; DROP TABLE Appsec; --",
        ];
        let time = format!("{}.000", utc(SystemTime::now() - 60 * MINUTE));
        for text in texts {
            let event = json!({"log": {"eventTime": time, "eventSeverity": text, "eventSource": {"assetId": text},
                "eventData": {"httpSourceId": text, "httpUriPath": text, "matchedParameter": text, "matchedSample": text}}});
            assert_eq!(database.store(&row(&event)).await, Ok(()));
        }
        for text in texts {
            for kind in KINDS {
                let mut rows = Vec::new();
                let mut each = |row: &[Option<String>]| {
                    rows.push(row.to_vec());
                    Ok(())
                };
                let done = database.logs(text, kind, text, text, &mut each).await;
                assert_eq!(done, Ok(()));
                assert_eq!(rows.len(), 1, "{text:?}");
                let column = |name: &str| {
                    let place = LOG_COLUMNS.iter().position(|(column, _)| *column == name);
                    rows[0][place.unwrap()].as_deref()
                };
                assert_eq!(column("eventSeverity"), Some(text));
                assert_eq!(column("matchedParameter"), Some(text));
                assert_eq!(column("eventName"), None);
            }
        }
        let client = connect(UTC, NAME).await;
        let count = i64::try_from(texts.len()).unwrap();
        assert_eq!(number(&client, "SELECT count(*) FROM appsec").await, count);
    });
}

#[test]
#[ignore = "needs servers"]
fn a_missing_table_is_an_error_of_its_own() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        // There is no database.
        assert_eq!(
            database.severities().await.err(),
            Some(DbError::Refused("3D000".to_owned()))
        );
        let client = connect(UTC, "postgres").await;
        client
            .batch_execute(&format!("CREATE DATABASE {NAME}"))
            .await
            .unwrap();
        assert_eq!(database.findings().await.err(), Some(DbError::NoTable));
        assert_eq!(
            database.general(SystemTime::now()).await.err(),
            Some(DbError::NoTable)
        );
        assert_eq!(database.exceptions().await.err(), Some(DbError::NoTable));
        let mut each = |_: &[Option<String>]| Ok(());
        let logs = database.logs("a", FindingKind::Url, "/", "high", &mut each);
        assert_eq!(logs.await, Err(DbError::NoTable));
    });
}

// ---- the connections

/// Locks the table until the client goes.
async fn lock() -> Client {
    let client = connect(UTC, NAME).await;
    let lock = "BEGIN; LOCK TABLE appsec IN ACCESS EXCLUSIVE MODE";
    client.batch_execute(lock).await.unwrap();
    client
}

const WAITING: &str = "AND wait_event_type='Lock'";

#[test]
#[ignore = "needs servers"]
fn at_most_ten_connections() {
    run(async {
        reset(UTC).await;
        let first = row(&event_at("2026-12-25T10:00:00.000", 1));
        let mut settings = settings(UTC);
        let slow = Arc::new(Database::new(settings.clone(), QueryLimits::DEFAULT));
        assert_eq!(slow.store(&first).await, Ok(()));
        let client = connect(UTC, "postgres").await;
        wait_for(&client, &connections(""), 1).await;

        let locked = lock().await;
        let calls: Vec<_> = (0..100)
            .map(|_| {
                let (database, row) = (Arc::clone(&slow), first.clone());
                tokio::spawn(async move { database.store(&row).await })
            })
            .collect();
        wait_for(&client, &connections(WAITING), 10).await;
        // the one with the lock is there too
        for _ in 0..20 {
            assert_eq!(number(&client, &connections("")).await, 11);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(locked);
        for call in calls {
            assert_eq!(call.await.unwrap(), Ok(()));
        }
        wait_for(&client, &connections(""), 10).await;

        // A call that is dropped takes its queries and connections with it.
        let locked = lock().await;
        let database = Arc::clone(&slow);
        let call = tokio::spawn(async move { database.findings().await.map(drop) });
        wait_for(&client, &connections(WAITING), 5).await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        wait_for(&client, &connections(WAITING), 0).await;
        wait_for(&client, &connections(""), 6).await;

        // So does one that takes too long.
        settings.query_time = Duration::from_millis(500);
        let quick = Database::new(settings, QueryLimits::DEFAULT);
        assert_eq!(quick.severities().await.err(), Some(DbError::Time));
        assert_eq!(quick.store(&first).await, Err(DbError::Time));
        wait_for(&client, &connections(WAITING), 0).await;
        wait_for(&client, &connections(""), 6).await;
        drop(locked);

        assert_eq!(quick.store(&first).await, Ok(()));
        assert_eq!(slow.store(&first).await, Ok(()));
        let table = connect(UTC, NAME).await;
        let count = "SELECT count(*) FROM appsec";
        assert_eq!(number(&table, count).await, 103);
        drop(table);
        // The connections end with their owner.
        drop((quick, slow));
        wait_for(&client, &connections(""), 0).await;
    });
}

#[test]
#[ignore = "needs servers"]
fn an_unused_connection_is_closed_after_five_minutes() {
    // The clock can only be set in a runtime with one thread.
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap().block_on(async {
        reset(UTC).await;
        let client = connect(UTC, "postgres").await;
        let database = database(UTC);
        let row = row(&event_at("2026-12-25T10:00:00.000", 1));
        assert_eq!(database.store(&row).await, Ok(()));
        for (seconds, count) in [(290, 1), (15, 0)] {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
            // Its task ends, and then the server closes its side.
            tokio::time::sleep(Duration::from_millis(100)).await;
            wait_for(&client, &connections(""), count).await;
        }
        assert_eq!(database.store(&row).await, Ok(()));
        wait_for(&client, &connections(""), 1).await;
    });
}

#[test]
#[ignore = "needs servers"]
fn a_lost_database_is_an_error_and_comes_back() {
    run(async {
        reset(UTC).await;
        let database = database(UTC);
        let row = row(&event_at("2026-12-25T10:00:00.000", 1));
        assert_eq!(database.store(&row).await, Ok(()));
        assert!(database.findings().await.is_ok());

        let client = connect(UTC, "postgres").await;
        let allow = |allow: bool| format!("ALTER DATABASE {NAME} ALLOW_CONNECTIONS {allow}");
        client.batch_execute(&allow(false)).await.unwrap();
        let end = format!(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname='{NAME}'"
        );
        assert!(number(&client, &end).await > 0);
        wait_for(&client, &connections(""), 0).await;
        for _ in 0..3 {
            assert!(database.store(&row).await.is_err());
            assert!(database.findings().await.is_err());
        }
        client.batch_execute(&allow(true)).await.unwrap();
        assert_eq!(database.store(&row).await, Ok(()));
        assert!(database.findings().await.is_ok());

        // The connection ends during a query.
        let locked = lock().await;
        let waits = async {
            wait_for(&client, &connections(WAITING), 1).await;
            assert_eq!(number(&client, &format!("{end} {WAITING}")).await, 1);
        };
        let database = Arc::new(database);
        let other = Arc::clone(&database);
        let call = tokio::spawn(async move { other.severities().await });
        waits.await;
        assert_eq!(call.await.unwrap().err(), Some(DbError::Lost));
        drop(locked);
        assert!(database.severities().await.is_ok());
    });
}

// ---- the limits

/// Web requests for `assets` assets, each with 3 sources, URLs and parameters.
fn web_requests(assets: usize) -> Vec<Value> {
    let time = format!("{}.000", utc(SystemTime::now() - 60 * MINUTE));
    let row = |number: usize| {
        let (asset, part) = (number / 3, number % 3);
        json!({"eventtime": time, "eventname": "Web Request", "practicesubtype": "Web API", "eventseverity": "High",
            "assetid": format!("asset {asset}"), "httpsourceid": format!("192.0.2.{part}"),
            "httpuripath": format!("/{part}"), "matchedparameter": "q", "logindex": number,
            "exceptionidlist": [format!("e {asset}")]})
    };
    (0..assets * 3).map(row).collect()
}

#[test]
#[ignore = "needs servers"]
fn a_result_over_the_limit_ends_the_run() {
    run(async {
        let (_, client) = open_table(UTC).await;
        // One finding of 3 numbers for each asset, and one row in Q3 and Q7.
        insert(&client, &web_requests(20)).await;
        let limited =
            |rows, log_numbers| Database::new(settings(UTC), QueryLimits { rows, log_numbers });
        let enough = limited(20, 60);
        assert_eq!(enough.findings().await.unwrap().len(), 20);
        assert_eq!(enough.general(SystemTime::now()).await.unwrap().len(), 20);
        assert_eq!(enough.exceptions().await.unwrap().len(), 20);
        let limit = Some(DbError::Limit);
        let few_rows = limited(19, 60);
        assert_eq!(few_rows.findings().await.err(), limit);
        assert_eq!(few_rows.general(SystemTime::now()).await.err(), limit);
        assert_eq!(few_rows.exceptions().await.err(), limit);
        assert_eq!(limited(20, 59).findings().await.err(), limit);
        assert_eq!(limited(0, 0).findings().await.err(), limit);

        // The numbers of all queries count together.
        let more = |number: usize| {
            let mut row = web_requests(1)[number % 3].clone();
            row["assetid"] = json!("more");
            row["httpuripath"] = json!("/");
            row["matchedparameter"] = json!(format!("p{number}"));
            row["logindex"] = json!(1000 + number);
            row
        };
        // 3 parameters for one URL
        insert(&client, &(0..3).map(more).collect::<Vec<_>>()).await;
        assert!(limited(21, 63).findings().await.is_ok());
        assert_eq!(limited(21, 62).findings().await.err(), limit);

        for (rows, stop, expected, count) in [
            (3, 9, Ok(()), 3),
            (2, 9, Err(DbError::Limit), 2),
            (3, 1, Err(DbError::Refused("stop".to_owned())), 1),
        ] {
            let database = limited(rows, 0);
            let mut seen = 0;
            let mut each = |_: &[Option<String>]| {
                seen += 1;
                if seen == stop {
                    return Err(DbError::Refused("stop".to_owned()));
                }
                Ok(())
            };
            let logs = database.logs(
                "asset 1",
                FindingKind::ParameterName,
                "q",
                "high",
                &mut each,
            );
            assert_eq!(logs.await, expected);
            assert!(seen <= count, "{seen}");
            // The same connection does the next work.
            let ours = connections("AND application_name=''");
            let before = number(&client, &ours).await;
            let row = row(&event_at("2026-01-01T10:00:00.000", 1));
            assert_eq!(database.store(&row).await, Ok(()));
            assert_eq!(number(&client, &ours).await, before);
        }
    });
}

#[test]
#[ignore = "needs servers"]
fn large_results_are_complete() {
    run(async {
        let (database, client) = open_table(UTC).await;
        let fill = |rows: usize, columns: &str| {
            format!(
                "TRUNCATE appsec; INSERT INTO appsec (eventtime, eventname, practicesubtype, eventseverity, assetid, \
                   matchedlocation, logindex, {}) \
                 SELECT to_char(now() - interval '1 hour', 'YYYY-MM-DD\"T\"HH24:MI:SS.000'), 'Web Request', 'Web API', \
                   'High', 'a', 'body', n, {} FROM generate_series(1, {rows}) n",
                columns.split_once('|').unwrap().0,
                columns.split_once('|').unwrap().1,
            )
        };
        // one finding with 200,000 numbers
        let columns = "httpsourceid, httpuripath, matchedparameter|(n%3)::text, (n%2)::text, 'q'";
        client.batch_execute(&fill(200_000, columns)).await.unwrap();
        let begin = Instant::now();
        let findings = database.findings().await.unwrap();
        println!("a finding with 200,000 numbers: {:?}", begin.elapsed());
        assert_eq!(findings[0].1.len(), 1);
        assert_eq!(findings[0].1[0].log_ids.len(), 200_000);

        // 100,000 findings, each with 3 events
        let columns = "httpsourceid, httpuripath, matchedparameter|(n%3)::text, (n/3)::text, NULL";
        client.batch_execute(&fill(299_999, columns)).await.unwrap();
        let begin = Instant::now();
        let findings = database.findings().await.unwrap();
        println!("100,000 findings: {:?}", begin.elapsed());
        let urls = findings[0].1.iter().filter(|f| f.kind == FindingKind::Url);
        assert_eq!(urls.count(), 99_999);

        // a text of 1 MiB in 15 columns
        let text = "a\\\"é".repeat((1 << 20) / 5);
        let names = [
            "eventReferenceId",
            "httpHostName",
            "httpMethod",
            "httpUriPath",
            "httpUriQuery",
            "matchedLocation",
            "matchedParameter",
            "matchedSample",
            "sourceIp",
            "waapFoundIndicators",
            "waapIncidentType",
            "waapOverride",
            "waapUserReputation",
            "securityAction",
            "httpRequestBody",
        ];
        let mut data: serde_json::Map<String, Value> = names
            .iter()
            .map(|name| ((*name).to_owned(), json!(text)))
            .collect();
        data.insert("httpSourceId".to_owned(), json!("192.0.2.1"));
        let time = format!("{}.000", utc(SystemTime::now() - 60 * MINUTE));
        let event = json!({"log": {"eventTime": time, "eventSeverity": "High", "eventSource": {"assetId": "a"}, "eventData": data}});
        let row = row(&event);
        let begin = Instant::now();
        assert_eq!(database.store(&row).await, Ok(()));
        println!("storing 1 MiB in 15 columns: {:?}", begin.elapsed());
        let mut found = 0;
        let mut each = |row: &[Option<String>]| {
            found += row
                .iter()
                .filter(|value| value.as_deref() == Some(&text))
                .count();
            Ok(())
        };
        let begin = Instant::now();
        let logs = database.logs("a", FindingKind::Source, "192.0.2.1", "high", &mut each);
        assert_eq!(logs.await, Ok(()));
        println!("reading it: {:?}", begin.elapsed());
        assert_eq!(
            found,
            names
                .iter()
                .filter(|name| **name != "httpRequestBody")
                .count()
        );
    });
}

/// A line of the memory of this process, in MiB: `VmRSS` is what is in use, `VmHWM` the most until now.
fn memory(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name)).unwrap();
    let kib = line.split_whitespace().nth(1).unwrap();
    kib.parse::<u64>().unwrap() / 1024
}

#[test]
#[ignore = "needs servers"]
fn large_rows_after_small_ones_need_little_memory() {
    run(async {
        let (database, client) = open_table(UTC).await;
        // 1968 small rows, so that the parts are as large as they get, and then 100 rows with 1 MiB in each of
        // 15 columns, which is about the largest event
        let large = [
            "matchedsample",
            "matchedparameter",
            "matchedlocation",
            "httphostname",
            "httpmethod",
            "httpuripath",
            "httpuriquery",
            "waapincidenttype",
            "waapuserreputation",
            "waapfoundindicators",
            "waapoverride",
            "securityaction",
            "rulename",
            "practicename",
            "assetname",
        ];
        let text = "repeat('x', CASE WHEN n > 1968 THEN 1048576 ELSE 1 END)";
        let fill = format!(
            "INSERT INTO appsec (eventtime, eventseverity, httpsourceid, {}) \
             SELECT to_char(now() - interval '1 hour', 'YYYY-MM-DD\"T\"HH24:MI:SS.000'), 'High', '192.0.2.1', {} \
             FROM generate_series(1, 2068) n",
            large.join(", "),
            [text; 15].join(", ")
        );
        client.batch_execute(&fill).await.unwrap();
        // The most until now begins again.
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = memory("VmRSS");
        let mut bytes = 0;
        let mut each = |row: &[Option<String>]| {
            bytes += row.iter().flatten().map(String::len).sum::<usize>();
            Ok(())
        };
        let logs = database.logs("", FindingKind::Source, "192.0.2.1", "high", &mut each);
        assert_eq!(logs.await, Ok(()));
        assert!(bytes > 1500 << 20);
        let more = memory("VmHWM").saturating_sub(before);
        println!("100 rows of 15 MiB: {more} MiB of memory");
        assert!(more < 256, "{more} MiB");
    });
}

#[test]
#[ignore = "needs servers"]
fn the_begin_is_counted_from_now_without_telemetry() {
    run(async {
        let (database, client) = open_table(UTC).await;
        let mut rows = web_requests(1);
        let telemetry = |asset: &str, name: &str, requests: Value| json!({"eventtime": "2026-01-01T00:00:01.000", "eventname": name, "assetid": asset, "reservedngena": requests});
        rows.push(telemetry("asset 1", "WAAP telemetry", json!(5)));
        rows.push(telemetry("asset 1", "waap Telemetry", json!(7)));
        let web = |asset: Value| {
            let mut row = web_requests(1)[0].clone();
            row["assetid"] = asset;
            row
        };
        rows.extend([web(json!("<nil>")), web(json!(null)), web(json!(null))]);
        insert(&client, &rows).await;
        let now = SystemTime::now();
        let seconds = i64::try_from(now.duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
        let general = database.general(now).await.unwrap();
        let facts: Vec<_> = general
            .iter()
            .map(|(asset, g)| {
                (
                    asset.as_str(),
                    g.begin,
                    g.requests,
                    g.web_requests,
                    g.elapsed_hours,
                )
            })
            .collect();
        // Rows with the same time, agent and number count once. An asset is there once.
        let expected = [
            ("<nil>", seconds - 3600, 2, 2, 1),
            ("asset 0", seconds - 3600, 3, 3, 1),
            ("asset 1", 1_767_225_601, 7, 0, 0),
        ];
        assert_eq!(facts, expected);
    });
}
