//! What `play` and `load` send, against a small server in this process.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use oas_learnd_eval::load::{self, Shape, Work};
use oas_learnd_eval::play::{self, Address, Options};
use serde_json::{Value, json};

/// A request as it came in: method and target, headers with small names, body.
#[derive(Clone, Debug)]
struct Request {
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> &str {
        let header = self.headers.iter().find(|(n, _)| n == name);
        header.map_or("", |(_, value)| value)
    }
}

type Answer = dyn Fn(&Request) -> Vec<u8> + Send + Sync;

struct Server {
    address: Address,
    requests: Arc<Mutex<Vec<Request>>>,
}

fn read_request(from: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut line = String::new();
    if from.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut headers = Vec::new();
    let mut length = 0;
    loop {
        let mut header = String::new();
        from.read_line(&mut header).ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(": ").unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse().unwrap();
        }
        headers.push((name.to_lowercase(), value.to_owned()));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).ok()?;
    let line = line.trim_end().to_owned();
    Some(Request {
        line,
        headers,
        body,
    })
}

/// Listens on a free port until the test ends.
fn server(answer: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let answer: Arc<Answer> = Arc::new(answer);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
            thread::spawn(move || {
                let stream = stream.unwrap();
                let mut out = stream.try_clone().unwrap();
                let mut from = BufReader::new(stream);
                while let Some(request) = read_request(&mut from) {
                    let bytes = answer(&request);
                    seen.lock().unwrap().push(request);
                    if out.write_all(&bytes).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server {
        address: Address::parse(&url).unwrap(),
        requests,
    }
}

fn whole(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn chunked(status: &str, body: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    for part in body.as_bytes().chunks(7) {
        let part = std::str::from_utf8(part).unwrap();
        out += &format!("{:x}\r\n{part}\r\n", part.len());
    }
    (out + "0\r\n\r\n").into_bytes()
}

fn directory(name: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn lines(steps: &[Value]) -> String {
    steps.iter().map(|step| format!("{step}\n")).collect()
}

fn put(id: u64, step: u64, path: &str) -> Value {
    json!({"id": id, "step": step, "put": {"path": path, "text": "{}"}})
}

fn sync(id: u64, step: u64, asset: &str, kind: &str) -> Value {
    json!({"id": id, "step": step,
        "sync": {"tenant": "T", "asset": asset, "type": kind, "window": "window_1_2"}})
}

/// Plays the steps and gives the record.
fn record(server: &Server, steps: &[Value], tree: Option<PathBuf>) -> Vec<Value> {
    let options = Options {
        storage: server.address.clone(),
        sync: server.address.clone(),
        tree,
        settle: Duration::from_millis(1),
    };
    let text = lines(steps);
    play::check(text.as_bytes()).unwrap();
    let mut out = Vec::new();
    play::play(text.as_bytes(), &options, &mut out).unwrap();
    let record = String::from_utf8(out).unwrap();
    let record = record
        .lines()
        .map(|line| serde_json::from_str(line).unwrap());
    record.collect()
}

fn sent(server: &Server) -> Vec<String> {
    let requests = server.requests.lock().unwrap();
    requests
        .iter()
        .map(|request| request.line.clone())
        .collect()
}

#[test]
fn the_requests_are_those_of_the_agent() {
    let server = server(|request| {
        if request.line.contains("/internal/") {
            whole("404 Not Found", "")
        } else {
            whole("200 OK", "")
        }
    });
    let steps = [
        json!({"id": 3, "step": 0, "start": {"runs": 8}}),
        put(3, 1, "T/A/Type/Trust/window_1_2/agent-1/data.data"),
        json!({"id": 3, "step": 2, "never": ["a"]}),
        sync(3, 3, "A", "Type/Trust"),
        sync(3, 4, "A", "CentralizedData"),
        sync(3, 5, "A", "ScannersDetector"),
    ];
    let record = record(&server, &steps, None);

    let questions = |kind: &str, file: &str| {
        [
            format!("GET /api/T3/A/{kind}/internal/lastModified.data HTTP/1.1"),
            format!("GET /api/?list-type=2&prefix=T3/A/{kind}/remote HTTP/1.1"),
            format!("GET /api/T3/A/{kind}/remote/{file} HTTP/1.1"),
        ]
    };
    let mut expected = vec![
        "PUT /api/T3/A/Type/Trust/window_1_2/agent-1/data.data HTTP/1.1".to_owned(),
        "POST /api/sync HTTP/1.1".to_owned(),
    ];
    expected.extend(questions("Type/Trust", "data.data"));
    expected.push("POST /api/sync HTTP/1.1".to_owned());
    for (kind, file) in [
        ("Indicators/Confidence", "confidence.data"),
        ("Indicators/Trust", "data.data"),
        ("Type/Confidence", "confidence.data"),
        ("Type/Trust", "data.data"),
    ] {
        expected.extend(questions(kind, file));
    }
    expected.push("POST /api/sync HTTP/1.1".to_owned());
    assert_eq!(sent(&server), expected);

    let requests = server.requests.lock().unwrap().clone();
    for request in &requests {
        let names: Vec<&str> = request
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "accept-encoding",
                "connection",
                "content-length",
                "content-type",
                "host",
                "x-tenant-id"
            ]
        );
        assert_eq!(request.header("accept-encoding"), "identity");
        assert_eq!(request.header("connection"), "keep-alive");
        assert_eq!(request.header("content-type"), "application/json");
        assert_eq!(request.header("x-tenant-id"), "T3");
        // the agent sends a small gzip file with a question for a file
        let file = request.line.starts_with("GET /api/T3/");
        assert_eq!(request.body.starts_with(b"\x1f\x8b"), file);
    }
    assert_eq!(requests[0].body, b"{}");
    assert_eq!(
        requests[1].body,
        br#"{"assetId":"A","type":"Type/Trust","windowId":"window_1_2"}"#
    );

    assert_eq!(record.len(), expected.len());
    assert_eq!(
        record[0],
        json!({"id": 3, "step": 1, "request": "PUT /api/T/A/Type/Trust/window_1_2/agent-1/data.data",
            "status": 200, "content_type": "application/json; charset=UTF-8", "body": ""})
    );
    assert_eq!(record[2]["status"], 404);
    assert_eq!(record[2]["step"], 3);
}

#[test]
fn chunked_and_whole_answers_are_equal() {
    let body = "{\"a\":\"a text that needs more than one chunk\"}";
    let steps = [put(1, 0, "T/A/x"), sync(1, 1, "A", "Type/Trust")];
    let one = record(&server(move |_| whole("200 OK", body)), &steps, None);
    let other = record(&server(move |_| chunked("200 OK", body)), &steps, None);
    assert_eq!(one, other);
    assert_eq!(one[0]["body"], body);

    // bytes that are no text
    let server = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\x1f\x8b".to_vec());
    let record = record(&server, &steps, None);
    assert_eq!(record[0]["base64"], "H4s=");
    assert!(record[0].get("body").is_none());
}

#[test]
fn a_path_is_sent_as_it_is() {
    let server = server(|_| whole("200 OK", ""));
    let steps = [
        put(1, 0, "T/a+b&c#d;e/Type/Trust/window_1_2/agent/data.data"),
        sync(1, 1, "a%2Fb+c", "Type/Trust"),
    ];
    let record = record(&server, &steps, None);
    let sent = sent(&server);
    assert_eq!(
        sent[0],
        "PUT /api/T1/a+b&c#d;e/Type/Trust/window_1_2/agent/data.data HTTP/1.1"
    );
    assert_eq!(
        sent[2],
        "GET /api/T1/a%2Fb+c/Type/Trust/internal/lastModified.data HTTP/1.1"
    );
    assert_eq!(
        sent[3],
        "GET /api/?list-type=2&prefix=T1/a%2Fb+c/Type/Trust/remote HTTP/1.1"
    );
    assert_eq!(
        record[4]["request"],
        "GET /api/T/a%2Fb+c/Type/Trust/remote/data.data"
    );
}

#[test]
fn each_sequence_has_its_own_tenant() {
    let root = directory("tenants");
    let files = root.clone();
    // a storage that keeps the files, and a list with the tenant in it
    let server = server(move |request| {
        let target = request.line.split(' ').nth(1).unwrap();
        if let Some(prefix) = target.strip_prefix("/api/?list-type=2&prefix=") {
            return whole(
                "200 OK",
                &format!("<ListBucketResult><Key>{prefix}/data.data</Key></ListBucketResult>"),
            );
        }
        let path = files.join(target.strip_prefix("/api/").unwrap());
        if request.line.starts_with("PUT") {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &request.body).unwrap();
        }
        whole("200 OK", "")
    });
    let steps = [
        put(1, 0, "T/A/x"),
        sync(1, 1, "A", "Type/Trust"),
        put(17, 0, "T/A/y"),
        sync(17, 1, "A", "Type/Trust"),
    ];
    let record = record(&server, &steps, Some(root));
    let tenants: Vec<String> = {
        let requests = server.requests.lock().unwrap();
        requests
            .iter()
            .map(|r| r.header("x-tenant-id").to_owned())
            .collect()
    };
    assert_eq!(
        tenants,
        [
            "T1", "T1", "T1", "T1", "T1", "T17", "T17", "T17", "T17", "T17"
        ]
    );
    // the record has the name of the steps again
    assert!(!record.iter().any(|line| line.to_string().contains("T1")));
    let trees: Vec<&Value> = record.iter().filter(|l| l.get("tree").is_some()).collect();
    assert_eq!(
        trees,
        [
            &json!({"id": 1, "step": 1, "tree": [["T/A/x", "plain", {}]]}),
            &json!({"id": 17, "step": 1, "tree": [["T/A/y", "plain", {}]]}),
        ]
    );
    let lists: Vec<&Value> = record
        .iter()
        .filter(|l| l["body"].as_str().is_some_and(|b| b.contains("<Key>")))
        .collect();
    assert_eq!(lists.len(), 2);
    assert!(
        lists[1]["body"]
            .as_str()
            .unwrap()
            .contains("<Key>T/A/Type/Trust/remote/data.data</Key>")
    );
}

#[test]
fn a_step_that_cannot_be_played_ends_it_before_the_first_request() {
    let steps = |step: Value| lines(&[put(1, 0, "T/A/x"), step]);
    for step in [
        json!({"id": 1, "step": 1, "wait": {"seconds": 1}}),
        json!({"id": 1, "step": 1, "delete": {"path": "T/A/x"}}),
        json!({"id": 1, "step": 1, "fault": {"on": "put", "path": "T/A/x", "kind": "error"}}),
        put(1, 1, "T/A/x\r\ny"),
        sync(1, 1, "A\n", "Type/Trust"),
    ] {
        assert!(
            play::check(steps(step.clone()).as_bytes()).is_err(),
            "{step}"
        );
    }
    assert!(play::check(steps(put(1, 1, "T/A/y")).as_bytes()).is_ok());
}

#[test]
fn a_connection_that_was_closed_is_opened_again() {
    let server =
        server(|_| b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec());
    let steps = [put(1, 0, "T/A/x"), put(1, 1, "T/A/y"), put(1, 2, "T/A/z")];
    assert_eq!(record(&server, &steps, None).len(), 3);
    assert_eq!(sent(&server).len(), 3);
}

#[test]
fn an_address_has_a_host_and_a_port() {
    for good in [
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://[::1]:80/",
    ] {
        assert!(Address::parse(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "127.0.0.1",
        "https://localhost",
        "http://",
        "http://a/b",
        "http://a:x",
        "http://a b",
    ] {
        assert!(Address::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn load_counts_every_answer() {
    let run = |work: Work, answer: fn(&Request) -> Vec<u8>| {
        let server = server(answer);
        let options = load::Options {
            shape: Shape::Small,
            work,
            connections: 3,
            time: Duration::from_millis(200),
            address: server.address.clone(),
        };
        let report: Value = serde_json::from_str(&load::load(&options).unwrap().to_json()).unwrap();
        let requests = server.requests.lock().unwrap().clone();
        let mut answers: BTreeMap<String, u64> = BTreeMap::new();
        for (status, count) in report["answers"].as_object().unwrap() {
            answers.insert(status.clone(), count.as_u64().unwrap());
        }
        assert_eq!(report["requests"], requests.len());
        assert_eq!(answers.values().sum::<u64>(), requests.len() as u64);
        assert!(report["bytes"].as_u64().unwrap() > 0);
        for time in ["p50_us", "p99_us", "longest_us"] {
            assert!(report[time].is_u64(), "{report}");
        }
        assert!(report["p50_us"].as_u64() <= report["longest_us"].as_u64());
        (report, requests, answers)
    };

    // every second answer is an error
    let (_, requests, answers) = run(Work::Events, |request| {
        if request.body.len() % 2 == 0 {
            whole("200 OK", "")
        } else {
            whole("500 Internal Server Error", "{}")
        }
    });
    let good = requests.iter().filter(|r| r.body.len() % 2 == 0).count() as u64;
    assert_eq!(answers.get("200").copied().unwrap_or(0), good);
    let events: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(events["logs"].as_array().unwrap().len(), 100);
    assert_eq!(requests[0].line, "POST /api/v1/agents/events/bulk HTTP/1.1");

    for work in [Work::Get, Work::Put] {
        let (report, _, _) = run(work, |_| whole("200 OK", "x"));
        assert_eq!(report["measured"], "requests");
    }

    // a state that always has the window which was asked for last
    static LAST: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());
    let (report, requests, _) = run(Work::Window, |request| {
        let tenant = request.header("x-tenant-id").to_owned();
        if request.line.starts_with("POST /api/sync") {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let window = body["windowId"].as_str().unwrap();
            let parts: Vec<i64> = window
                .split('_')
                .skip(1)
                .map(|p| p.parse().unwrap())
                .collect();
            LAST.lock()
                .unwrap()
                .insert(tenant.clone(), parts[0] * 12 + parts[1]);
        }
        if request.line.contains("/internal/") {
            return whole("404 Not Found", "");
        }
        if request.line.contains("/remote/confidence.data") {
            let last = LAST.lock().unwrap().get(&tenant).copied().unwrap_or(0);
            return whole(
                "200 OK",
                &format!("{{\"version\":1,\"last_window\": {last}\n}}"),
            );
        }
        whole("200 OK", "")
    });
    assert_eq!(report["measured"], "windows");
    assert!(report["windows"].as_u64().unwrap() >= 3);
    for part in [
        "PUT ",
        "POST ",
        "/internal/lastModified.data",
        "?list-type=2",
        "/remote/confidence.data",
    ] {
        assert!(requests.iter().any(|r| r.line.contains(part)), "{part}");
    }
}

#[test]
fn load_does_not_wait_for_a_window_that_was_refused() {
    let server = server(|request| {
        if request.line.starts_with("POST") {
            whole("405 Method Not Allowed", "")
        } else {
            whole("200 OK", "")
        }
    });
    let mut options = load::Options {
        shape: Shape::Small,
        work: Work::Window,
        connections: 1,
        time: Duration::from_millis(50),
        address: server.address.clone(),
    };
    let report: Value = serde_json::from_str(&load::load(&options).unwrap().to_json()).unwrap();
    assert_eq!(report["windows"], 0);
    assert!(report["not_learned"].as_u64().unwrap() >= 1);
    // no question for the state was sent
    assert!(!sent(&server).iter().any(|line| line.contains("/remote")));

    // nobody listens there
    let free = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    options.address = Address::parse(&format!("http://{free}")).unwrap();
    assert!(load::load(&options).is_err());
}
