//! The frame for requests and answers, and the client.
//!
//! Most tests talk to a [`Server`] through memory, with a clock that stands still while there is work.
//! It goes on by itself when all sides wait.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use flate2::read::GzDecoder;
use oas_learnd::health::HealthRole;
use oas_learnd::http::client::{Client, ClientError, Pauses};
use oas_learnd::http::read::{Body, Buffer, Decoded, Refused};
use oas_learnd::http::write::date;
use oas_learnd::http::{
    ContentType, HttpLimits, Method, Reply, ReplyBody, Request, Role, Route, Server, serve,
};
use oas_learnd::storage::remote::Attempts;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::watch;
use tokio::time::Instant;

const MIB: usize = 1 << 20;
const LIMITS: HttpLimits = HttpLimits::DEFAULT;

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status,
        content_type: ContentType::Json,
        body: ReplyBody::Bytes(body.into()),
    }
}

/// What a test role does for one path.
type Work = Box<dyn Fn(&Request<'_>, &mut dyn Read) -> Reply + Send + Sync>;

/// A role with a few paths. They take every method that is known, and bodies up to 1000 bytes.
#[derive(Default)]
struct Ways {
    ways: Vec<(&'static str, u64, Work)>,
}

const TIME: Duration = Duration::from_secs(15);

impl Ways {
    fn with(
        self,
        path: &'static str,
        work: impl Fn(&Request<'_>, &mut dyn Read) -> Reply + Send + Sync + 'static,
    ) -> Self {
        self.with_limit(path, 1000, work)
    }

    fn with_limit(
        mut self,
        path: &'static str,
        limit: u64,
        work: impl Fn(&Request<'_>, &mut dyn Read) -> Reply + Send + Sync + 'static,
    ) -> Self {
        self.ways.push((path, limit, Box::new(work)));
        self
    }

    /// `/skip` does not read the body, `/read` answers with it, or with the kind of the error.
    fn usual() -> Self {
        Self::default()
            .with("/skip", |_, _| reply(200, "skipped"))
            .with("/read", |_, body| {
                let mut all = Vec::new();
                match body.read_to_end(&mut all) {
                    Ok(_) => reply(200, all),
                    Err(error) => reply(500, format!("{:?}", error.kind())),
                }
            })
    }
}

impl Role for Ways {
    fn route(&self, request: &Request<'_>) -> Option<Route> {
        let path = request.target.split(|byte| *byte == b'?').next()?;
        let (name, limit, _) = self
            .ways
            .iter()
            .find(|(name, ..)| name.as_bytes() == path)?;
        Some(Route {
            name,
            limit: *limit,
            time: TIME,
        })
    }

    fn answer(&self, route: Route, request: &Request<'_>, body: &mut dyn Read) -> Reply {
        let way = self.ways.iter().find(|(name, ..)| *name == route.name);
        way.unwrap().2(request, body)
    }

    fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
        reply(503, "late")
    }
}

/// A runtime whose clock goes on only when all sides wait.
fn paused() -> Runtime {
    Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

fn server(roles: Vec<Arc<dyn Role>>, limits: HttpLimits) -> Arc<Server> {
    let (_, stop) = watch::channel(false);
    Arc::new(Server::new(roles.into(), limits, stop))
}

fn usual() -> Arc<Server> {
    server(
        vec![Arc::new(HealthRole::new()), Arc::new(Ways::usual())],
        LIMITS,
    )
}

/// Opens a connection to `server` in memory.
fn open(server: &Arc<Server>) -> DuplexStream {
    let (near, far) = duplex(64 << 10);
    let server = Arc::clone(server);
    tokio::spawn(async move { server.connection(far).await });
    near
}

/// Sends the parts, and gives all that comes until the server closes.
async fn talk(server: &Arc<Server>, parts: &[&[u8]]) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(open(server));
    let parts: Vec<_> = parts.iter().map(|part| part.to_vec()).collect();
    let send = tokio::spawn(async move {
        for part in parts {
            // The server can have closed.
            if write.write_all(&part).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        write
    });
    let mut all = Vec::new();
    read.read_to_end(&mut all).await.unwrap();
    send.await.unwrap();
    all
}

/// Sends all at once to a new server with the usual roles.
fn ask(input: &[u8]) -> Vec<Answered> {
    paused().block_on(async { answers(&talk(&usual(), &[input]).await) })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Answered {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answered {
    fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter().filter(|(key, _)| key == name);
        let first = all.next().map(|(_, value)| value.as_str());
        assert!(all.next().is_none(), "{name} twice");
        first
    }

    fn closes(&self) -> bool {
        self.header("Connection") == Some("close")
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn without_date(mut self) -> Self {
        self.headers.retain(|(name, _)| name != "Date");
        self
    }
}

/// Reads one answer from the front. Checks what every answer needs.
fn first_answer(bytes: &[u8], without_body: bool) -> Option<(Answered, &[u8])> {
    let mut list = [httparse::EMPTY_HEADER; 16];
    let mut head = httparse::Response::new(&mut list);
    let httparse::Status::Complete(used) = head.parse(bytes).unwrap() else {
        return None;
    };
    // The agent needs exactly one space.
    let text = std::str::from_utf8(&bytes[..used]).unwrap();
    for line in text.lines().skip(1).filter(|line| !line.is_empty()) {
        let (_, value) = line.split_once(':').unwrap();
        assert!(value.starts_with(' ') && !value.starts_with("  "), "{line}");
    }
    let status = head.code.unwrap();
    let headers = head
        .headers
        .iter()
        .map(|header| {
            (
                header.name.to_owned(),
                String::from_utf8(header.value.to_vec()).unwrap(),
            )
        })
        .collect();
    let mut answered = Answered {
        status,
        headers,
        body: Vec::new(),
    };
    assert_eq!(answered.header("Transfer-Encoding"), None);
    if status == 100 {
        return Some((answered, &bytes[used..]));
    }
    assert!(answered.header("Date").is_some());
    let length: usize = answered.header("Content-Length").unwrap().parse().unwrap();
    let length = if without_body { 0 } else { length };
    answered.body = bytes.get(used..used + length)?.to_vec();
    Some((answered, &bytes[used + length..]))
}

fn answers(mut bytes: &[u8]) -> Vec<Answered> {
    let mut all = Vec::new();
    while !bytes.is_empty() {
        let (answered, rest) = first_answer(bytes, false).expect("whole answers");
        all.push(answered);
        bytes = rest;
    }
    all
}

/// Reads one answer from a connection that stays open.
async fn next_answer(stream: &mut DuplexStream) -> Answered {
    let mut bytes = Vec::new();
    loop {
        if !bytes.is_empty()
            && let Some((answered, rest)) = first_answer(&bytes, false)
        {
            assert!(rest.is_empty());
            return answered;
        }
        assert!(stream.read_buf(&mut bytes).await.unwrap() > 0, "closed");
    }
}

fn request(method: &str, target: &str, more: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("{method} {target} HTTP/1.1\r\nHost: example.com\r\n{more}\r\n");
    [head.as_bytes(), body].concat()
}

/// A request with a body and its length.
fn with_length(method: &str, target: &str, body: &[u8]) -> Vec<u8> {
    let length = format!("Content-Length: {}\r\n", body.len());
    request(method, target, &length, body)
}

fn chunked(target: &str, body: &[u8]) -> Vec<u8> {
    request("PUT", target, "Transfer-Encoding: chunked\r\n", body)
}

/// One chunk and the last one.
fn chunks(body: &[u8]) -> Vec<u8> {
    let size = format!("{:x}\r\n", body.len());
    [size.as_bytes(), body, b"\r\n0\r\n\r\n"].concat()
}

const HEALTH: &[u8] = b"GET /health/live HTTP/1.1\r\nHost: example.com\r\n\r\n";
const LAST: &[u8] = b"GET /skip HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

fn is_refused(answered: &Answered) -> bool {
    answered.status == 400
        && answered.text() == "400 Bad Request"
        && answered.header("Content-Type") == Some("text/plain; charset=utf-8")
        && answered.closes()
}

fn assert_refused(input: &[u8]) {
    let all = ask(input);
    let shown = String::from_utf8_lossy(&input[..input.len().min(200)]);
    assert_eq!(all.len(), 1, "{shown}");
    assert!(is_refused(&all[0]), "{shown}: {}", all[0].status);
}

// Golden requests

fn golden(name: &str) -> BTreeMap<u64, Value> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../oas-learnd-eval/tests/golden"
    );
    let file = File::open(format!("{folder}/05-http.{name}.jsonl.gz")).unwrap();
    BufReader::new(GzDecoder::new(file))
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
            (value["id"].as_u64().unwrap(), value)
        })
        .collect()
}

fn content(value: &Value) -> Vec<u8> {
    match value.get("base64") {
        Some(text) => BASE64_STANDARD.decode(text.as_str().unwrap()).unwrap(),
        None => value["text"].as_str().unwrap().as_bytes().to_vec(),
    }
}

/// Has the paths of a service from http.md and gives the recorded answer.
struct Recorded {
    service: String,
    reply: Mutex<Option<Reply>>,
    asked: Mutex<Vec<Asked>>,
}

struct Asked {
    method: Method,
    target: Vec<u8>,
    body: Result<Vec<u8>, ErrorKind>,
}

impl Recorded {
    fn knows(&self, request: &Request<'_>) -> bool {
        let path = request.target.split(|byte| *byte == b'?').next().unwrap();
        let path = String::from_utf8_lossy(path);
        let below = |name: &str| path == name || path.starts_with(&format!("{name}/"));
        let tenant = request.headers.get("X-Tenant-Id").unwrap_or_default();
        let setting = match path.strip_prefix("/configuration") {
            Some(rest) => rest.is_empty() || rest.starts_with('/') && !rest[1..].contains('/'),
            None => false,
        };
        match self.service.as_str() {
            "storage" => below("/api"),
            "sync" => {
                setting
                    || tenant.is_empty() && (below("/api") || below("/learning"))
                    || path == "/api/sync"
                    || path == "/learning/asset_data"
            }
            _ => {
                let asset = path.strip_prefix("/api/v2/assets/").and_then(|rest| {
                    let (_, rest) = rest.split_once('/')?;
                    Some(["statistics", "tuning", "tuning/review", "logs"].contains(&rest))
                });
                setting
                    || asset == Some(true)
                    || [
                        "/api/v1/agents/events",
                        "/api/v1/agents/events/",
                        "/api/v1/agents/events/bulk",
                        "/api/v2/process-table",
                        "/api/update-policy-crd",
                        "/api/update-policy-crd/",
                    ]
                    .contains(&path.as_ref())
            }
        }
    }
}

impl Role for Recorded {
    fn route(&self, request: &Request<'_>) -> Option<Route> {
        self.knows(request).then_some(Route {
            name: "recorded",
            limit: 64 << 20,
            time: TIME,
        })
    }

    fn answer(&self, _route: Route, request: &Request<'_>, body: &mut dyn Read) -> Reply {
        let mut all = Vec::new();
        // The storage does not read the body of a `GET`.
        let read = if request.method == Method::Get && self.service == "storage" {
            Ok(0)
        } else {
            body.read_to_end(&mut all)
        };
        self.asked.lock().unwrap().push(Asked {
            method: request.method,
            target: request.target.to_vec(),
            body: read.map(|_| all).map_err(|error| error.kind()),
        });
        self.reply.lock().unwrap().take().expect("one request")
    }

    fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
        panic!("a recorded answer is there at once")
    }
}

/// Requests that Go answers in another way, with the entry in differences.md.
const DIFFERENT: &[(&str, &[u64])] = &[
    // Go has another status, or a longer text.
    (
        "frame-status",
        &[
            323, 324, 334, 337, 338, 345, 347, 360, 389, 390, 391, 392, 393, 394, 399,
        ],
    ),
    // More than 64 headers or 64 KiB.
    ("limits", &[359, 362, 363]),
    ("equal-lengths", &[364]),
    ("length-and-chunked", &[388]),
    ("old-chunked", &[396]),
    // A header on two lines.
    ("strict-head", &[351]),
];

/// Replaces what is different in each run, in the answers about the health.
fn without_times(text: &str) -> String {
    let mut parts: Vec<_> = text.split('"').collect();
    for place in 2..parts.len() {
        if ["timestamp", "uptime"].contains(&parts[place - 2]) {
            parts[place] = "TIME";
        }
    }
    parts.join("\"")
}

#[test]
fn the_golden_requests_get_the_golden_answers() {
    let (requests, expected) = (golden("requests"), golden("answers"));
    assert_eq!((requests.len(), expected.len()), (400, 400));
    let entry = |id: u64| {
        let mut entries = DIFFERENT.iter().filter(|(_, ids)| ids.contains(&id));
        entries.next().map(|(name, _)| *name)
    };
    let mut equal = 0;
    let mut refused_by_go = 0;
    let mut per_entry = BTreeMap::new();
    let mut unexplained = Vec::new();
    for (id, value) in &requests {
        let sent = content(value);
        let wanted = &expected[id];
        let status = u16::try_from(wanted["status"].as_u64().unwrap()).unwrap();
        let is = |name: &str| wanted.get(name) == Some(&Value::Bool(true));
        let body = content(wanted);
        let kind = wanted["content_type"].as_str();
        let recorded = Arc::new(Recorded {
            service: value["service"].as_str().unwrap().to_owned(),
            reply: Mutex::new(Some(Reply {
                status,
                content_type: match kind {
                    None => ContentType::None,
                    Some("text/csv") => ContentType::Csv,
                    Some("text/plain; charset=utf-8") => ContentType::Text,
                    Some(_) => ContentType::Json,
                },
                body: ReplyBody::Bytes(body.clone()),
            })),
            asked: Mutex::default(),
        });
        let roles: Vec<Arc<dyn Role>> =
            vec![Arc::new(HealthRole::new()), Arc::clone(&recorded) as _];
        let output = paused().block_on(talk(&server(roles, LIMITS), &[&sent]));
        let without_body = sent.starts_with(b"HEAD ");
        let (mut answered, mut rest) = first_answer(&output, without_body).unwrap();
        let mut proceeded = false;
        if answered.status == 100 {
            proceeded = true;
            (answered, rest) = first_answer(rest, without_body).unwrap();
        }

        let asked = recorded.asked.lock().unwrap().pop();
        let refused = is_refused(&answered) && asked.is_none();
        // Go does not mark 417, but no service sees such a request.
        if is("refused") || status == 417 {
            refused_by_go += 1;
            assert!(refused, "{id} is refused only by Go");
        }
        let same_body = without_times(&String::from_utf8_lossy(&answered.body))
            == String::from_utf8_lossy(&body);
        let same = (answered.status, answered.header("Content-Type")) == (status, kind)
            && same_body
            && proceeded == is("continue")
            && answered.closes() == is("close");
        match (same, entry(*id)) {
            (true, None) => equal += 1,
            (false, Some(entry)) if refused => *per_entry.entry(entry).or_insert(0) += 1,
            _ => unexplained.push(*id),
        }
        if !refused {
            assert!(rest.is_empty(), "{id}: one answer");
        }
        if let Some(asked) = asked {
            check_asked(*id, &sent, &asked);
            assert_ne!(body, b"404 page not found\n", "{id} is no route");
        }
    }
    println!("equal {equal}, refused by Go {refused_by_go}, per entry {per_entry:?}");
    assert!(unexplained.is_empty(), "{unexplained:?}");
    assert_eq!((equal, refused_by_go), (378, 54));
    let count = |(name, ids): &(&'static str, &[u64])| (*name, ids.len());
    assert_eq!(per_entry, DIFFERENT.iter().map(count).collect());
}

/// The role has got the target and the body as they were sent.
fn check_asked(id: u64, sent: &[u8], asked: &Asked) {
    let mut words = sent.split(|byte| *byte == b' ');
    let method = match words.next().unwrap() {
        b"GET" => Method::Get,
        b"PUT" => Method::Put,
        b"POST" => Method::Post,
        _ => Method::Other,
    };
    assert_eq!(asked.method, method, "{id}");
    let target = words.next().unwrap();
    let target = match target.strip_prefix(b"http://storage.example.com") {
        Some(rest) => rest,
        None => target,
    };
    assert_eq!(asked.target, target, "{id}");
    if method == Method::Get && id != 219 {
        return;
    }
    let decoded: &[u8] = match id {
        375 => b"a",
        376 => b"abc",
        377 => b"d",
        378 => b"0123456789",
        379 => b"",
        380 => b"e",
        381 => b"f",
        382..=387 => {
            assert_eq!(asked.body, Err(ErrorKind::InvalidData), "{id}");
            return;
        }
        _ => {
            let end = sent.windows(4).position(|part| part == b"\r\n\r\n");
            &sent[end.unwrap() + 4..]
        }
    };
    assert_eq!(asked.body.as_deref(), Ok(decoded), "{id}");
}

// The form of requests

#[test]
fn raw_bytes_in_the_path_arrive_unchanged() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    struct Any(Arc<Mutex<Vec<Vec<u8>>>>);
    impl Role for Any {
        fn route(&self, _request: &Request<'_>) -> Option<Route> {
            Some(Route {
                name: "any",
                limit: 0,
                time: TIME,
            })
        }
        fn answer(&self, _route: Route, request: &Request<'_>, _body: &mut dyn Read) -> Reply {
            self.0.lock().unwrap().push(request.target.to_vec());
            reply(200, "")
        }
        fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
            reply(503, "")
        }
    }
    let server = server(vec![Arc::new(Any(Arc::clone(&seen)))], LIMITS);
    let runtime = paused();
    for (sent, target) in [
        ("/a<b>c`d#e\"f".as_bytes(), None),
        (b"/\xff\x80", None),
        ("/é".as_bytes(), None),
        (b"/a%2Fb%2f%00", None),
        (b"//a//b/", None),
        (b"/a?b=%zz&c=\xff%", None),
        (b"*", None),
        (b"http://example.com/a?b", Some(&b"/a?b"[..])),
        (b"HTTP://example.com:80//a", Some(b"//a")),
        (b"http://[2001:db8::1]:80", Some(b"/")),
        (b"http://192.0.2.1?a", Some(b"?a")),
    ] {
        let input = [b"GET ", sent, b" HTTP/1.1\r\nHost: example.com\r\n\r\n"].concat();
        let all = runtime.block_on(async { answers(&talk(&server, &[&input]).await) });
        assert_eq!(all[0].status, 200);
        let got = seen.lock().unwrap().pop().unwrap();
        assert_eq!(got, target.unwrap_or(sent));
    }
}

#[test]
fn a_space_in_the_path_is_400() {
    for target in [
        "/a b",
        " /a",
        "/a ",
        "/a\tb",
        "/a?b c",
        "/a\x01",
        "/a\x7f",
        "/a?\x01",
        "/%",
        "/%4",
        "/%4g",
        "/%%41",
        "a",
        "",
        "?a",
        "a:80",
        "https://example.com/",
        "http:///a",
        "http://a@b/",
        "http://a:b/",
        "http://a:+1/",
        "http://a:65536/",
        "http://[192.0.2.1]/",
        "http://[::1/",
        "http://a/%zz",
        "**",
    ] {
        assert_refused(&request("GET", target, "", b""));
    }
    for line in [
        "GET /skip HTTP/1.1 ",
        "GET /skip",
        "GET /skip HTTP/2.0",
        "GET /skip HTTP/1.10",
        "GET /skip http/1.1",
        "G@T /skip HTTP/1.1",
        "GET /skip HTTP/1.1\r",
        "",
    ] {
        assert_refused(format!("{line}\r\nHost: example.com\r\n\r\n").as_bytes());
    }
}

#[test]
fn the_host_is_needed_once() {
    let with = |version: &str, more: &str| format!("GET /skip HTTP/{version}\r\n{more}\r\n");
    for (version, more) in [
        ("1.1", ""),
        ("1.2", ""),
        ("1.1", "Host: a\r\nHost: a\r\n"),
        ("1.0", "Host: a\r\nhost: a\r\n"),
        ("1.1", "Host: a b\r\n"),
        ("1.0", "Host: a/b\r\n"),
        ("1.1", "Host: ä\r\n"),
        ("1.1", "Host : a\r\n"),
        ("1.1", "Host: a\r\n b\r\n"),
    ] {
        assert_refused(with(version, more).as_bytes());
    }
    for (version, more) in [
        ("1.0", ""),
        ("1.1", "Host:\r\n"),
        ("1.2", "Host: a:80\r\n"),
        ("1.1", "Host: [2001:db8::1]:80\r\n"),
    ] {
        assert_eq!(ask(with(version, more).as_bytes())[0].status, 200);
    }
}

#[test]
fn exactly_the_limit_of_a_head_is_good() {
    let sized = |size: usize| {
        let more = |count: usize| {
            request(
                "GET",
                "/skip",
                &format!("X: {}\r\n", "a".repeat(count)),
                b"",
            )
        };
        let without = more(0).len();
        let bytes = more(size - without);
        assert_eq!(bytes.len(), size);
        bytes
    };
    assert_eq!(ask(&sized(LIMITS.head_bytes))[0].status, 200);
    assert_refused(&sized(LIMITS.head_bytes + 1));
    let headers = |count: usize| request("GET", "/skip", &"X: 1\r\n".repeat(count - 1), b"");
    assert_eq!(ask(&headers(64))[0].status, 200);
    assert_refused(&headers(65));
    // It does not have to end.
    assert_refused(&vec![b'a'; LIMITS.head_bytes]);
}

#[test]
fn length_and_chunked_together_are_400() {
    let head = |version: &str, more: &str| {
        format!("PUT /read HTTP/{version}\r\nHost: example.com\r\n{more}\r\n0\r\n\r\n")
    };
    let chunked = "Transfer-Encoding: chunked\r\n";
    for (version, more) in [
        ("1.1", format!("{chunked}Content-Length: 5\r\n")),
        ("1.1", format!("Content-Length: 5\r\n{chunked}")),
        ("1.1", "Content-Length: 5\r\nContent-Length: 4\r\n".into()),
        ("1.1", "Content-Length: 5\r\nContent-Length: 5\r\n".into()),
        ("1.1", "Content-Length: 5, 5\r\n".into()),
        ("1.0", chunked.into()),
        ("1.1", format!("{chunked}{chunked}")),
        ("1.1", "Transfer-Encoding: chunked, chunked\r\n".into()),
        ("1.1", "Transfer-Encoding: gzip\r\n".into()),
        ("1.1", "Transfer-Encoding: gzip, chunked\r\n".into()),
        ("1.1", "Transfer-Encoding:\r\n".into()),
        ("1.1", format!("{chunked}Trailer: X-A, content-length\r\n")),
        ("1.1", "Content-Length:\r\n".into()),
        ("1.1", "Content-Length: +5\r\n".into()),
        ("1.1", "Content-Length: 5a\r\n".into()),
        ("1.1", "Content-Length: 9223372036854775808\r\n".into()),
        ("1.1", "Content-Length: 5\r\nExpect: other\r\n".into()),
    ] {
        assert_refused(head(version, &more).as_bytes());
    }
    let good = ask(&request(
        "PUT",
        "/read",
        "Content-Length: 0005\r\n",
        b"abcde",
    ));
    assert_eq!(good[0].text(), "abcde");
}

#[test]
fn the_trace_is_the_first_header_with_a_text() {
    let role = Ways::default().with("/a", |request, _| reply(200, request.trace.unwrap_or("-")));
    let server = server(vec![Arc::new(role)], LIMITS);
    let runtime = paused();
    for (headers, trace) in [
        (&b""[..], "-"),
        (b"x-request-id: c\r\nX-Trace-Id: a\r\n", "a"),
        (
            b"X-Trace-Id:\r\nX-Request-Id: c\r\nX-Correlation-Id: b\r\n",
            "b",
        ),
        (b"X-Trace-Id: \xff\r\nX-Request-Id: c\r\n", "c"),
    ] {
        let input = [b"GET /a HTTP/1.0\r\n", headers, b"\r\n"].concat();
        let all = runtime.block_on(async { answers(&talk(&server, &[&input]).await) });
        assert_eq!(all[0].text(), trace);
    }
}

// Bodies

#[test]
fn chunked_bodies_of_requests_are_read() {
    for (body, text) in [
        ("0\r\n\r\n", ""),
        ("3\r\nabc\r\n0\r\n\r\n", "abc"),
        ("1\r\na\r\n0002\r\nbc\r\n00\r\n\r\n", "abc"),
        (
            "A;x=\"y\"\r\n0123456789\r\n0;z\r\nX-A: 1\r\nX-B:\r\n\r\n",
            "0123456789",
        ),
    ] {
        let all = ask(&[chunked("/read", body.as_bytes()), LAST.to_vec()].concat());
        assert_eq!((all.len(), all[0].text()), (2, text), "{body}");
        assert!(!all[0].closes());
    }
    let line = |size: usize| format!("1;{}\r\na\r\n0\r\n\r\n", "x".repeat(size - 2));
    let trailer = |count: usize| format!("0\r\n{}\r\n", "X: 1\r\n".repeat(count));
    assert_eq!(ask(&chunked("/read", line(256).as_bytes()))[0].text(), "a");
    assert_eq!(
        ask(&chunked("/read", trailer(64).as_bytes()))[0].status,
        200
    );
    for body in [
        line(257),
        trailer(65),
        format!("0\r\nX: {}\r\n\r\n", "a".repeat(LIMITS.head_bytes)),
        "1\na\r\n0\r\n\r\n".into(),
        "1\r\na\n0\r\n\r\n".into(),
        "1\r\na\r\n0\r\n\n".into(),
        "1\r\na\r\n0\r\nX: 1\n\r\n".into(),
        "1\r\nab\r\n0\r\n\r\n".into(),
        "1 \r\na\r\n0\r\n\r\n".into(),
        "+1\r\na\r\n0\r\n\r\n".into(),
        "1;\x01\r\na\r\n0\r\n\r\n".into(),
        ";a\r\n\r\n".into(),
        "\r\n".into(),
        "00000000000000001\r\na\r\n0\r\n\r\n".into(),
        "0\r\nX : 1\r\n\r\n".into(),
        // Lines with far more bytes than their chunks.
        format!("1;{}\r\na\r\n", "x".repeat(254)).repeat(100),
    ] {
        let all = ask(&[chunked("/read", body.as_bytes()), LAST.to_vec()].concat());
        let shown = &body[..body.len().min(40)];
        assert_eq!(all.len(), 1, "{shown:?}");
        assert_eq!(
            (all[0].status, all[0].text()),
            (500, "InvalidData"),
            "{shown:?}"
        );
        assert!(all[0].closes(), "{shown:?}");
    }
}

/// Sends a request, then a second one, and tells how many answers came and the first of them.
fn and_another(first: Vec<u8>) -> (usize, Answered) {
    let all = ask(&[first, LAST.to_vec()].concat());
    (all.len(), all[0].clone())
}

#[test]
fn a_get_with_a_body_keeps_the_connection() {
    for (size, count) in [(25, 2), (MIB, 2), (MIB + 1, 1)] {
        let (answers, first) = and_another(with_length("GET", "/skip", &vec![b'a'; size]));
        assert_eq!((answers, first.text()), (count, "skipped"), "{size}");
        assert_eq!(first.closes(), count == 1);
        let body = chunks(&vec![b'a'; size]);
        let get = request("GET", "/skip", "Transfer-Encoding: chunked\r\n", &body);
        let (answers, first) = and_another(get);
        assert_eq!(
            (answers, first.text()),
            (count, "skipped"),
            "{size} chunked"
        );
    }
}

#[test]
fn a_body_that_is_too_large_is_read_and_answered_413() {
    let bytes = |size: usize| vec![b'a'; size];
    for size in [0, 999, 1000] {
        for input in [
            with_length("PUT", "/read", &bytes(size)),
            chunked("/read", &[chunks(&bytes(size))].concat()),
        ] {
            if size == 0 && input.windows(7).any(|part| part == b"chunked") {
                continue; // A chunk without data is the last one.
            }
            let (answers, first) = and_another(input);
            assert_eq!((answers, first.status, first.body.len()), (2, 200, size));
        }
    }
    // With a length nothing is read before, and with `chunked` the 1000 bytes of the limit.
    for (size, count) in [(1001, 2), (8 * MIB, 2), (8 * MIB + 1, 1)] {
        let (answers, first) = and_another(with_length("PUT", "/read", &bytes(size)));
        assert_eq!((answers, first.status, first.body.len()), (count, 413, 0));
        assert_eq!(first.header("Content-Type"), None);
        assert_eq!(first.closes(), count == 1);
    }
    for (size, count) in [(1001, 2), (8 * MIB + 1000, 2), (8 * MIB + 1001, 1)] {
        let (answers, first) = and_another(chunked("/read", &chunks(&bytes(size))));
        assert_eq!((answers, first.status, first.body.len()), (count, 413, 0));
    }
    // The role has not read it.
    let (answers, first) = and_another(with_length("PUT", "/skip", &bytes(1001)));
    assert_eq!((answers, first.status), (2, 200));
}

#[test]
fn the_error_comes_again() {
    let role = Ways::default().with("/a", |_, body| {
        let mut buffer = [0; 4];
        let mut seen = Vec::new();
        for _ in 0..5 {
            seen.push(body.read(&mut buffer).map_err(|error| error.kind()));
        }
        assert_eq!(seen[2..], [seen[2]; 3]);
        reply(200, format!("{:?}", seen[2]))
    });
    let server = server(vec![Arc::new(role)], LIMITS);
    let ask = |input: Vec<u8>| {
        paused().block_on(async { answers(&talk(&server, &[&input]).await) })[0].clone()
    };
    assert_eq!(
        ask(chunked("/a", b"1\r\na\r\nx")).text(),
        "Err(InvalidData)"
    );
    assert_eq!(ask(with_length("PUT", "/a", b"abcdef")).text(), "Ok(0)");
    assert_eq!(ask(with_length("PUT", "/a", &[0; 1001])).status, 413);
}

#[test]
fn a_body_that_ends_too_early_gets_no_answer() {
    let (sender, seen) = mpsc::channel();
    let role = Ways::usual().with("/note", move |_, body| {
        let error = std::io::copy(body, &mut std::io::sink()).unwrap_err();
        sender.send(error.kind()).unwrap();
        reply(200, "")
    });
    let server = server(vec![Arc::new(role)], LIMITS);
    for input in [
        request("PUT", "/note", "Content-Length: 5\r\n", b"abc"),
        chunked("/note", b"5\r\nabc"),
        chunked("/note", b"3\r\nabc\r\n0\r\n"),
    ] {
        paused().block_on(async {
            let mut stream = open(&server);
            stream.write_all(&input).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await.unwrap();
            assert!(all.is_empty());
        });
        assert_eq!(seen.recv().unwrap(), ErrorKind::UnexpectedEof);
    }
}

#[test]
fn continue_is_sent_when_the_body_is_read() {
    let more = "Expect: 100-Continue\r\nContent-Length: 3\r\n";
    paused().block_on(async {
        let server = usual();
        let mut stream = open(&server);
        for _ in 0..2 {
            stream
                .write_all(&request("PUT", "/read", more, b""))
                .await
                .unwrap();
            let mut early = [0; 25];
            stream.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"HTTP/1.1 100 Continue\r\n\r\n");
            stream.write_all(b"abc").await.unwrap();
            assert_eq!(next_answer(&mut stream).await.text(), "abc");
        }
        // The answer comes first. The client may send the body or not, so the connection ends.
        let large = "Expect: 100-continue\r\nContent-Length: 1001\r\n";
        for (target, more, status) in [
            ("/skip", more, 200),
            ("/other", more, 404),
            ("/read", large, 413),
        ] {
            let all = answers(&talk(&server, &[&request("PUT", target, more, b"")]).await);
            assert_eq!((all.len(), all[0].status), (1, status));
            assert!(all[0].closes());
        }
        // Without a body there is nothing to wait for.
        let none = "Expect: 100-continue\r\nContent-Length: 0\r\n";
        let all = answers(&talk(&server, &[&request("PUT", "/read", none, b"")]).await);
        assert_eq!((all.len(), all[0].status), (1, 200));
        assert!(!all[0].closes());
        // HTTP/1.0 does not know it.
        let old = b"PUT /read HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na";
        let all = answers(&talk(&server, &[old]).await);
        assert_eq!((all.len(), all[0].text()), (1, "a"));
    });
}

#[test]
fn the_reading_role_gets_a_large_body_in_parts() {
    const SIZE: u64 = 64 << 20;
    /// What the connection in memory, the buffer, the channel and the part of the role can hold, and
    /// the part that the client has begun to send.
    const WAITING: u64 = 5 * (64 << 10);
    let sent = Arc::new(AtomicU64::new(0));
    let most = Arc::new(AtomicU64::new(0));
    let (count, largest) = (Arc::clone(&sent), Arc::clone(&most));
    let role = Ways::default().with_limit("/large", SIZE, move |_, body| {
        let mut buffer = vec![0; 100_000];
        let mut taken = 0;
        loop {
            let size = body.read(&mut buffer).unwrap();
            assert!(size <= 64 << 10);
            if size == 0 {
                return reply(200, taken.to_string());
            }
            taken += size as u64;
            let waiting = count.load(Ordering::SeqCst).saturating_sub(taken);
            largest.fetch_max(waiting, Ordering::SeqCst);
        }
    });
    let server = server(vec![Arc::new(role)], LIMITS);
    let answered = paused().block_on(async {
        let mut stream = open(&server);
        let head = request("PUT", "/large", &format!("Content-Length: {SIZE}\r\n"), b"");
        stream.write_all(&head).await.unwrap();
        let part = [b'a'; 16 << 10];
        while sent.load(Ordering::SeqCst) < SIZE {
            stream.write_all(&part).await.unwrap();
            sent.fetch_add(part.len() as u64, Ordering::SeqCst);
        }
        next_answer(&mut stream).await
    });
    assert_eq!(answered.text(), SIZE.to_string());
    let most = most.load(Ordering::SeqCst);
    assert!(most <= WAITING, "{most} bytes wait");
}

/// All that a request can be cut into: the heads, the bodies and the errors.
fn read_in_parts<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> (Vec<String>, u64) {
    let mut buffer = Buffer::default();
    let mut seen = Vec::new();
    let mut body: Option<(Body, Vec<u8>)> = None;
    for part in parts {
        buffer.push(part);
        loop {
            if let Some((decoder, data)) = &mut body {
                let (used, decoded) = decoder.decode(buffer.rest(), usize::MAX, data);
                buffer.consume(used);
                match decoded {
                    Decoded::More => break,
                    Decoded::Full => panic!("there is room"),
                    Decoded::End => seen.push(format!("{data:?}")),
                    Decoded::Broken => {
                        seen.push(format!("{data:?} broken"));
                        return (seen, buffer.looked_at());
                    }
                }
                body = None;
            }
            match buffer.request(&LIMITS) {
                Ok(None) => break,
                Ok(Some(head)) => {
                    let text = head.with(|request| {
                        let names = request.headers.0.iter().map(|header| header.name);
                        format!("{:?} {}", request.target, names.collect::<String>())
                    });
                    seen.push(text);
                    body = Some((Body::new(head.length(), &LIMITS), Vec::new()));
                }
                Err(refused) => {
                    seen.push(format!("{refused:?}"));
                    return (seen, buffer.looked_at());
                }
            }
        }
    }
    (seen, buffer.looked_at())
}

#[test]
fn every_split_of_a_request_gives_the_same() {
    let good = [
        with_length("PUT", "/read?a=%", b"abc\r\n\r\n"),
        chunked(
            "/read",
            b"3;a=b\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nX: 1\r\n\r\n",
        ),
        b"GET http://example.com HTTP/1.0\nConnection: keep-alive\n\n".to_vec(),
        LAST.to_vec(),
    ]
    .concat();
    let broken = [
        with_length("PUT", "/skip", b"abc"),
        chunked("/read", b"3\r\nabc\r\n2\r\nabc"),
    ]
    .concat();
    let refused = [HEALTH, b"\r\n", LAST].concat();
    let runtime = paused();
    for (input, count, talks) in [(&good, 4, true), (&broken, 2, true), (&refused, 2, false)] {
        let (whole, _) = read_in_parts([input.as_slice()]);
        let check = |parts: Vec<&[u8]>| assert_eq!(read_in_parts(parts).0, whole);
        check(input.chunks(1).collect());
        check(input.chunks(1).flat_map(|byte| [byte, &[]]).collect());
        let server = usual();
        let all = |parts: &[&[u8]]| {
            let bytes = runtime.block_on(talk(&server, parts));
            let all = answers(&bytes).into_iter().map(Answered::without_date);
            all.collect::<Vec<_>>()
        };
        let expected = all(&[input]);
        assert_eq!(expected.len(), count);
        for cut in 0..=input.len() {
            let (first, second) = input.split_at(cut);
            check(vec![first, second]);
            if talks {
                assert_eq!(all(&[first, second]), expected, "{cut}");
            }
        }
        if talks {
            assert_eq!(all(&input.chunks(1).collect::<Vec<_>>()), expected);
        }
    }
}

#[test]
fn one_head_is_parsed_once_for_any_number_of_parts() {
    let head = |size: usize| {
        let bytes = request("GET", "/a", "", b"");
        let more = "x".repeat(size - bytes.len() - 5);
        let bytes = request("GET", "/a", &format!("X: {more}\r\n"), b"");
        assert_eq!(bytes.len(), size);
        bytes
    };
    let bytes = head(LIMITS.head_bytes);
    let (seen, looked_at) = read_in_parts(bytes.chunks(1));
    // The head and an empty body.
    assert_eq!(seen.len(), 2);
    assert_eq!(looked_at, bytes.len() as u64);
    // Many heads in one part, and the shortest lines.
    let many = b"GET / HTTP/1.0\n\n".repeat(4096);
    assert_eq!(read_in_parts([many.as_slice()]).1, many.len() as u64);
    let lines = vec![b'\n'; LIMITS.head_bytes];
    assert_eq!(read_in_parts([lines.as_slice()]), (vec!["Form".into()], 1));
    let lines = b"a\n".repeat(LIMITS.head_bytes);
    let expected = (vec!["Limit".to_owned()], LIMITS.head_bytes as u64);
    assert_eq!(read_in_parts(lines.chunks(1)), expected);
    assert_eq!(read_in_parts([lines.as_slice()]), expected);
    assert!(matches!(Buffer::default().request(&LIMITS), Ok(None)));
    let mut buffer = Buffer::default();
    buffer.push(&vec![b'a'; LIMITS.head_bytes]);
    assert!(matches!(buffer.request(&LIMITS), Err(Refused::Limit)));
}

// Answers

/// A file with these bytes that has no name any more.
fn file(bytes: &[u8]) -> File {
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let name = format!("http-{}-{number}", std::process::id());
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    file.write_all(bytes).unwrap();
    file.rewind().unwrap();
    file
}

fn of_file(bytes: &[u8], length: u64) -> Reply {
    Reply {
        status: 200,
        content_type: ContentType::Json,
        body: ReplyBody::File {
            file: file(bytes),
            length,
        },
    }
}

#[test]
fn every_answer_has_its_length() {
    let (begun, ready) = mpsc::channel();
    let role = Ways::usual()
        .with("/empty", |_, _| Reply {
            status: 200,
            content_type: ContentType::Json,
            body: ReplyBody::Empty,
        })
        .with("/panic", |_, _| panic!("on purpose"))
        .with("/file", |_, _| of_file(&[b'f'; 3000], 3000))
        .with("/large", |_, _| of_file(&vec![b'f'; 200_000], 200_000))
        .with("/no-bytes", |_, _| of_file(b"", 0))
        .with("/grown", |_, _| of_file(&[b'f'; 3000], 2000))
        .with("/bytes", |_, _| reply(200, vec![b'b'; 200_000]))
        .with("/late", move |_, body| {
            begun.send(()).unwrap();
            while body.read(&mut [0]).is_ok() {
                thread::sleep(Duration::from_millis(1));
            }
            reply(200, "")
        });
    let server = server(vec![Arc::new(HealthRole::new()), Arc::new(role)], LIMITS);
    let get = |target: &str| request("GET", target, "", b"");
    let json = Some("application/json; charset=UTF-8");
    let text = Some("text/plain; charset=utf-8");
    for (input, status, kind, length) in [
        (get("/empty"), 200, json, 0),
        (get("/other"), 404, text, 19),
        (request("POST", "/health/live", "", b""), 405, None, 0),
        (request("FOO", "/other", "", b""), 405, None, 0),
        (request("get", "/empty", "", b""), 405, None, 0),
        (request("OPTIONS", "*", "", b""), 200, None, 0),
        (get("*"), 404, text, 19),
        (with_length("PUT", "/read", &[0; 1001]), 413, None, 0),
        (get("/panic"), 500, None, 0),
        (get("/file"), 200, json, 3000),
        (get("/large"), 200, json, 200_000),
        (get("/no-bytes"), 200, json, 0),
        (get("/grown"), 200, json, 2000),
        (get("/bytes"), 200, json, 200_000),
        (request("HEAD", "/file", "", b""), 200, json, 3000),
        (request("HEAD", "/bytes", "", b""), 200, json, 200_000),
        (request("HEAD", "/other", "", b""), 404, text, 19),
        (request("HEAD", "/health/live", "", b""), 405, None, 0),
        (get("/a b"), 400, text, 15),
    ] {
        let shown = String::from_utf8_lossy(&input[..30]).into_owned();
        let output = paused().block_on(talk(&server, &[&input]));
        let head = input.starts_with(b"HEAD");
        let (answered, rest) = first_answer(&output, head).unwrap();
        assert!(rest.is_empty(), "{shown}");
        assert_eq!(answered.status, status, "{shown}");
        assert_eq!(answered.header("Content-Type"), kind, "{shown}");
        let announced = answered.header("Content-Length").unwrap();
        assert_eq!(announced, length.to_string(), "{shown}");
        let sniff = (status == 404).then_some("nosniff");
        assert_eq!(answered.header("X-Content-Type-Options"), sniff, "{shown}");
    }
    let late = late_answer(&server, &get("/late"), &ready);
    assert_eq!((late.status, late.text()), (503, "late"));
    assert!(late.closes());
}

/// The answer to a request whose role goes on until its time is over. The clock does not go on by
/// itself while a role works, so it is set when the role says that it is `ready`.
fn late_answer(server: &Arc<Server>, input: &[u8], ready: &mpsc::Receiver<()>) -> Answered {
    paused().block_on(async {
        let mut stream = open(server);
        stream.write_all(input).await.unwrap();
        while ready.try_recv().is_err() {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(TIME - Duration::from_millis(1)).await;
        let mut all = Vec::new();
        {
            let mut early = std::pin::pin!(stream.read_buf(&mut all));
            for _ in 0..10 {
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(early.as_mut().poll(&mut context).is_pending());
                tokio::task::yield_now().await;
            }
        }
        let begin = Instant::now();
        tokio::time::advance(Duration::from_millis(2)).await;
        stream.read_to_end(&mut all).await.unwrap();
        assert!(begin.elapsed() < seconds(2));
        answers(&all).remove(0)
    })
}

#[test]
fn a_file_that_is_too_short_ends_the_connection() {
    let role = Ways::usual().with("/file", |_, _| of_file(&[b'f'; 3000], 3001));
    let server = server(vec![Arc::new(role)], LIMITS);
    let input = [request("GET", "/file", "", b""), LAST.to_vec()].concat();
    let output = paused().block_on(talk(&server, &[&input]));
    assert!(output.ends_with(b"fff"));
    assert!(first_answer(&output, false).is_none());
}

#[test]
fn an_old_client_keeps_the_connection_only_if_it_asks() {
    let old = |more: &str| format!("GET /skip HTTP/1.0\r\n{more}\r\n").into_bytes();
    let (count, first) = and_another(old(""));
    assert_eq!((count, first.header("Connection")), (1, None));
    let (count, first) = and_another(old("Connection: Keep-Alive\r\n"));
    assert_eq!((count, first.header("Connection")), (2, Some("keep-alive")));
    let new = |more: &str| request("GET", "/skip", more, b"");
    let (count, first) = and_another(new("Connection: a\r\nConnection: b, Close\r\n"));
    assert_eq!((count, first.header("Connection")), (1, Some("close")));
    assert_eq!(and_another(new("Connection: a\r\n")).0, 2);
}

#[test]
fn a_date_has_the_form_of_the_header() {
    let at = |seconds| date(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
    assert_eq!(at(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(at(1_767_323_045), "Fri, 02 Jan 2026 03:04:05 GMT");
    assert_eq!(at(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
}

// Time

/// How long the connection stays open when `input` is sent and then nothing.
fn open_for(server: &Arc<Server>, input: &[u8]) -> Duration {
    paused().block_on(async {
        let begin = Instant::now();
        talk(server, &[input]).await;
        begin.elapsed()
    })
}

fn about(time: Duration, expected: Duration) -> bool {
    time >= expected && time <= expected + Duration::from_millis(5)
}

#[test]
fn a_slow_head_ends_after_ten_seconds() {
    let server = usual();
    let slow = |before: &'static [u8], wait: u64| {
        let server = Arc::clone(&server);
        paused().block_on(async move {
            let mut stream = open(&server);
            if !before.is_empty() {
                stream.write_all(before).await.unwrap();
                next_answer(&mut stream).await;
            }
            tokio::time::sleep(seconds(wait)).await;
            let begin = Instant::now();
            for byte in HEALTH {
                if stream.write_all(&[*byte]).await.is_err() {
                    return begin.elapsed();
                }
                tokio::time::sleep(seconds(1)).await;
            }
            panic!("the whole head was read");
        })
    };
    // The end is seen with the next byte.
    let time = slow(b"", 0);
    assert!(time >= seconds(10) && time < seconds(12), "{time:?}");
    // After a request, the time begins with the first byte.
    let time = slow(HEALTH, 50);
    assert!(time >= seconds(10) && time < seconds(12), "{time:?}");

    assert!(about(open_for(&server, b""), seconds(10)));
    assert!(about(open_for(&server, b"GET"), seconds(10)));
    assert!(about(open_for(&server, HEALTH), seconds(60)));
    assert!(about(
        open_for(&server, &[HEALTH, b"G"].concat()),
        seconds(10)
    ));
    // The rest of a body does not come.
    let rest = open_for(
        &server,
        &request("GET", "/skip", "Content-Length: 5\r\n", b""),
    );
    assert!(rest >= seconds(60) && rest < seconds(62), "{rest:?}");
}

#[test]
fn an_answer_that_nobody_reads_ends_the_connection() {
    let role = Ways::default().with("/large", |_, _| reply(200, vec![0; 4 * MIB]));
    let server = server(vec![Arc::new(role)], LIMITS);
    paused().block_on(async {
        let (mut near, far) = duplex(1000);
        let work = tokio::spawn(async move { server.connection(far).await });
        near.write_all(&request("GET", "/large", "", b""))
            .await
            .unwrap();
        // As long as something is read, the time begins again.
        for _ in 0..3 {
            tokio::time::sleep(seconds(50)).await;
            assert!(!work.is_finished());
            near.read_exact(&mut [0; 1000]).await.unwrap();
        }
        let begin = Instant::now();
        work.await.unwrap();
        assert!(about(begin.elapsed(), seconds(60)));
    });
}

#[test]
fn the_answer_after_the_time_is_that_of_the_role() {
    let (sender, seen) = mpsc::channel();
    let (begun, ready) = mpsc::channel();
    let role = Ways::usual().with("/late", move |request, body| {
        let mut all = Vec::new();
        if request.method == Method::Put {
            body.read_exact(&mut [0; 3]).unwrap();
        }
        // The request with one more byte waits for it when the time is over.
        let waits = request.headers.get("Content-Length") == Some(b"4");
        if waits {
            begun.send(()).unwrap();
        }
        let first = body.read_to_end(&mut all).map_err(|error| error.kind());
        if !waits {
            begun.send(()).unwrap();
        }
        // At the end, a read gives 0 until the time is over.
        let error = loop {
            match body.read(&mut [0]) {
                Ok(count) => assert_eq!(count, 0),
                Err(error) => break error.kind(),
            }
            thread::sleep(Duration::from_millis(1));
        };
        sender.send((first, error)).unwrap();
        reply(200, "too late")
    });
    let server = server(vec![Arc::new(role)], LIMITS);
    let whole = with_length("PUT", "/late", b"abc");
    let cut = request("PUT", "/late", "Content-Length: 4\r\n", b"abc");
    for (input, first) in [
        (whole, Ok(0)),
        (cut, Err(ErrorKind::TimedOut)),
        (request("GET", "/late", "", b""), Ok(0)),
    ] {
        let answered = late_answer(&server, &input, &ready);
        assert_eq!((answered.status, answered.text()), (503, "late"));
        assert!(answered.closes());
        assert_eq!(seen.recv().unwrap(), (first, ErrorKind::TimedOut));
    }
}

#[test]
fn a_panic_in_a_role_is_500_and_the_next_request_works() {
    struct Bad;
    impl Role for Bad {
        fn route(&self, request: &Request<'_>) -> Option<Route> {
            assert!(!request.target.starts_with(b"/route"), "on purpose");
            None
        }
        fn answer(&self, _route: Route, _request: &Request<'_>, _body: &mut dyn Read) -> Reply {
            reply(200, "")
        }
        fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
            reply(200, "")
        }
    }
    let role = Ways::usual().with("/panic", |_, _| panic!("on purpose"));
    let server = server(vec![Arc::new(Bad), Arc::new(role)], LIMITS);
    for (number, target) in (1..).zip(["/panic", "/route", "/panic"]) {
        let input = [request("GET", target, "", b""), LAST.to_vec()].concat();
        let all = paused().block_on(async { answers(&talk(&server, &[&input]).await) });
        assert_eq!((all.len(), all[0].status, all[0].body.len()), (1, 500, 0));
        assert!(all[0].closes());
        assert_eq!(server.panics(), number);
        let next = paused().block_on(async { answers(&talk(&server, &[LAST]).await) });
        assert_eq!(next[0].status, 200);
    }
}

// Real connections. Their time limits are far above what they need.

const LONG: Duration = Duration::from_secs(60);

struct Running {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    ended: mpsc::Receiver<std::io::Result<()>>,
}

/// Serves on a free port. There is one thread for the network, so a connection waits for its next
/// request before the server looks at anything that the client does after the answer.
fn run(roles: Vec<Arc<dyn Role>>, limits: HttpLimits) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    let (sender, ended) = mpsc::channel();
    thread::spawn(move || {
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(limits.connections + 32)
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            serve(vec![listener], roles.into(), limits, stopped).await
        });
        runtime.shutdown_background();
        let _ = sender.send(result);
    });
    Running {
        address,
        stop,
        ended,
    }
}

fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(LONG)).unwrap();
    stream.set_write_timeout(Some(LONG)).unwrap();
    stream
}

/// Reads one answer from a connection that can stay open.
fn read_answer(mut stream: &TcpStream) -> Answered {
    let mut bytes = Vec::new();
    let mut part = [0; 4096];
    loop {
        let count = stream.read(&mut part).unwrap();
        assert!(count > 0, "closed");
        bytes.extend_from_slice(&part[..count]);
        if let Some((answered, _)) = first_answer(&bytes, false) {
            return answered;
        }
    }
}

/// Whether the server has closed the connection. One that is still open after [`LONG`] is not closed.
fn is_closed(mut stream: &TcpStream) -> bool {
    match stream.read(&mut [0]) {
        Ok(count) => count == 0,
        Err(error) => !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

/// Tells when it is in `/hang`, and stays there until the sender is dropped.
fn hanging() -> (Arc<Ways>, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (begun, begins) = mpsc::channel();
    let (release, hang) = mpsc::channel::<()>();
    let hang = Mutex::new(hang);
    let role = Ways::usual().with("/hang", move |_, _| {
        begun.send(()).unwrap();
        let _ = hang
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        reply(200, "released")
    });
    (Arc::new(role), begins, release)
}

const HANG: &[u8] = b"GET /hang HTTP/1.1\r\nHost: example.com\r\n\r\n";

#[test]
fn many_connections_do_not_stop_the_health_answer() {
    let (role, begins, release) = hanging();
    let running = run(vec![Arc::new(HealthRole::new()), role], LIMITS);
    let ask_health = || {
        let mut stream = connect(running.address);
        stream.write_all(HEALTH).unwrap();
        assert_eq!(read_answer(&stream).status, 200);
        stream
    };
    let waiting: Vec<_> = (0..256).map(|_| ask_health()).collect();
    ask_health();
    let working: Vec<_> = (0..200)
        .map(|_| {
            let mut stream = connect(running.address);
            stream.write_all(HANG).unwrap();
            begins.recv_timeout(LONG).unwrap();
            stream
        })
        .collect();
    ask_health();
    // Those that have waited longest are closed.
    assert!(waiting[..200].iter().all(is_closed));
    drop(release);
    // All of them get their answers.
    for stream in &working {
        assert_eq!(read_answer(stream).text(), "released");
    }
}

#[test]
fn a_connection_with_a_request_keeps_its_place() {
    let (role, begins, release) = hanging();
    let limits = HttpLimits {
        connections: 2,
        ..LIMITS
    };
    let running = run(vec![role], limits);
    let mut first = connect(running.address);
    first.write_all(HANG).unwrap();
    begins.recv_timeout(LONG).unwrap();
    // A head that has begun.
    let mut second = connect(running.address);
    second.write_all(b"GET /skip HTTP/1.1\r\n").unwrap();
    let mut third = connect(running.address);
    third.write_all(LAST).unwrap();
    // It waits in the operating system until a place is free.
    third
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(third.read(&mut [0]).is_err());
    third.set_read_timeout(Some(LONG)).unwrap();
    // This one waits for its next request now, so the third takes its place.
    second.write_all(b"Host: example.com\r\n\r\n").unwrap();
    assert_eq!(read_answer(&second).text(), "skipped");
    assert!(is_closed(&second));
    assert_eq!(read_answer(&third).text(), "skipped");
    drop(release);
    assert_eq!(read_answer(&first).text(), "released");
}

#[test]
fn silent_connections_give_their_places_to_others() {
    let limits = HttpLimits {
        connections: 4,
        // Far above the time that the test waits.
        head_time: 10 * LONG,
        ..LIMITS
    };
    let running = run(vec![Arc::new(HealthRole::new())], limits);
    let silent: Vec<_> = (0..100).map(|_| connect(running.address)).collect();
    let mut stream = connect(running.address);
    stream.write_all(HEALTH).unwrap();
    assert_eq!(read_answer(&stream).status, 200);
    // The first ones have waited longest.
    assert!(silent[..90].iter().all(is_closed));
}

#[test]
fn a_new_connection_with_a_request_is_not_silent() {
    let (role, begins, release) = hanging();
    let limits = HttpLimits {
        connections: 1,
        ..LIMITS
    };
    let running = run(vec![role], limits);
    let mut first = connect(running.address);
    first.write_all(HANG).unwrap();
    begins.recv_timeout(LONG).unwrap();
    // They wait in the operating system with their requests, and each of them gets its answer.
    let others: Vec<_> = (0..20)
        .map(|_| {
            let mut stream = connect(running.address);
            stream.write_all(&request("GET", "/skip", "", b"")).unwrap();
            stream
        })
        .collect();
    drop(release);
    assert_eq!(read_answer(&first).text(), "released");
    for stream in &others {
        assert_eq!(read_answer(stream).text(), "skipped");
    }
}

#[test]
fn a_stop_ends_when_the_running_requests_are_answered() {
    let (role, begins, release) = hanging();
    let running = run(vec![Arc::new(HealthRole::new()), role], LIMITS);
    let mut waiting = connect(running.address);
    waiting.write_all(HEALTH).unwrap();
    assert!(!read_answer(&waiting).closes());
    let mut begun = connect(running.address);
    begun.write_all(b"GET /skip HTT").unwrap();
    let mut working = connect(running.address);
    working.write_all(HANG).unwrap();
    begins.recv_timeout(LONG).unwrap();
    running.stop.send(true).unwrap();
    assert!(is_closed(&waiting));
    assert!(is_closed(&begun));
    assert!(running.ended.try_recv().is_err());
    // The port is closed too, a moment before or after the connections.
    let begin = std::time::Instant::now();
    while TcpStream::connect(running.address).is_ok() {
        assert!(begin.elapsed() < LONG, "the port is open");
        thread::sleep(Duration::from_millis(1));
    }
    drop(release);
    let answered = read_answer(&working);
    assert_eq!(answered.text(), "released");
    assert!(answered.closes());
    running.ended.recv_timeout(LONG).unwrap().unwrap();
}

#[test]
fn the_client_reads_its_413_also_when_the_connection_ends() {
    let running = run(vec![Arc::new(Ways::usual())], LIMITS);
    for size in [1001, 8 * MIB, 8 * MIB + 1, 9 * MIB] {
        let mut stream = connect(running.address);
        let head = request("PUT", "/read", &format!("Content-Length: {size}\r\n"), b"");
        stream.write_all(&head).unwrap();
        // The other side can close before it has all.
        let _ = stream.write_all(&vec![b'a'; size]);
        assert_eq!(read_answer(&stream).status, 413, "{size}");
    }
}

// The client

/// What the server of a test does with one connection.
#[derive(Clone, Copy)]
enum Step {
    /// Reads the whole request and sends this.
    Send(&'static [u8]),
    /// Reads the head and sends this.
    Early(&'static [u8]),
    /// Reads the request and does nothing.
    Wait,
}

struct Scripted {
    port: u16,
    /// The requests as they came, without the parts of `chunked`.
    requests: mpsc::Receiver<(String, Vec<u8>)>,
}

/// Answers one connection for each step, and then no more.
fn scripted(steps: Vec<Step>) -> Scripted {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, requests) = mpsc::channel();
    thread::spawn(move || {
        let mut waiting = Vec::new();
        for step in steps {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = Buffer::default();
            let mut part = [0; 4096];
            let head = loop {
                if let Some(head) = buffer.request(&LIMITS).ok().unwrap() {
                    break head;
                }
                let count = stream.read(&mut part).unwrap();
                assert!(count > 0);
                buffer.push(&part[..count]);
            };
            let text = head.with(|request| {
                let mut text = String::from_utf8(head.method().to_vec()).unwrap();
                text += &format!(" {}", std::str::from_utf8(request.target).unwrap());
                for header in request.headers.0 {
                    let value = std::str::from_utf8(header.value).unwrap();
                    text += &format!("|{}: {value}", header.name);
                }
                text
            });
            let mut data = Vec::new();
            let mut body = Body::new(head.length(), &LIMITS);
            loop {
                if matches!(step, Step::Early(_)) {
                    break;
                }
                let (used, decoded) = body.decode(buffer.rest(), usize::MAX, &mut data);
                buffer.consume(used);
                if decoded == Decoded::End {
                    break;
                }
                assert_eq!(decoded, Decoded::More);
                match stream.read(&mut part) {
                    Ok(count @ 1..) => buffer.push(&part[..count]),
                    _ => {
                        data.extend_from_slice(b"...");
                        break;
                    }
                }
            }
            sender.send((text, data)).unwrap();
            match step {
                Step::Send(bytes) | Step::Early(bytes) => stream.write_all(bytes).unwrap(),
                Step::Wait => waiting.push(stream),
            }
        }
        drop(listener);
        // Holds the connections until the test ends.
        let _ = sender.send((String::new(), Vec::new()));
        thread::sleep(LONG);
        drop(waiting);
    });
    Scripted { port, requests }
}

struct Asking {
    client: Client,
    pauses: Arc<Mutex<Vec<Duration>>>,
}

fn asking(port: u16, attempts: Attempts, time: Duration) -> Asking {
    let pauses = Arc::new(Mutex::new(Vec::new()));
    let list = Arc::clone(&pauses);
    let numbers = AtomicU64::new(1999);
    let client = Client::with_pauses(
        &format!("http://127.0.0.1:{port}/api"),
        time,
        attempts,
        Pauses {
            sleep: Box::new(move |time| list.lock().unwrap().push(time)),
            random: Box::new(move || numbers.fetch_add(1, Ordering::Relaxed)),
        },
    );
    Asking {
        client: client.unwrap(),
        pauses,
    }
}

const OK: Step = Step::Send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
const MISSING: Step = Step::Send(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
const ERROR: Step = Step::Send(b"HTTP/1.1 500 \r\nContent-Length: 0\r\n\r\n");
const NOTHING: Step = Step::Send(b"");

#[test]
fn the_client_repeats_like_smartsync() {
    let three = Attempts::Three;
    let millis = Duration::from_millis;
    // 0 to 999 ms at random are added. The numbers of the test are 1999 and 2000.
    let all_pauses = [millis(1999), millis(2000)];
    type Result<'a> = std::result::Result<u16, ClientError>;
    let broken: Result<'_> = Err(ClientError::Broken);
    let get = |attempts, steps: &[Step], once: bool, result: Result<'_>, count: usize| {
        let server = scripted(steps.to_vec());
        let Asking { client, pauses } = asking(server.port, attempts, LONG);
        let headers = [("X-Tenant-Id", "T")];
        let answer = if once {
            client.get_once(b"/T/a%20b", &headers)
        } else {
            client.get(b"/T/a%20b", &headers)
        };
        assert_eq!(answer.map(|answer| answer.status), result);
        let expected = format!(
            "GET /api/T/a%20b|Host: 127.0.0.1:{}|Connection: close|X-Tenant-Id: T",
            server.port
        );
        for _ in 0..count {
            assert_eq!(server.requests.recv_timeout(LONG).unwrap().0, expected);
        }
        assert_eq!(*pauses.lock().unwrap(), all_pauses[..count - 1]);
    };
    get(three, &[OK], false, Ok(200), 1);
    get(three, &[MISSING], false, Ok(404), 1);
    get(three, &[ERROR, OK], false, Ok(200), 2);
    get(three, &[ERROR, NOTHING, OK], false, Ok(200), 3);
    get(three, &[ERROR, ERROR, ERROR], false, Ok(500), 3);
    get(three, &[NOTHING, NOTHING, NOTHING], false, broken, 3);
    get(three, &[ERROR], true, Ok(500), 1);
    get(three, &[NOTHING], true, broken, 1);
    get(Attempts::One, &[ERROR], false, Ok(500), 1);
    get(Attempts::One, &[NOTHING], false, broken, 1);

    let put = |attempts, steps: &[Step], result: Result<'_>, count: usize| {
        let server = scripted(steps.to_vec());
        let Asking { client, pauses } = asking(server.port, attempts, LONG);
        let mut calls = 0;
        let status = client.put(b"/T/x", &[], &mut |out| {
            calls += 1;
            out.write_all(b"ab")?;
            out.flush()?;
            out.write_all(&[b'c'; 100_000])
        });
        assert_eq!(status, result);
        assert_eq!(calls, count);
        for _ in 0..count {
            let (head, body) = server.requests.recv_timeout(LONG).unwrap();
            assert!(head.starts_with("PUT /api/T/x|"));
            assert!(head.contains("|Transfer-Encoding: chunked"));
            assert_eq!(body.len(), 100_002);
            assert!(body.starts_with(b"abc"));
        }
        assert_eq!(*pauses.lock().unwrap(), all_pauses[..count - 1]);
    };
    put(three, &[OK], Ok(200), 1);
    put(three, &[MISSING, ERROR, OK], Ok(200), 3);
    put(three, &[MISSING, MISSING, MISSING], Ok(404), 3);
    put(three, &[ERROR, NOTHING], broken, 2);
    put(Attempts::One, &[MISSING], Ok(404), 1);

    // Nobody listens.
    let free = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let refused = Some(ClientError::Connect(ErrorKind::ConnectionRefused));
    let Asking { client, pauses } = asking(free, three, LONG);
    assert_eq!(client.get(b"/x", &[]).err(), refused);
    assert_eq!(*pauses.lock().unwrap(), all_pauses);
    assert_eq!(client.put(b"/x", &[], &mut |_| Ok(())).err(), refused);
    assert_eq!(pauses.lock().unwrap().len(), 2);

    // The time is over.
    for is_get in [true, false] {
        let server = scripted(vec![Step::Wait]);
        let Asking { client, pauses } = asking(server.port, three, millis(100));
        let error = if is_get {
            client.get(b"/x", &[]).err()
        } else {
            client.put(b"/x", &[], &mut |_| Ok(())).err()
        };
        assert_eq!(error, Some(ClientError::Timeout));
        assert!(pauses.lock().unwrap().is_empty());
    }
}

#[test]
fn an_error_of_the_writer_is_not_repeated() {
    let server = scripted(vec![OK]);
    let Asking { client, pauses } = asking(server.port, Attempts::Three, LONG);
    let result = client.put(b"/x", &[], &mut |out| {
        out.write_all(&[b'a'; 70_000])?;
        Err(ErrorKind::QuotaExceeded.into())
    });
    assert_eq!(result, Err(ClientError::Body(ErrorKind::QuotaExceeded)));
    assert!(pauses.lock().unwrap().is_empty());
    // The other side sees that the end is missing.
    let (_, body) = server.requests.recv_timeout(LONG).unwrap();
    assert!(body.ends_with(b"a..."));
}

#[test]
fn an_answer_before_the_end_of_the_body_counts() {
    let answer = b"HTTP/1.1 413 \r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let server = scripted(vec![Step::Early(answer)]);
    let Asking { client, .. } = asking(server.port, Attempts::One, LONG);
    let result = client.put(b"/x", &[], &mut |out| {
        for _ in 0..1000 {
            out.write_all(&[b'a'; 70_000])?;
        }
        Ok(())
    });
    // The system of the other side can drop the answer when it closes.
    assert!(matches!(result, Ok(413) | Err(ClientError::Broken)));
}

#[test]
fn an_answer_has_one_of_three_lengths() {
    let read = |answer: &'static [u8]| {
        let server = scripted(vec![Step::Send(answer)]);
        let Asking { client, .. } = asking(server.port, Attempts::One, LONG);
        let answer = client.get(b"/x", &[]);
        answer.map(|mut answer| {
            let mut body = Vec::new();
            let end = answer.body.read_to_end(&mut body);
            let again = answer.body.read(&mut [0]).map_err(|error| error.kind());
            assert_eq!(again, end.as_ref().map(|_| 0).map_err(std::io::Error::kind));
            let end = end.err().map(|error| error.kind());
            (answer.status, String::from_utf8(body).unwrap(), end)
        })
    };
    let good = |status, body: &str| Ok((status, body.to_owned(), None));
    let bad = |body: &str, kind| Ok((200, body.to_owned(), Some(kind)));
    assert_eq!(
        read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc"),
        good(200, "ab")
    );
    assert_eq!(read(b"HTTP/1.0 200 OK\r\n\r\nabc"), good(200, "abc"));
    assert_eq!(
        read(b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n"),
        good(200, "abc")
    );
    assert_eq!(
        read(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 \r\nLink: a\r\n\r\nHTTP/1.1 204 \r\n\r\n"),
        good(204, "")
    );
    let eof = ErrorKind::UnexpectedEof;
    assert_eq!(
        read(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc"),
        bad("abc", eof)
    );
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunked = |body: &str| &*format!("{head}{body}").into_bytes().leak();
    assert_eq!(read(chunked("3\r\nabc\r\n")), bad("abc", eof));
    assert_eq!(
        read(chunked("3\r\nabc\r\nx")),
        bad("abc", ErrorKind::InvalidData)
    );
    for answer in [
        &b"HTTP/1.1 200 OK\r\nContent-Le"[..],
        b"HTTP/1.1 101 Switching\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\na",
        b"HTTP/1.1 099 \r\n\r\n",
        b"HTTP/2 200\r\n\r\n",
        b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        &*b"HTTP/1.1 100 \r\n\r\n".repeat(20).leak(),
        &*vec![b'a'; LIMITS.head_bytes].leak(),
    ] {
        assert_eq!(read(answer), Err(ClientError::Broken));
    }
}

#[test]
fn only_a_plain_address_can_be_a_base() {
    let new = |base: &str| Client::new(base, LONG, Attempts::One);
    for base in [
        "http://storage.example.com",
        "http://storage.example.com/",
        "HTTP://a_b-c:8080/api",
        "http://192.0.2.1:1/a%20b",
        "http://[2001:db8::1]:8080/api",
    ] {
        assert!(new(base).is_ok(), "{base}");
    }
    for base in [
        "",
        "storage.example.com",
        "https://storage.example.com",
        "http://",
        "http:///api",
        "http://u@storage.example.com",
        "http://u:p@storage.example.com",
        "http://a:0",
        "http://a:",
        "http://a:x",
        "http://a:65536",
        "http://a b/",
        "http://2001:db8::1/",
        "http://[2001:db8::1",
        "http://[a]/",
        "http://a/b c",
        "http://a/\r\n",
        "http://a/b?c",
        "http://a/b#c",
        "http://a?b",
    ] {
        let kind = new(base).err().map(|error| error.kind());
        assert_eq!(kind, Some(ErrorKind::InvalidInput), "{base}");
    }
    // Nothing is sent, so nobody has to listen.
    let client = new("http://192.0.2.1").ok().unwrap();
    let invalid = Some(ClientError::Connect(ErrorKind::InvalidInput));
    for (target, header) in [
        (&b"a"[..], ("X", "a")),
        (b"", ("X", "a")),
        (b"/a b", ("X", "a")),
        (b"/a\r\nX: 1", ("X", "a")),
        (b"/a", ("X", "a\r\nY: b")),
        (b"/a", ("X: a\r\nY", "b")),
        (b"/a", ("", "b")),
    ] {
        assert_eq!(client.get(target, &[header]).err(), invalid);
        assert_eq!(
            client.put(target, &[header], &mut |_| Ok(())).err(),
            invalid
        );
    }
}

#[test]
fn the_client_and_the_server_understand_each_other() {
    let hold = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&hold);
    let role = Ways::default().with_limit("/api/a", 10 << 20, move |request, body| {
        seen.store(request.method == Method::Put, Ordering::SeqCst);
        let count = std::io::copy(body, &mut std::io::sink()).unwrap();
        reply(if count == 0 { 404 } else { 200 }, vec![b'x'; 300_000])
    });
    let running = run(vec![Arc::new(role)], LIMITS);
    let Asking { client, .. } = asking(running.address.port(), Attempts::One, LONG);
    let mut answer = client.get(b"/a", &[]).ok().unwrap();
    let mut body = Vec::new();
    answer.body.read_to_end(&mut body).unwrap();
    assert_eq!((answer.status, body.len()), (404, 300_000));
    let status = client.put(b"/a", &[], &mut |out| out.write_all(&vec![b'a'; 5 << 20]));
    assert_eq!(status, Ok(200));
    assert!(hold.load(Ordering::SeqCst));
}
