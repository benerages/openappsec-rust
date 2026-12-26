//! The settings as `GET /configuration` shows them.
//!
//! This is a [`Role`](crate::http::Role) of its own with the ways below `/configuration`. The program
//! adds it if `sync` or `tuning` is on and `OAS_LEARND_LEGACY_ROUTES` is not off. Those two roles do
//! not have these ways themselves.
//!
//! All answers are made at the start, as the settings do not change.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::http::{ContentType, Method, Reply, ReplyBody, Request, Role, Route};

#[derive(Clone, Copy)]
enum Initial {
    Text(&'static str),
    Number(u64),
    Off,
}

use Initial::{Number, Off, Text};

type Defaults = &'static [(&'static str, Initial)];

const SYNC: Defaults = &[
    ("errors.code", Number(108)),
    ("errors.filepath", Text("configs/error-responses.json")),
    ("flock.root", Text("/tmp/cp/")),
    ("flock.ttl", Text("5m")),
    ("log.level", Text("info")),
    ("rp.baseurl", Text("http://<s3-bucket>/")),
    ("server.alternative_port", Number(8080)),
    ("server.configurationserver", Text("")),
    ("server.port", Number(80)),
    ("server.timeout", Text("15s")),
    ("tracer.enabled", Off),
    ("tracer.host", Text("localhost:6831")),
];

const TUNING: Defaults = &[
    ("errors.code", Number(108)),
    ("errors.filepath", Text("configs/error-responses.json")),
    ("etcd.dir", Text("waapTuning")),
    ("etcd.hosts", Text("http://smartsync-server-svc")),
    ("etcd.timeout", Text("10s")),
    ("kuberneteslistener.period", Text("30s")),
    ("log.level", Text("info")),
    ("policy.path", Text("/etc/cp/conf/local_policy.yaml")),
    ("query.db.host", Text("db")),
    ("query.db.password", Text("")),
    ("query.db.port", Text("5432")),
    ("query.db.sslmode", Text("disable")),
    ("query.db.user", Text("postgres")),
    ("query.schema.path", Text("configs/tableSchema.json")),
    ("query.tenant", Text("d62213d2-7dda-4b14-9003-b0a407809f91")),
    ("query.warningthreshold", Text("5m")),
    (
        "rp.baseurl",
        Text("http://open-appsec-shared-storage-svc/api"),
    ),
    ("rp.policyurl", Text("http://policy")),
    ("scheduler.taskinterval", Text("60m")),
    ("scheduler.tokenizerinterval", Text("24h")),
    ("scheduler.tuninginterval", Text("24h")),
    (
        "schemavalidator.schemafilepath",
        Text("api/tuningAPISchema.json"),
    ),
    ("server.configurationserver", Text("")),
    ("server.port", Number(80)),
    ("server.querytimeout", Text("10s")),
    ("server.timeout", Text("60s")),
    ("tracer.enabled", Off),
    ("tracer.host", Text("localhost:6831")),
    ("tuning.filename", Text("tuning_decisions")),
    ("tuning.threshold.mineventscount", Number(50)),
    ("tuning.threshold.minratio", Number(10)),
];

/// A key of `tuning` without a default. It is not in the object with all settings.
const STORAGE_HOST: &str = "shared_storage.host";

const ALL: &str = "/configuration";
const ONE: &str = "/configuration/{key}";
/// The name of the route for other methods.
const OTHER: &str = "other method";

pub struct SettingsRole {
    all: Vec<u8>,
    keys: BTreeMap<String, Vec<u8>>,
    unknown: Vec<u8>,
}

impl SettingsRole {
    /// `sync` and `tuning` say which of these roles are on. `variable` gives the value of a variable
    /// of the environment.
    #[must_use]
    pub fn new(variable: &dyn Fn(&str) -> Option<OsString>, sync: bool, tuning: bool) -> Self {
        let set = |name: &str| {
            variable(name)
                .filter(|value| !value.is_empty())
                .map(|value| value.to_string_lossy().into_owned())
        };
        let mut defaults = BTreeMap::new();
        // The first one counts, so `sync` goes before `tuning`.
        for (on, list) in [(sync, SYNC), (tuning, TUNING)] {
            for (key, default) in list.iter().filter(|_| on) {
                defaults.entry(*key).or_insert(*default);
            }
        }

        let mut all = Map::new();
        let mut parts = Map::new();
        let mut keys = BTreeMap::new();
        for (key, default) in defaults {
            let default = match default {
                _ if key.contains("password") => json!("***"),
                Text(text) => json!(text),
                Number(number) => json!(number),
                Off => json!(false),
            };
            let name = match key {
                "server.timeout" if !sync => "OAS_LEARND_TUNING_TIMEOUT".to_owned(),
                _ => variable_of(key),
            };
            let value = match set(&name) {
                Some(text) if !key.contains("password") => json!(text),
                _ => default.clone(),
            };
            keys.insert(key.to_owned(), to_json(&value));
            insert(&mut all, key, value);
            insert(&mut parts, key, default);
        }
        // A key with others below it shows the defaults.
        let mut open: Vec<_> = parts.into_iter().collect();
        while let Some((key, value)) = open.pop() {
            if let Value::Object(below) = value {
                for (name, value) in &below {
                    open.push((format!("{key}.{name}"), value.clone()));
                }
                keys.insert(key, to_json(&Value::Object(below)));
            }
        }
        if tuning && let Some(host) = set(&variable_of(STORAGE_HOST)) {
            keys.insert(STORAGE_HOST.to_owned(), to_json(&json!(host)));
        }

        let code = if sync {
            set("ERRORS_CODE").unwrap_or_else(|| "108".to_owned())
        } else {
            "116".to_owned()
        };
        let mut unknown = br#"{"messageId":"#.to_vec();
        unknown.extend(to_json(&json!(format!("{code}-000"))));
        unknown.extend(
            br#","message":"Requested configuration key is not set","referenceId":"","severity":"High"}"#,
        );
        Self {
            all: to_json(&Value::Object(all)),
            keys,
            unknown,
        }
    }
}

/// The key in capitals, with `_` for `.`.
fn variable_of(key: &str) -> String {
    key.replace('.', "_").to_ascii_uppercase()
}

/// Puts `value` into the objects that the parts of `key` name.
fn insert(object: &mut Map<String, Value>, key: &str, value: Value) {
    let mut object = object;
    let mut rest = key;
    while let Some((name, after)) = rest.split_once('.') {
        let below = object
            .entry(name)
            .or_insert_with(|| Value::Object(Map::new()));
        // No key of the lists is a value and an object at the same time.
        let Value::Object(below) = below else {
            return;
        };
        object = below;
        rest = after;
    }
    object.insert(rest.to_owned(), value);
}

/// JSON as Go writes it. These characters are only in texts, never between them.
fn to_json(value: &Value) -> Vec<u8> {
    let mut json = String::new();
    for c in value.to_string().chars() {
        match c {
            '<' => json.push_str("\\u003c"),
            '>' => json.push_str("\\u003e"),
            '&' => json.push_str("\\u0026"),
            '\u{2028}' => json.push_str("\\u2028"),
            '\u{2029}' => json.push_str("\\u2029"),
            _ => json.push(c),
        }
    }
    json.into_bytes()
}

/// The part of the path after `/configuration/`, empty for all settings. `None` if the path is
/// another one.
fn key<'a>(request: &Request<'a>) -> Option<&'a [u8]> {
    let path = request.target.split(|byte| *byte == b'?').next()?;
    let rest = path.strip_prefix(ALL.as_bytes())?;
    if rest.is_empty() {
        return Some(rest);
    }
    rest.strip_prefix(b"/").filter(|key| !key.contains(&b'/'))
}

fn route(name: &'static str) -> Route {
    Route {
        name,
        limit: 1 << 20,
        time: Duration::from_secs(15),
    }
}

impl Role for SettingsRole {
    fn route(&self, request: &Request<'_>) -> Option<Route> {
        if request.method != Method::Get {
            return None;
        }
        key(request).map(|key| route(if key.is_empty() { ALL } else { ONE }))
    }

    fn rest(&self, request: &Request<'_>) -> Option<Route> {
        key(request).map(|_| route(OTHER))
    }

    fn answer(&self, route: Route, request: &Request<'_>, _body: &mut dyn Read) -> Reply {
        let (status, body) = match route.name {
            ALL => (200, &self.all),
            ONE => key(request)
                .and_then(|key| std::str::from_utf8(key).ok())
                .and_then(|key| self.keys.get(&key.to_lowercase()))
                .map_or((404, &self.unknown), |value| (200, value)),
            _ => {
                return Reply {
                    status: 405,
                    content_type: ContentType::None,
                    body: ReplyBody::Empty,
                };
            }
        };
        Reply {
            status,
            content_type: ContentType::Json,
            body: ReplyBody::Bytes(body.clone()),
        }
    }

    fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
        Reply {
            status: 503,
            content_type: ContentType::None,
            body: ReplyBody::Empty,
        }
    }
}
