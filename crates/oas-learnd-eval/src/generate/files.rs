//! The text of the files in the steps. The fields are written out here, so that a file can also have
//! a form that the services never write.

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;

/// A character for private use. In a file, bytes that are no text take its place.
pub const NO_TEXT: char = '\u{f8ff}';

/// A key with its values, each with its sources.
#[derive(Clone, Default)]
pub struct Seen {
    pub key: String,
    pub values: Vec<(String, Vec<String>)>,
}

/// One entry of a file with centralised data.
#[derive(Clone, Default)]
pub struct CentralSeen {
    pub key: String,
    pub total: Vec<String>,
    pub indicators: Vec<(String, Vec<String>)>,
    pub types: Vec<(String, Vec<String>)>,
}

/// A state of the levels. The levels are texts, so that each digit is the one that was chosen.
#[derive(Clone, Default)]
pub struct StateText {
    pub version: Option<u64>,
    /// Key, values and time.
    pub set: Vec<(String, Vec<String>, u64)>,
    pub levels: Vec<(String, Vec<(String, &'static str)>)>,
    pub last_window: Option<i64>,
}

/// Key, value, source and number of the window.
pub type Older = (String, String, String, i64);

/// A value with the window of each of its sources.
type Windows = (String, Vec<(String, String)>);

/// How a list without elements is written.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Empty {
    #[default]
    List,
    Null,
    Missing,
}

pub fn text(text: &str) -> String {
    // a text can always be written
    serde_json::to_string(text).unwrap_or_default()
}

fn list(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

fn object(items: impl Iterator<Item = (String, String)>) -> String {
    let fields = items.map(|(name, value)| format!("{}:{value}", text(&name)));
    format!("{{{}}}", fields.collect::<Vec<_>>().join(","))
}

fn texts(items: &[String]) -> String {
    list(items.iter().map(|item| text(item)))
}

/// `{"key":K,"value":V}`, for a list without elements in the form that was asked for.
fn pair(key: &str, value: &str, empty: Empty) -> String {
    match (value, empty) {
        ("[]", Empty::Null) => format!("{{\"key\":{},\"value\":null}}", text(key)),
        ("[]", Empty::Missing) => format!("{{\"key\":{}}}", text(key)),
        _ => format!("{{\"key\":{},\"value\":{value}}}", text(key)),
    }
}

fn groups(seen: &[Seen], empty: Empty) -> String {
    list(seen.iter().map(|entry| {
        let values = entry.values.iter();
        let values = values.map(|(value, sources)| pair(value, &texts(sources), empty));
        pair(&entry.key, &list(values), empty)
    }))
}

pub fn window(seen: &[Seen], older: &[Older], empty: Empty) -> String {
    let groups = groups(seen, empty);
    if older.is_empty() {
        return format!("{{\"window_logger\":{groups}}}");
    }
    // the entries for one value follow each other, and so do those for one key
    let mut keys: Vec<(String, Vec<Windows>)> = Vec::new();
    for (key, value, source, window) in older {
        if keys.last().is_none_or(|(last, _)| last != key) {
            keys.push((key.clone(), Vec::new()));
        }
        let Some((_, values)) = keys.last_mut() else {
            continue;
        };
        if values.last().is_none_or(|(last, _)| last != value) {
            values.push((value.clone(), Vec::new()));
        }
        if let Some((_, sources)) = values.last_mut() {
            sources.push((source.clone(), window.to_string()));
        }
    }
    let older = object(keys.into_iter().map(|(key, values)| {
        let values = values.into_iter();
        let values = values.map(|(value, sources)| (value, object(sources.into_iter())));
        (key, object(values))
    }));
    format!("{{\"window_logger\":{groups},\"older\":{older}}}")
}

pub fn trust(seen: &[Seen], empty: Empty) -> String {
    format!("{{\"logger\":{}}}", groups(seen, empty))
}

/// The same form as a window: source, key and indicators.
pub fn monitor(seen: &[Seen]) -> String {
    format!("{{\"monitor\":{}}}", groups(seen, Empty::List))
}

pub fn scanners(windows: &[Vec<Seen>]) -> String {
    let windows = windows.iter().map(|sources| {
        let sources = sources.iter().map(|source| {
            let keys = source.values.iter().map(|(key, indicators)| {
                let indicators = indicators.iter();
                let indicators = indicators.map(|name| (name.clone(), "true".to_owned()));
                (key.clone(), object(indicators))
            });
            (source.key.clone(), object(keys))
        });
        format!("{{\"Monitor\":{}}}", object(sources))
    });
    format!("{{\"LastMonitors\":{}}}", list(windows))
}

pub fn central(trusted: &[String], seen: &[CentralSeen]) -> String {
    let sources = |values: &[(String, Vec<String>)]| {
        object(
            values
                .iter()
                .map(|(name, list)| (name.clone(), texts(list))),
        )
    };
    let logger = object(seen.iter().map(|entry| {
        let value = format!(
            "{{\"totalSources\":{},\"indicators\":{},\"types\":{}}}",
            texts(&entry.total),
            sources(&entry.indicators),
            sources(&entry.types)
        );
        (entry.key.clone(), value)
    }));
    format!(
        "{{\"unifiedIndicators\":{{\"trustedSources\":{},\"logger\":{logger}}}}}",
        texts(trusted)
    )
}

pub fn state(state: &StateText) -> String {
    let mut fields = Vec::new();
    if let Some(version) = state.version {
        fields.push(format!("\"version\":{version}"));
    }
    let set = state.set.iter().map(|(key, values, second)| {
        let value = format!("{{\"first\":{},\"second\":{second}}}", texts(values));
        pair(key, &value, Empty::List)
    });
    fields.push(format!("\"confidence_set\":{}", list(set)));
    let levels = state.levels.iter().map(|(key, values)| {
        let values = values.iter();
        let values = values.map(|(value, level)| pair(value, level, Empty::List));
        pair(key, &list(values), Empty::List)
    });
    fields.push(format!("\"confidence_levels\":{}", list(levels)));
    if let Some(last) = state.last_window {
        fields.push(format!("\"last_window\":{last}"));
    }
    format!("{{{}}}", fields.join(","))
}

/// Each decision is what was decided, the type and the title.
pub fn decisions(decisions: &[(&str, &str, String)]) -> String {
    let decisions = decisions.iter().map(|(decision, kind, title)| {
        format!(
            "{{\"decision\":{},\"eventType\":{},\"eventTitle\":{}}}",
            text(decision),
            text(kind),
            text(title)
        )
    });
    format!("{{\"decisions\":{}}}", list(decisions))
}

/// The bytes of a file. `no_text` takes the place of [`NO_TEXT`].
pub fn bytes(file: &str, no_text: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(file.len());
    for (place, part) in file.split(NO_TEXT).enumerate() {
        if place > 0 {
            bytes.extend_from_slice(no_text);
        }
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes
}

/// Packs a file. The header has no time and no name, so the same text gives the same bytes.
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::best());
    // writing into memory does not fail
    let written = out.write_all(bytes).and_then(|()| out.finish());
    written.unwrap_or_default()
}
