//! Values by their meaning: which ones are equal, and where two of them differ first.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

/// The names of fields that can be shown. Any other name in an object is data.
const FIELDS: [&str; 25] = [
    "LastMonitors",
    "Monitor",
    "base64",
    "confidence_levels",
    "confidence_set",
    "decision",
    "decisions",
    "eventTitle",
    "eventType",
    "first",
    "indicators",
    "key",
    "last_window",
    "logger",
    "older",
    "second",
    "totalSources",
    "trustedSources",
    "types",
    "unifiedIndicators",
    "value",
    "version",
    "window_logger",
    "monitor",
    "written",
];

enum Work<'a> {
    Visit(&'a Value, bool),
    List(usize, bool),
    Object(Vec<&'a str>),
}

fn text(text: &str) -> String {
    // a text can always be written
    serde_json::to_string(text).unwrap_or_default()
}

/// A text that is the same for two values exactly if they count as equal. Lists have no order, except
/// `LastMonitors` and, with `ordered`, the outermost list.
pub fn canonical(value: &Value, ordered: bool) -> String {
    let mut work = vec![Work::Visit(value, ordered)];
    let mut done: Vec<String> = Vec::new();
    while let Some(next) = work.pop() {
        match next {
            Work::Visit(Value::Array(items), ordered) => {
                work.push(Work::List(items.len(), ordered));
                // the last one is visited first, so the results have the order of the list
                work.extend(items.iter().rev().map(|item| Work::Visit(item, false)));
            }
            Work::Visit(Value::Object(fields), _) => {
                // the map of serde_json is sorted by name
                work.push(Work::Object(fields.keys().map(String::as_str).collect()));
                let fields = fields.iter().rev();
                work.extend(fields.map(|(name, value)| Work::Visit(value, name == "LastMonitors")));
            }
            Work::Visit(Value::Number(number), _) => {
                let bits = number.as_f64().map(f64::to_bits);
                done.push(format!("{:016x}", bits.unwrap_or(u64::MAX)));
            }
            Work::Visit(Value::String(string), _) => done.push(text(string)),
            Work::Visit(value, _) => done.push(value.to_string()),
            Work::List(count, ordered) => {
                let mut items = done.split_off(done.len().saturating_sub(count));
                if !ordered {
                    items.sort_unstable();
                }
                done.push(format!("[{}]", items.join(",")));
            }
            Work::Object(names) => {
                let values = done.split_off(done.len().saturating_sub(names.len()));
                let fields = names.iter().zip(values);
                let fields = fields.map(|(name, value)| format!("{}:{value}", text(name)));
                done.push(format!("{{{}}}", fields.collect::<Vec<_>>().join(",")));
            }
        }
    }
    done.pop().unwrap_or_default()
}

fn field(name: &str, place: usize) -> String {
    if FIELDS.contains(&name) {
        name.to_owned()
    } else {
        format!("name {place}")
    }
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// The first place at which two values differ, as a path of fields and places in lists. The names that
/// are data are only counted, so no content is in it.
pub fn first_difference(go: &Value, ours: &Value, ordered: bool) -> String {
    let (mut go, mut ours, mut ordered) = (go, ours, ordered);
    let mut path = String::new();
    loop {
        match (go, ours) {
            (Value::Object(a), Value::Object(b)) => {
                let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
                let mut next = None;
                for (place, name) in names.into_iter().enumerate() {
                    let ordered = name == "LastMonitors";
                    let (a, b) = (a.get(name), b.get(name));
                    let same = match (a, b) {
                        (Some(a), Some(b)) => canonical(a, ordered) == canonical(b, ordered),
                        _ => false,
                    };
                    if !same {
                        path = join(&path, &field(name, place));
                        next = Some((a, b, ordered));
                        break;
                    }
                }
                let Some((Some(a), Some(b), order)) = next else {
                    return path; // the field is only on one side
                };
                (go, ours, ordered) = (a, b, order);
            }
            (Value::Array(a), Value::Array(b)) => {
                let Some((place, pair)) = different_element(a, b, ordered) else {
                    return path;
                };
                path = format!("{path}[{place}]");
                let Some((a, b)) = pair else {
                    return path;
                };
                (go, ours, ordered) = (a, b, false);
            }
            _ => return path,
        }
    }
}

type Pair<'a> = Option<(&'a Value, &'a Value)>;

/// The place of the first element of Go without an equal one, and the element that belongs to it.
fn different_element<'a>(
    go: &'a [Value],
    ours: &'a [Value],
    ordered: bool,
) -> Option<(usize, Pair<'a>)> {
    if ordered {
        let differs = |(a, b): &(&Value, &Value)| canonical(a, false) != canonical(b, false);
        let mut pairs = go.iter().zip(ours).enumerate();
        return match pairs.find(|(_, pair)| differs(pair)) {
            Some((place, pair)) => Some((place, Some(pair))),
            None if go.len() == ours.len() => None,
            None => Some((go.len().min(ours.len()), None)),
        };
    }
    let mut left: HashMap<String, usize> = HashMap::new();
    for item in ours {
        let count = left.entry(canonical(item, false)).or_default();
        *count = count.saturating_add(1);
    }
    for (place, item) in go.iter().enumerate() {
        match left.get_mut(&canonical(item, false)) {
            Some(count) if *count > 0 => *count = count.saturating_sub(1),
            _ => {
                // elements with the same key belong together
                let key = item.get("key");
                let same = |other: &&Value| key.is_some() && other.get("key") == key;
                return Some((place, ours.iter().find(same).map(|other| (item, other))));
            }
        }
    }
    (go.len() != ours.len()).then_some((go.len(), None))
}
