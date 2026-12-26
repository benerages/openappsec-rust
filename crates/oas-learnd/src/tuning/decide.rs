//! Applies a decision to the lists of an asset.
//!
//! A decision is for a kind and a title. There can be several suggestions for them, one for each
//! severity. The agent gets its decisions in a file, and the attributes of the asset have the open and
//! the decided suggestions, so there are three lists.
//!
//! The kind is a text here: one that is not known stays as it is.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::{Map, Value};

use super::collapse::{Finding, FindingKind};
use super::event::same_name;
use super::texts::log_query;

/// The decision of a suggestion that is still open.
const UNDECIDED: &str = "undecided";

/// A suggestion, or the decision about one.
#[derive(Clone, Default)]
pub struct TuneEvent {
    pub id: String,
    pub decision: String,
    /// `eventType`. A known kind has its usual spelling.
    pub kind: String,
    /// `eventTitle`
    pub title: String,
    pub severity: String,
    pub log_query: String,
    /// `None` is `null`.
    pub metrics: Option<Vec<Metric>>,
    /// `None` is `null`.
    pub attack_types: Option<Vec<String>>,
    pub enforced: bool,
    pub policy_version: i64,
    /// Fields that this program does not know.
    pub unknown: Map<String, Value>,
}

/// A number of a suggestion, such as its events.
#[derive(Clone, Default)]
pub struct Metric {
    pub name: String,
    pub count: i64,
    /// Fields that this program does not know.
    pub unknown: Map<String, Value>,
}

// ---- reading

/// `null` keeps the value.
fn read_text(value: &Value, into: &mut String) -> Option<()> {
    match value {
        Value::Null => {}
        Value::String(text) => into.clone_from(text),
        _ => return None,
    }
    Some(())
}

/// `null` keeps the value.
fn read_number(value: &Value, into: &mut i64) -> Option<()> {
    match value {
        Value::Null => {}
        Value::Number(number) => {
            // `serde_json` reads `-0` as a floating point number, like `-0.0`.
            let minus_zero = |zero: &f64| *zero == 0.0 && zero.is_sign_negative();
            let zero = || number.as_f64().filter(minus_zero).map(|_| 0);
            *into = number.as_i64().or_else(zero)?;
        }
        _ => return None,
    }
    Some(())
}

fn read_list<T>(value: &Value, read: impl Fn(&Value) -> Option<T>) -> Option<Option<Vec<T>>> {
    match value {
        Value::Null => Some(None),
        Value::Array(list) => list.iter().map(read).collect::<Option<_>>().map(Some),
        _ => None,
    }
}

/// Gives each field to `known`, with the place of its name in `names`, and collects the others.
///
/// If a name is there in several spellings, the one with the usual spelling counts.
fn read_object(
    value: &Value,
    names: &[&str],
    unknown: &mut Map<String, Value>,
    mut known: impl FnMut(usize, &Value) -> Option<()>,
) -> Option<()> {
    let object = match value {
        Value::Null => return Some(()),
        Value::Object(object) => object,
        _ => return None,
    };
    for (name, value) in object {
        if names.contains(&name.as_str()) {
            continue;
        }
        match names.iter().position(|known| same_name(name, known)) {
            Some(place) => known(place, value)?,
            None => {
                unknown.insert(name.clone(), value.clone());
            }
        }
    }
    for (place, name) in names.iter().enumerate() {
        if let Some(value) = object.get(*name) {
            known(place, value)?;
        }
    }
    Some(())
}

impl Metric {
    fn read(value: &Value) -> Option<Self> {
        let mut metric = Self::default();
        let (name, count) = (&mut metric.name, &mut metric.count);
        let names = ["metric", "count"];
        read_object(
            value,
            &names,
            &mut metric.unknown,
            |place, value| match place {
                0 => read_text(value, name),
                _ => read_number(value, count),
            },
        )?;
        Some(metric)
    }
}

/// The names of the fields in the order in which they are written.
const NAMES: [&str; 10] = [
    "id",
    "decision",
    "eventType",
    "eventTitle",
    "severity",
    "logQuery",
    "metrics",
    "attackTypes",
    "enforced",
    "policyVersion",
];

impl TuneEvent {
    /// Reads an element of a list. `None` means that a field has the wrong kind.
    pub fn read(value: &Value) -> Option<Self> {
        let mut event = Self::default();
        let mut unknown = Map::new();
        read_object(value, &NAMES, &mut unknown, |place, value| {
            match place {
                0 => read_text(value, &mut event.id)?,
                1 => read_text(value, &mut event.decision)?,
                2 => read_text(value, &mut event.kind)?,
                3 => read_text(value, &mut event.title)?,
                4 => read_text(value, &mut event.severity)?,
                5 => read_text(value, &mut event.log_query)?,
                6 => event.metrics = read_list(value, Metric::read)?,
                7 => {
                    event.attack_types = read_list(value, |value| {
                        let mut text = String::new();
                        read_text(value, &mut text).map(|()| text)
                    })?;
                }
                8 => match value {
                    Value::Null => {}
                    Value::Bool(enforced) => event.enforced = *enforced,
                    _ => return None,
                },
                _ => read_number(value, &mut event.policy_version)?,
            }
            Some(())
        })?;
        event.unknown = unknown;
        if let Some(kind) = FindingKind::from_name(&event.kind) {
            event.kind = kind.name().to_owned();
        }
        Some(event)
    }

    /// Writes it as JSON: with its unknown fields for a file, without them for an answer.
    pub fn write(&self, unknown: bool) -> String {
        let written = Written {
            what: self,
            unknown,
        };
        // Texts, numbers and values that were read from JSON can always be written.
        serde_json::to_string(&written).unwrap_or_default()
    }

    /// If it is about this kind and title.
    fn is_about(&self, kind: &str, title: &str) -> bool {
        self.kind == kind && self.title == title
    }

    fn key(&self) -> Key {
        (self.kind.clone(), self.title.clone())
    }
}

// ---- writing

/// Something that is written with or without its unknown fields.
struct Written<'a, T> {
    what: &'a T,
    unknown: bool,
}

fn write_unknown<M: SerializeMap>(
    map: &mut M,
    fields: &Map<String, Value>,
    unknown: bool,
) -> Result<(), M::Error> {
    let fields = fields.iter().filter(|_| unknown);
    fields
        .into_iter()
        .try_for_each(|(name, value)| map.serialize_entry(name, value))
}

impl Serialize for Written<'_, TuneEvent> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (event, unknown) = (self.what, self.unknown);
        let metrics = event.metrics.as_ref().map(|list| {
            let list = list.iter().map(|what| Written { what, unknown });
            list.collect::<Vec<_>>()
        });
        let [
            id,
            decision,
            kind,
            title,
            severity,
            query,
            numbers,
            types,
            enforced,
            version,
        ] = NAMES;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry(id, &event.id)?;
        map.serialize_entry(decision, &event.decision)?;
        map.serialize_entry(kind, &event.kind)?;
        map.serialize_entry(title, &event.title)?;
        map.serialize_entry(severity, &event.severity)?;
        map.serialize_entry(query, &event.log_query)?;
        map.serialize_entry(numbers, &metrics)?;
        map.serialize_entry(types, &event.attack_types)?;
        map.serialize_entry(enforced, &event.enforced)?;
        map.serialize_entry(version, &event.policy_version)?;
        write_unknown(&mut map, &event.unknown, unknown)?;
        map.end()
    }
}

impl Serialize for Written<'_, Metric> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("metric", &self.what.name)?;
        map.serialize_entry("count", &self.what.count)?;
        write_unknown(&mut map, &self.what.unknown, self.unknown)?;
        map.end()
    }
}

// ---- deciding

/// The lists of an asset.
#[derive(Clone, Default)]
pub struct Lists {
    /// The decisions in the file for the agent.
    pub for_agent: Vec<TuneEvent>,
    /// The open suggestions.
    pub open: Vec<TuneEvent>,
    /// The decided suggestions.
    pub decided: Vec<TuneEvent>,
}

/// Kind and title.
type Key = (String, String);

/// The list for a decision and a review: the one for the agent, and after it what is only in `decided`.
pub fn merged(for_agent: &[TuneEvent], decided: Vec<TuneEvent>) -> Vec<TuneEvent> {
    let mut known: HashSet<Key> = for_agent.iter().map(TuneEvent::key).collect();
    let mut list = for_agent.to_vec();
    list.extend(decided.into_iter().filter(|e| known.insert(e.key())));
    list
}

/// A list in which events are found by kind and title, and by ID, without going through it.
#[derive(Default)]
struct Indexed {
    /// `None` was taken out.
    events: Vec<Option<TuneEvent>>,
    keys: HashMap<Key, Vec<usize>>,
    ids: HashMap<String, VecDeque<usize>>,
}

impl Indexed {
    fn new(events: Vec<TuneEvent>) -> Self {
        let mut list = Self::default();
        list.extend(events);
        list
    }

    fn extend(&mut self, events: Vec<TuneEvent>) {
        for event in events {
            let place = self.events.len();
            self.keys.entry(event.key()).or_default().push(place);
            let places = self.ids.entry(event.id.clone()).or_default();
            places.push_back(place);
            self.events.push(Some(event));
        }
    }

    /// Kind and title of the first event with this ID.
    fn known(&mut self, id: &str) -> Option<Key> {
        let places = self.ids.get_mut(id)?;
        while let Some(place) = places.front() {
            if let Some(event) = self.events.get(*place).and_then(Option::as_ref) {
                return Some(event.key());
            }
            places.pop_front();
        }
        None
    }

    /// Takes out all events with this kind and title.
    fn take(&mut self, key: &Key) -> Vec<TuneEvent> {
        let places = self.keys.remove(key).unwrap_or_default().into_iter();
        places
            .filter_map(|place| self.events.get_mut(place)?.take())
            .collect()
    }

    fn into_list(self) -> Vec<TuneEvent> {
        self.events.into_iter().flatten().collect()
    }
}

/// Applies the decisions of a request, one after the other. `decided` is the stored list, not yet
/// [`merged`].
///
/// `None` means that no event of the request is known. Then nothing is to be written.
pub fn decide(wanted: &[TuneEvent], lists: Lists) -> Option<Lists> {
    let mut decided = Indexed::new(merged(&lists.for_agent, lists.decided));
    let mut for_agent = Indexed::new(lists.for_agent);
    let mut open = Indexed::new(lists.open);
    let mut changed = false;
    for wanted in wanted {
        let known = match wanted.id.as_str() {
            "" => None,
            id => decided.known(id).or_else(|| open.known(id)),
        };
        let key = known.unwrap_or_else(|| wanted.key());
        let before = decided.take(&key);
        let suggestions = open.take(&key);
        let Some(first) = before.first().or(suggestions.first()) else {
            continue;
        };
        changed = true;
        for_agent.take(&key);
        let entry = TuneEvent {
            decision: wanted.decision.clone(),
            enforced: false,
            metrics: Some(first.metrics.clone().unwrap_or_default()),
            attack_types: Some(first.attack_types.clone().unwrap_or_default()),
            ..first.clone()
        };
        if wanted.decision != UNDECIDED {
            decided.extend(vec![entry.clone()]);
            for_agent.extend(vec![entry]);
        } else if suggestions.is_empty() {
            open.extend(vec![entry]);
        } else {
            open.extend(suggestions);
        }
    }
    changed.then(|| Lists {
        for_agent: for_agent.into_list(),
        open: open.into_list(),
        decided: decided.into_list(),
    })
}

/// If there is a decision for this kind and title. The file for the agent goes before the list of the
/// attributes, and in each the first match counts.
pub fn has_decision(
    kind: &str,
    title: &str,
    for_agent: &[TuneEvent],
    decided: &[TuneEvent],
) -> bool {
    let mut all = for_agent.iter().chain(decided);
    all.find(|event| event.is_about(kind, title))
        .is_some_and(|event| event.decision != UNDECIDED)
}

/// Makes the suggestion for a finding. `id` is new for each.
pub fn suggestion(finding: &Finding, id: String) -> TuneEvent {
    let metric = |name: &str, count| Metric {
        name: name.to_owned(),
        count,
        unknown: Map::new(),
    };
    let events = metric("events", finding.count);
    let sources = metric("sources", finding.sources);
    let urls = metric("urls", finding.urls);
    let metrics = match finding.kind {
        FindingKind::Url => vec![events, sources],
        FindingKind::Source => vec![events, urls],
        FindingKind::ParameterName | FindingKind::ParameterValue => vec![events, sources, urls],
    };
    let severity = finding.severity.to_lowercase();
    TuneEvent {
        id,
        decision: UNDECIDED.to_owned(),
        kind: finding.kind.name().to_owned(),
        title: finding.title.clone(),
        log_query: log_query(finding.kind, &finding.title, &severity, &finding.asset_name),
        severity,
        metrics: Some(metrics),
        attack_types: Some(finding.attack_types.clone()),
        enforced: false,
        policy_version: 0,
        unknown: Map::new(),
    }
}
