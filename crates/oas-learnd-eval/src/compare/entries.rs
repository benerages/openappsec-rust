//! The rules that belong to entries of the list of differences.
//!
//! Each rule changes the answer of Go in the way that its entry describes. If the result is equal to
//! our answer, the entry accounts for the whole difference of the step.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::allowed::Allowed;
use super::lines::{Alternative, Got, Item};
use super::ours::decoded;
use crate::generate::{Action, Answer, Step, Sync, Written};
use crate::tree::value_of;

pub const EMPTY_LIST: &str = "empty-list";
pub const TRIM_ORDER: &str = "trim-order";
pub const ENDING_ORDER: &str = "ending-order";
pub const WINDOW_OVERFLOW: &str = "window-overflow";
pub const ASSET_PATH: &str = "asset-path";

/// Whether our answers are the same for the asset `A`, apart from the names of the files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherAsset {
    Same,
    Different,
    /// The answers are from a file, or the asset has an ordinary name.
    NotTested,
}

/// Whether the asset has a character that Go treats in different ways.
pub fn is_special(asset: &str) -> bool {
    decoded(asset).contains([' ', '+', '&', '#', '%'])
}

/// One step of a sequence and what Go has done before it, in one of its runs.
pub struct Context<'a> {
    pub sequence: &'a [Step],
    pub step: u64,
    pub go: &'a [Item],
    /// The place of the answer in this run, for each item.
    pub run: &'a [usize],
    pub asset: OtherAsset,
}

impl Context<'_> {
    fn sync(&self) -> Option<&Sync> {
        let step = self.sequence.iter().find(|step| step.step == self.step)?;
        match &step.action {
            Action::Sync(sync) => Some(sync),
            _ => None,
        }
    }

    /// The JSON value that a file had before this step, if it was there.
    fn before(&self, path: &str) -> Option<Value> {
        let mut last = None;
        for step in self.sequence.iter().take_while(|s| s.step < self.step) {
            match &step.action {
                Action::Put(put) if put.path == path => {
                    last = Some(value_of(put.content.as_bytes()).1);
                }
                Action::Delete(delete) if delete.path == path => last = None,
                Action::Sync(_) => {
                    let items = self.go.iter().zip(self.run);
                    for (item, place) in items.filter(|(item, _)| item.step == step.step) {
                        let answer = item.answers.get(*place).map(|answer| &answer.got);
                        if let Some(Got::Answer(answer)) = answer {
                            let files = answer.written.iter().flatten();
                            let mut same = files.filter(|Written(name, _, _)| name == path);
                            last = same.next().map(|file| file.2.clone()).or(last);
                        }
                    }
                }
                _ => {}
            }
        }
        last
    }

    /// The state that a report has read for this file in `remote/`: a state of version 0 gives way to
    /// that of the agent.
    fn state(&self, remote: &str) -> Option<Value> {
        let own = self.before(remote);
        let version = own.as_ref().and_then(|state| state.get("version"));
        if version.is_some_and(|version| version.as_i64() != Some(0)) {
            return own;
        }
        let agent = remote.replace("/remote/", "/processed/");
        let agent = self
            .before(&agent)
            .filter(|file| file.get("base64").is_none());
        agent.or(own)
    }
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    let list = value.get(name).and_then(Value::as_array);
    list.map_or(&[], Vec::as_slice)
}

fn key(value: &Value) -> &str {
    value.get("key").and_then(Value::as_str).unwrap_or_default()
}

fn is_levels(path: &str) -> bool {
    path.ends_with("/remote/confidence.data")
}

/// Key, value and level of a state. The last level counts if one is there twice.
fn levels(state: &Value) -> BTreeMap<(&str, &str), f64> {
    let mut all = BTreeMap::new();
    for entry in list(state, "confidence_levels") {
        for value in list(entry, "value") {
            let level = value.get("value").and_then(Value::as_f64);
            all.insert((key(entry), key(value)), level.unwrap_or(0.0));
        }
    }
    all
}

/// Puts our level in place of that of Go where ours is higher and `may` allows it.
fn raise(go: &mut Value, ours: &Value, may: impl Fn(&str, &str) -> bool) -> bool {
    let levels_of_ours = levels(ours);
    let mut raised = false;
    let entries = go
        .get_mut("confidence_levels")
        .and_then(Value::as_array_mut);
    for entry in entries.into_iter().flatten() {
        let name = key(entry).to_owned();
        let values = entry.get_mut("value").and_then(Value::as_array_mut);
        for value in values.into_iter().flatten() {
            let known = levels_of_ours.get(&(name.as_str(), key(value)));
            let known = known.copied().filter(|_| may(&name, key(value)));
            if let (Some(ours), Some(level)) = (known, value.get_mut("value"))
                && level.as_f64().is_some_and(|level| level < ours)
            {
                *level = Value::from(ours);
                raised = true;
            }
        }
    }
    raised
}

/// The keys and values of a state that are there with and without white space at the ends.
fn space_groups(state: &Value) -> BTreeSet<(String, String)> {
    let levels = levels(state);
    let mut groups = BTreeSet::new();
    for (key, value) in levels.keys() {
        let plain = value.trim();
        if plain != *value && levels.contains_key(&(key, plain)) {
            groups.insert(((*key).to_owned(), (*value).to_owned()));
            groups.insert(((*key).to_owned(), plain.to_owned()));
        }
    }
    groups
}

fn has_two_endings(key: &str) -> bool {
    let without = |key: &str| {
        let key = key.strip_suffix(".html").or(key.strip_suffix(".#base64"));
        key.map(str::to_owned)
    };
    without(key).as_deref().and_then(without).is_some()
}

/// Writes `[]` for each `null` that is the `value` of a key or of a value.
fn fill(file: &mut Value, name: &str) -> bool {
    let mut filled = false;
    let mut fill = |value: &mut Value| {
        if value.is_null() {
            *value = Value::Array(Vec::new());
            filled = true;
        }
    };
    let entries = file.get_mut(name).and_then(Value::as_array_mut);
    for entry in entries.into_iter().flatten() {
        let Some(values) = entry.get_mut("value") else {
            continue;
        };
        fill(values);
        for value in values.as_array_mut().into_iter().flatten() {
            if let Some(sources) = value.get_mut("value") {
                fill(sources);
            }
        }
    }
    filled
}

/// The answer of Go with each file changed, or `None` if nothing was to change.
fn change(go: &Answer, mut with: impl FnMut(&str, &mut Value) -> bool) -> Option<Answer> {
    let mut answer = go.clone();
    let mut changed = false;
    for Written(path, _, value) in answer.written.iter_mut().flatten() {
        changed |= with(path, value);
    }
    changed.then_some(answer)
}

fn change_levels(
    go: &Answer,
    ours: &Answer,
    may: impl Fn(&str, &str, &str) -> bool,
) -> Option<Answer> {
    let files = ours.written.iter().flatten();
    let ours: BTreeMap<&str, &Value> = files.map(|file| (file.0.as_str(), &file.2)).collect();
    change(go, |path, value| match ours.get(path) {
        Some(ours) if is_levels(path) => raise(value, ours, |key, name| may(path, key, name)),
        _ => false,
    })
}

fn empty_list(go: &Answer) -> Option<Answer> {
    change(go, |path, value| {
        if path.ends_with("/Trust/remote/data.data") {
            fill(value, "logger")
        } else if path.ends_with("/msrv/carry-on.data") {
            fill(value, "window_logger")
        } else {
            false
        }
    })
}

fn trim_order(context: &Context<'_>, go: &Answer, ours: &Answer) -> Option<Answer> {
    let files = go.written.iter().flatten();
    let states = files.filter(|file| is_levels(&file.0)).filter_map(|file| {
        let state = context.state(&file.0)?;
        Some((file.0.as_str(), space_groups(&state)))
    });
    let groups: BTreeMap<_, _> = states.collect();
    change_levels(go, ours, |path, key, value| {
        let group = (key.to_owned(), value.to_owned());
        groups
            .get(path)
            .is_some_and(|groups| groups.contains(&group))
    })
}

/// Whether the name has the form of a window, but its number does not fit into 64 bits.
fn is_too_large(window: &str) -> bool {
    let parts: Vec<&str> = window.split('_').collect();
    let [_, day, number] = parts.as_slice() else {
        return false;
    };
    let is_number = |text: &str| {
        let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    let known = day.parse::<i64>().ok().zip(number.parse::<i64>().ok());
    let known = known.and_then(|(day, number)| day.checked_mul(12)?.checked_add(number));
    is_number(day) && is_number(number) && known.is_none()
}

fn window_overflow(context: &Context<'_>, go: &Answer, ours: &Answer) -> Option<Answer> {
    if !is_too_large(&context.sync()?.window) {
        return None;
    }
    let known: BTreeSet<&str> = ours
        .written
        .iter()
        .flatten()
        .map(|f| f.0.as_str())
        .collect();
    let files = go.written.as_ref()?;
    let is_extra = |file: &&Written| {
        file.0.ends_with("/msrv/carry-on.data") && !known.contains(file.0.as_str())
    };
    let mut extra = files.iter().filter(is_extra);
    let (Some(file), None) = (extra.next(), extra.next()) else {
        return None;
    };
    // T/A/Indicators/Confidence/window_0_-10/msrv/carry-on.data
    let (folder, _) = file
        .0
        .strip_suffix("/msrv/carry-on.data")?
        .rsplit_once('/')?;
    let state = context.state(&format!("{folder}/remote/confidence.data"));
    let last = state.as_ref().and_then(|state| state.get("last_window"));
    if last.is_some_and(|last| last.as_i64() != Some(0)) {
        return None;
    }
    let mut answer = go.clone();
    answer.written = Some(
        files
            .iter()
            .filter(|other| other.0 != file.0)
            .cloned()
            .collect(),
    );
    Some(answer)
}

/// The entry that accounts for the whole difference between two answers to a step.
pub fn explain(
    context: &Context<'_>,
    go: &Answer,
    ours: &Alternative,
    allowed: &Allowed,
) -> Option<&'static str> {
    let Got::Answer(answer) = &ours.got else {
        return None;
    };
    let equal = |changed: Option<Answer>| {
        changed.is_some_and(|changed| Alternative::new(None, changed).text == ours.text)
    };
    if allowed.explains_files(EMPTY_LIST) && equal(empty_list(go)) {
        return Some(EMPTY_LIST);
    }
    if allowed.explains_files(TRIM_ORDER) && equal(trim_order(context, go, answer)) {
        return Some(TRIM_ORDER);
    }
    if allowed.explains_files(ENDING_ORDER)
        && equal(change_levels(go, answer, |_, key, _| has_two_endings(key)))
    {
        return Some(ENDING_ORDER);
    }
    if allowed.explains_files(WINDOW_OVERFLOW) && equal(window_overflow(context, go, answer)) {
        return Some(WINDOW_OVERFLOW);
    }
    let special = context.sync().is_some_and(|sync| is_special(&sync.asset));
    let asset = special && context.asset != OtherAsset::Different;
    (allowed.explains_files(ASSET_PATH) && asset).then_some(ASSET_PATH)
}
