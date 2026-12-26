//! The rules that belong to entries of the list of differences.
//!
//! Each rule changes the answer of Go in the way that its entry describes. If the result is equal to
//! our answer, the entry accounts for the whole difference of the step.

use std::collections::BTreeMap;

use serde_json::Value;

use super::allowed::Allowed;
use super::lines::{Alternative, Got, Item};
use super::ours::{decoded, state_path};
use crate::generate::{Action, Answer, ReadKind, Step, Sync, Written};
use crate::tree::value_of;

pub const EMPTY_LIST: &str = "empty-list";
pub const TRIM_ORDER: &str = "trim-order";
pub const ENDING_ORDER: &str = "ending-order";
pub const WINDOW_OVERFLOW: &str = "window-overflow";
pub const ASSET_PATH: &str = "asset-path";

/// Whether our answers are the same for the asset `A`, apart from the names of the files.
pub enum OtherAsset {
    /// They are. With them come our answers with the names that Go gives to the files.
    Same(Vec<Item>),
    /// They are not, or the asset has an ordinary name.
    Different,
    /// The answers are from a file.
    NotTested,
}

/// Whether the asset has a character that Go treats in different ways.
pub fn is_special(asset: &str) -> bool {
    decoded(asset).contains([' ', '+', '&', '#', '%'])
}

/// The answers of one side in one of its runs: the place of the answer for each item.
#[derive(Clone, Copy)]
pub struct Run<'a> {
    pub items: &'a [Item],
    pub places: &'a [usize],
}

impl<'a> Run<'a> {
    /// Each item with its answer in this run.
    pub fn answers(self) -> impl Iterator<Item = (&'a Item, &'a Alternative)> {
        let items = self.items.iter().zip(self.places);
        // `combinations` has only places that exist
        items.filter_map(|(item, place)| Some((item, item.answers.get(*place)?)))
    }
}

/// One step of a sequence, and what both sides have done before it.
pub struct Context<'a> {
    pub sequence: &'a [Step],
    pub step: u64,
    pub go: Run<'a>,
    pub ours: Run<'a>,
    /// Our answers are from a file, so nothing says how they are for another asset.
    pub untested: bool,
}

impl Context<'_> {
    fn action(&self) -> Option<&Action> {
        let step = self.sequence.iter().find(|step| step.step == self.step)?;
        Some(&step.action)
    }

    fn sync(&self) -> Option<&Sync> {
        match self.action()? {
            Action::Sync(sync) => Some(sync),
            _ => None,
        }
    }

    /// The JSON value that a file of this side had before this step, if it was there.
    fn before(&self, side: Run<'_>, path: &str) -> Option<Value> {
        let mut last = None;
        for step in self.sequence.iter().take_while(|s| s.step < self.step) {
            match &step.action {
                Action::Put(put) if put.path == path => {
                    last = Some(value_of(put.content.as_bytes()).1);
                }
                Action::Delete(delete) if delete.path == path => last = None,
                Action::Sync(_) => {
                    for (_, answer) in side.answers().filter(|(item, _)| item.step == step.step) {
                        if let Got::Answer(answer) = &answer.got {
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
    /// that of the agent. Without a file nothing is learned from a state: it is empty, or that of the
    /// agent is only copied.
    fn state(&self, side: Run<'_>, remote: &str) -> Option<Value> {
        let own = self.before(side, remote)?;
        let version = own.get("version");
        if version.is_some_and(|version| version.as_i64() != Some(0)) {
            return Some(own);
        }
        let agent = remote.replace("/remote/", "/processed/");
        // `null` is a state without anything, any other value that is no object is damaged
        let is_state = |file: &Value| file.is_null() || file.is_object();
        let agent = self
            .before(side, &agent)
            .filter(|file| is_state(file) && file.get("base64").is_none());
        Some(agent.unwrap_or(own))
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

/// Puts our level in place of that of Go where ours is higher and `may` allows it. It gets key and
/// value, the level of Go and ours.
fn raise(go: &mut Value, ours: &Value, may: impl Fn((&str, &str), f64, f64) -> bool) -> bool {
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
            let level = value.get("value").and_then(Value::as_f64);
            if let (Some(ours), Some(level)) = (known.copied(), level)
                && level < ours
                && may((&name, key(value)), level, ours)
                && let Some(level) = value.get_mut("value")
            {
                *level = Value::from(ours);
                raised = true;
            }
        }
    }
    raised
}

/// Whether two levels are equal after one addition that can round in another way.
fn is_close(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-9 * a.abs().max(1.0)
}

/// Whether one window can make `go` out of the level `from` and `ours` out of the level `ours_from`: the
/// level stays, it is lowered because the value was not seen, or both have the same step.
fn is_same_window((from, ours_from): (f64, f64), (go, ours): (f64, f64)) -> bool {
    // the step of a value without sources, and the double of it for a benign key
    let falls = |step: f64| {
        let after = |level: f64| (level.max(0.0) - step).max(0.0);
        is_close(go, after(from)) && is_close(ours, after(ours_from))
    };
    let stays = |ratio: f64| {
        (go.to_bits(), ours.to_bits()) == ((from * ratio).to_bits(), (ours_from * ratio).to_bits())
    };
    let step = go - from.max(0.0);
    let rises = step >= 0.0 && is_close(ours, ours_from.max(0.0) + step);
    stays(1.0) || stays(0.8) || rises || falls(20.0) || falls(40.0)
}

/// The levels of a value that is there with and without white space at its ends, on one side.
struct Group {
    own: f64,
    /// The highest one of the group.
    highest: f64,
}

/// The values of a state that belong to such a group.
fn space_groups(state: &Value) -> BTreeMap<(String, String), Group> {
    let levels = levels(state);
    let mut highest: BTreeMap<(&str, &str), (usize, f64)> = BTreeMap::new();
    for ((key, value), level) in &levels {
        if levels.contains_key(&(*key, value.trim())) {
            let (count, all) = highest.entry((*key, value.trim())).or_insert((0, *level));
            *count = count.saturating_add(1);
            *all = all.max(*level);
        }
    }
    let groups = levels.iter().filter_map(|((key, value), own)| {
        let (count, highest) = *highest.get(&(*key, value.trim()))?;
        let group = Group { own: *own, highest };
        (count > 1).then_some((((*key).to_owned(), (*value).to_owned()), group))
    });
    groups.collect()
}

/// The key without its ending, as the new state takes over its levels.
fn without_ending(key: &str) -> Option<&str> {
    key.strip_suffix(".html").or(key.strip_suffix(".#base64"))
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
    may: impl Fn(&str, (&str, &str), f64, f64) -> bool,
) -> Option<Answer> {
    let files = ours.written.iter().flatten();
    let ours: BTreeMap<&str, &Value> = files.map(|file| (file.0.as_str(), &file.2)).collect();
    change(go, |path, value| match ours.get(path) {
        Some(ours) if is_levels(path) => {
            raise(value, ours, |name, go, ours| may(path, name, go, ours))
        }
        _ => false,
    })
}

fn empty_list(context: &Context<'_>, go: &Answer) -> Option<Answer> {
    if let Some(Action::Read(read)) = context.action() {
        // what a file has if it is written again
        let list = match read.kind {
            ReadKind::Window => "window_logger",
            ReadKind::Trust => "logger",
            _ => return None,
        };
        let mut answer = go.clone();
        let filled = answer.value.as_mut().is_some_and(|value| fill(value, list));
        return filled.then_some(answer);
    }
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

/// Go begins with the own level of a value without white space, or with that of another value of the
/// group, and we with the highest one. The difference can be older than this step.
fn trim_order(context: &Context<'_>, go: &Answer, ours: &Answer) -> Option<Answer> {
    let groups = |side: Run<'_>| -> BTreeMap<&str, _> {
        let files = go.written.iter().flatten();
        let files = files.filter(|file| is_levels(&file.0));
        let files = files.filter_map(|file| {
            let state = context.state(side, &file.0)?;
            Some((file.0.as_str(), space_groups(&state)))
        });
        files.collect()
    };
    let (of_go, of_ours) = (groups(context.go), groups(context.ours));
    let files = ours.written.iter().flatten();
    let written = files.filter(|file| is_levels(&file.0));
    let written = written.map(|file| (file.0.as_str(), levels(&file.2)));
    let written: BTreeMap<&str, _> = written.collect();
    change_levels(go, ours, |path, (key, value), level, our_level| {
        let name = (key.to_owned(), value.to_owned());
        let find = |groups: &BTreeMap<&str, BTreeMap<_, Group>>| {
            let group = groups.get(path)?.get(&name)?;
            Some((group.own, group.highest))
        };
        let (Some((own, highest)), Some((ours, ours_highest))) = (find(&of_go), find(&of_ours))
        else {
            return false;
        };
        let after = (level, our_level);
        if value.trim() == value {
            return is_same_window((own, ours_highest), after)
                || is_same_window((highest, ours_highest), after);
        }
        // a value with white space takes over a higher level of the one without
        let plain = written
            .get(path)
            .and_then(|levels| levels.get(&(key, value.trim())));
        plain.is_some_and(|plain| plain.to_bits() == our_level.to_bits())
            || is_same_window((own, ours), after)
    })
}

/// The last ending of a key with two endings: we take over the level of the key without it, which has
/// taken over its own one before.
fn ending_order(go: &Answer, ours: &Answer) -> Option<Answer> {
    let files = ours.written.iter().flatten();
    let written = files.map(|file| (file.0.as_str(), levels(&file.2)));
    let written: BTreeMap<&str, _> = written.collect();
    change_levels(go, ours, |path, (key, value), _, our_level| {
        let before = without_ending(key).filter(|key| without_ending(key).is_some());
        let level = before.and_then(|before| written.get(path)?.get(&(before, value)));
        level.is_some_and(|level| level.to_bits() == our_level.to_bits())
    })
}

/// Whether both parts of the name of a window are numbers, but the window has none that fits into 64
/// bits.
fn is_too_large(window: &str) -> bool {
    let parts: Vec<&str> = window.split('_').collect();
    let [_, day, number] = parts.as_slice() else {
        return false;
    };
    let (Ok(day), Ok(number)) = (day.parse::<i64>(), number.parse::<i64>()) else {
        return false; // no number for Go either
    };
    let window = day.checked_mul(12).and_then(|day| day.checked_add(number));
    window.is_none()
}

fn window_overflow(context: &Context<'_>, go: &Answer, ours: &Answer) -> Option<Answer> {
    let sync = context.sync()?;
    if !is_too_large(&sync.window) {
        return None;
    }
    // Go stores the data that waits for a state without a last window. It is a window before the first
    // one, so the state stays without, and the data waits for window 1.
    let waits = |kind: &str| {
        let state = state_path(&sync.tenant, &sync.asset, kind)?;
        let last = context.state(context.go, &state);
        let last = last.as_ref().and_then(|state| state.get("last_window"));
        let folder = state.strip_suffix("/remote/confidence.data")?;
        let is_empty = last.is_none_or(|last| last.as_i64() == Some(0));
        is_empty.then(|| format!("{folder}/window_0_1/msrv/carry-on.data"))
    };
    let kinds = ["Indicators/Confidence", "Type/Confidence"];
    let own = |kind: &&str| sync.kind == *kind || sync.kind == "CentralizedData";
    let waiting: Vec<String> = kinds.into_iter().filter(own).filter_map(waits).collect();
    let mut ours = ours.written.iter().flatten();
    if ours.any(|file| waiting.contains(&file.0)) {
        return None;
    }
    let mut answer = go.clone();
    let files = answer.written.as_mut()?;
    let before = files.len();
    files.retain(|file| !waiting.contains(&file.0));
    (files.len() < before).then_some(answer)
}

/// The entry that accounts for the whole difference between two answers to a step.
pub fn explain(
    context: &Context<'_>,
    go: &Got,
    ours: &Alternative,
    allowed: &Allowed,
) -> Option<&'static str> {
    let (of_go, of_ours) = (go.answer()?, ours.got.answer()?);
    let equal = |changed: Option<Answer>| {
        changed.is_some_and(|changed| go.with(changed).text() == ours.text)
    };
    if allowed.explains_files(EMPTY_LIST) && equal(empty_list(context, of_go)) {
        return Some(EMPTY_LIST);
    }
    if allowed.explains_files(TRIM_ORDER) && equal(trim_order(context, of_go, of_ours)) {
        return Some(TRIM_ORDER);
    }
    if allowed.explains_files(ENDING_ORDER) && equal(ending_order(of_go, of_ours)) {
        return Some(ENDING_ORDER);
    }
    if allowed.explains_files(WINDOW_OVERFLOW) && equal(window_overflow(context, of_go, of_ours)) {
        return Some(WINDOW_OVERFLOW);
    }
    let special = context.sync().is_some_and(|sync| is_special(&sync.asset));
    (allowed.explains_files(ASSET_PATH) && special && context.untested).then_some(ASSET_PATH)
}
