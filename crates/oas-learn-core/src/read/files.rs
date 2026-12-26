//! The kinds of files, field by field.

use std::collections::BTreeMap;

use super::json::Reader;
use super::list::{Element, List, Pair, map, stored};
use super::{FromFile, cost, sealed::Sealed};
use crate::{
    CarryOn, Central, CentralEntry, Decided, Decision, Decisions, Groups, LevelsEntry, Log,
    Monitor, ReadError, ScannerState, SetEntry, StateFile, TextId, Texts, Trust,
};

type Result<T> = std::result::Result<T, ReadError>;

/// Key -> value -> sources as it is in a file.
type GroupList = List<Pair<List<Pair<List<TextId>>>>>;

/// Joins the entries of a list.
fn groups(reader: &mut Reader<'_>, texts: Texts, list: GroupList) -> Result<Groups> {
    let mut entries: BTreeMap<TextId, BTreeMap<TextId, Vec<TextId>>> = BTreeMap::new();
    let list = list.into_vec();
    let size = cost::map::<TextId, BTreeMap<TextId, Vec<TextId>>>(list.len());
    reader.budget.take(size)?;
    for key in list {
        let values = key.value.into_vec();
        let size = cost::map::<TextId, Vec<TextId>>(values.len());
        reader.budget.take(size)?;
        let known = entries.entry(key.key).or_default();
        for value in values {
            let mut sources = value.value.into_vec();
            let all = known.entry(value.key).or_default();
            if all.is_empty() {
                *all = sources;
            } else {
                all.append(&mut sources);
            }
        }
    }
    // Sorted once at the end, so that many entries of one value are no more work than one.
    for sources in entries.values_mut().flat_map(BTreeMap::values_mut) {
        sorted(sources);
    }
    Ok(Groups { texts, entries })
}

fn sorted(ids: &mut Vec<TextId>) {
    ids.sort_unstable();
    ids.dedup();
}

/// Reads a file that has only a list of keys, with this name.
fn groups_file(reader: &mut Reader<'_>, name: &str) -> Result<Groups> {
    let mut texts = Texts::default();
    let mut list = GroupList::default();
    if !reader.null()? {
        reader.object(&[name], |reader, _| list.read(reader, &mut texts))?;
    }
    groups(reader, texts, list)
}

impl Sealed for Trust {}
impl FromFile for Trust {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let groups = groups_file(reader, "logger")?;
        Ok(Self { groups })
    }
}

impl Sealed for Monitor {}
impl FromFile for Monitor {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let groups = groups_file(reader, "monitor")?;
        Ok(Self { groups })
    }
}

fn whole_or_null(reader: &mut Reader<'_>) -> Result<i64> {
    if reader.null()? {
        return Ok(0);
    }
    reader.whole()
}

/// Checks a map without keeping anything.
fn check(
    reader: &mut Reader<'_>,
    mut value: impl FnMut(&mut Reader<'_>) -> Result<()>,
) -> Result<()> {
    if reader.null()? {
        return Ok(());
    }
    reader.entries(|reader| value(reader))
}

const WINDOW: [&str; 2] = ["window_logger", "older"];

impl Sealed for Log {}
impl FromFile for Log {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut texts = Texts::default();
        let mut list = GroupList::default();
        if !reader.null()? {
            reader.object(&WINDOW, |reader, field| match field {
                0 => list.read(reader, &mut texts),
                _ => check(reader, |reader| {
                    check(reader, |reader| {
                        check(reader, |reader| whole_or_null(reader).map(|_| ()))
                    })
                }),
            })?;
        }
        let groups = groups(reader, texts, list)?;
        Ok(Self { groups })
    }
}

impl Sealed for CarryOn {}
impl FromFile for CarryOn {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut texts = Texts::default();
        let mut list = GroupList::default();
        let mut older = BTreeMap::new();
        if !reader.null()? {
            reader.object(&WINDOW, |reader, field| match field {
                0 => list.read(reader, &mut texts),
                _ => map(reader, &mut texts, &mut older, |reader, texts| {
                    let mut values = BTreeMap::new();
                    map(reader, texts, &mut values, |reader, texts| {
                        let mut sources = BTreeMap::new();
                        map(reader, texts, &mut sources, |reader, _| {
                            whole_or_null(reader)
                        })?;
                        Ok(sources)
                    })?;
                    Ok(values)
                }),
            })?;
        }
        let groups = groups(reader, texts, list)?;
        let log = Log { groups };
        Ok(Self { log, older })
    }
}

/// The values of a key with the time of the agent.
#[derive(Default)]
struct Learned {
    first: List<TextId>,
    second: i64,
}

impl Element for Learned {
    fn new(_: &mut Reader<'_>, _: &mut Texts) -> Result<Self> {
        Ok(Self::default())
    }

    fn read(&mut self, reader: &mut Reader<'_>, texts: &mut Texts) -> Result<()> {
        if reader.null()? {
            return Ok(());
        }
        reader.object(&["first", "second"], |reader, field| match field {
            0 => self.first.read(reader, texts),
            _ => whole(reader, &mut self.second),
        })
    }
}

/// Reads a whole number. `null` changes nothing.
fn whole(reader: &mut Reader<'_>, number: &mut i64) -> Result<()> {
    if !reader.null()? {
        *number = reader.whole()?;
    }
    Ok(())
}

/// Changes each element of a list, if there is one.
fn converted<T, U>(
    reader: &mut Reader<'_>,
    list: List<T>,
    change: impl FnMut(T) -> U,
) -> Result<Option<Vec<U>>> {
    let Some(list) = list.into_option() else {
        return Ok(None);
    };
    let size = list.len().saturating_mul(size_of::<U>());
    reader.budget.take(cost::heap(size))?;
    Ok(Some(list.into_iter().map(change).collect()))
}

impl Sealed for StateFile {}
impl FromFile for StateFile {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut state = Self::default();
        let mut set = List::<Pair<Learned>>::default();
        let mut levels = List::<Pair<List<Pair<f64>>>>::default();
        if !reader.null()? {
            let names = [
                "version",
                "confidence_set",
                "confidence_levels",
                "last_window",
            ];
            reader.object(&names, |reader, field| match field {
                0 => whole(reader, &mut state.version),
                1 => set.read(reader, &mut state.texts),
                2 => levels.read(reader, &mut state.texts),
                _ => whole(reader, &mut state.last_window),
            })?;
        }
        state.set = converted(reader, set, |entry| SetEntry {
            key: entry.key,
            values: entry.value.first.into_option(),
            second: entry.value.second,
        })?;
        if let Some(levels) = levels.into_option() {
            let size = levels.len().saturating_mul(size_of::<LevelsEntry>());
            reader.budget.take(cost::heap(size))?;
            let entries = levels.into_iter().map(|entry| {
                let values = converted(reader, entry.value, |level| (level.key, level.value))?;
                Ok(LevelsEntry {
                    key: entry.key,
                    values,
                })
            });
            state.levels = Some(entries.collect::<Result<_>>()?);
        }
        Ok(state)
    }
}

/// A window of the scanners: source -> key -> indicators. The value of an indicator is not kept.
impl Element for Monitor {
    fn new(_: &mut Reader<'_>, _: &mut Texts) -> Result<Self> {
        Ok(Self::default())
    }

    /// Each window has texts of its own.
    fn read(&mut self, reader: &mut Reader<'_>, _: &mut Texts) -> Result<()> {
        if reader.null()? {
            return Ok(());
        }
        let Groups { texts, entries } = &mut self.groups;
        reader.object(&["monitor"], |reader, _| {
            map(reader, texts, entries, |reader, texts| {
                let mut keys = BTreeMap::new();
                map(reader, texts, &mut keys, indicators)?;
                Ok(keys)
            })
        })
    }
}

/// The names of a map with booleans, sorted by number.
fn indicators(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<Vec<TextId>> {
    let mut names = Vec::new();
    if !reader.null()? {
        reader.entries(|reader| {
            let name = stored(reader, texts)?;
            cost::grow(&mut names, &mut |bytes| reader.budget.take(bytes))?;
            names.push(name);
            if reader.null()? {
                return Ok(());
            }
            reader.boolean()
        })?;
    }
    sorted(&mut names);
    Ok(names)
}

impl Sealed for ScannerState {}
impl FromFile for ScannerState {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut windows = List::<Monitor>::default();
        if !reader.null()? {
            reader.object(&["lastmonitors"], |reader, _| {
                windows.read(reader, &mut Texts::default())
            })?;
        }
        let windows = windows.into_vec();
        Ok(Self { windows })
    }
}

fn sources(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<Vec<TextId>> {
    let mut list = List::default();
    list.read(reader, texts)?;
    let mut list = list.into_vec();
    sorted(&mut list);
    Ok(list)
}

fn central_entry(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<CentralEntry> {
    let mut entry = CentralEntry::default();
    let mut total = List::default();
    if !reader.null()? {
        let names = ["totalsources", "indicators", "types"];
        reader.object(&names, |reader, field| match field {
            0 => total.read(reader, texts),
            1 => map(reader, texts, &mut entry.indicators, sources),
            _ => map(reader, texts, &mut entry.types, sources),
        })?;
    }
    entry.total = total.into_vec();
    sorted(&mut entry.total);
    Ok(entry)
}

impl Sealed for Central {}
impl FromFile for Central {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut central = Self::default();
        if reader.null()? {
            return Ok(central);
        }
        let texts = &mut central.texts;
        reader.object(&["unifiedindicators"], |reader, _| {
            // The last field with this name counts, and nothing of those before it stays.
            central.trusted = Vec::new();
            central.entries = BTreeMap::new();
            if reader.null()? {
                return Ok(());
            }
            let mut trusted = List::default();
            let entries = &mut central.entries;
            reader.object(&["trustedsources", "logger"], |reader, field| match field {
                0 => trusted.read(reader, texts),
                _ => map(reader, texts, entries, central_entry),
            })?;
            central.trusted = trusted.into_vec();
            sorted(&mut central.trusted);
            Ok(())
        })?;
        Ok(central)
    }
}

impl Element for Decision {
    fn new(_: &mut Reader<'_>, _: &mut Texts) -> Result<Self> {
        Ok(Self {
            decided: Decided::Other,
            event_type: String::new(),
            title: String::new(),
        })
    }

    fn read(&mut self, reader: &mut Reader<'_>, _: &mut Texts) -> Result<()> {
        if reader.null()? {
            return Ok(());
        }
        let names = ["decision", "eventtype", "eventtitle"];
        reader.object(&names, |reader, field| {
            if reader.null()? {
                return Ok(());
            }
            reader.text()?;
            if field == 0 {
                self.decided = match reader.last() {
                    "benign" => Decided::Benign,
                    _ => Decided::Other,
                };
                return Ok(());
            }
            let (text, budget) = reader.last_and_budget();
            budget.take(cost::heap(text.len()))?;
            let text = text.to_owned();
            if field == 1 {
                self.event_type = text;
            } else {
                self.title = text;
            }
            Ok(())
        })
    }
}

impl Sealed for Decisions {}
impl FromFile for Decisions {
    fn from_file(reader: &mut Reader<'_>) -> Result<Self> {
        let mut list = List::default();
        if !reader.null()? {
            reader.object(&["decisions"], |reader, _| {
                list.read(reader, &mut Texts::default())
            })?;
        }
        Ok(Self(list.into_vec()))
    }
}
