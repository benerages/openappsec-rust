//! Data that waits: how it joins a window, and from which window each source of it is.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::{CarryOn, Log, place, push};
use crate::read::cost;
use crate::{Budget, LimitKind, TextId, Window};

/// Key and value -> sources with the number of their window, sorted by source. The sources that are not
/// in there are from the window that is learned.
pub(super) type Older = BTreeMap<(TextId, TextId), Vec<(TextId, i64)>>;

/// Something for each value of each key.
type ByValue<T> = BTreeMap<TextId, BTreeMap<TextId, T>>;

/// Adds the data that waited to the log of the window `now`. `last` is the last window of the state, or
/// 0. A source that waits for too long is left out.
pub(super) fn join(
    log: &mut Log,
    carried: CarryOn,
    now: Window,
    last: Window,
    budget: &mut Budget,
) -> Result<Older, LimitKind> {
    // The data is from the last window. Without one, it is from the one before this window.
    let from = match last.number() {
        0 => now.number().saturating_sub(1),
        last => last,
    };
    let newest = now.max(Window::from_number(from));
    let now = now.number();
    let groups = &mut log.groups;
    let texts = &carried.log.groups.texts;
    let mut all = Older::new();
    let mut arriving: Vec<(TextId, i64)> = Vec::new();
    for (old_key, values) in carried.log.groups.entries {
        let windows = carried.older.get(&old_key);
        for (old_value, sources) in values {
            let windows = windows.and_then(|values| values.get(&old_value));
            let mut stored = |id: TextId, budget: &mut Budget| {
                let text = texts.get(id).unwrap_or_default();
                let take = &mut |bytes| budget.take(bytes);
                groups.texts.add_counted(text, take)
            };
            arriving.clear();
            for source in sources {
                let window = windows.and_then(|sources| sources.get(&source));
                let window = window.copied().unwrap_or(from);
                if !Window::from_number(window).too_old(newest) {
                    let source = stored(source, budget)?;
                    push(&mut arriving, (source, window), budget)?;
                }
            }
            if arriving.is_empty() {
                continue;
            }
            arriving.sort_unstable();
            let key = stored(old_key, budget)?;
            let value = stored(old_value, budget)?;
            let values = place(&mut groups.entries, key, budget)?;
            let known = place(values, value, budget)?;
            join_sources(known, &mut arriving, now, budget)?;

            // Only what is not from this window has to be remembered.
            let older = arriving.iter().filter(|(_, window)| *window != now);
            let count = older.clone().count();
            if count > 0 {
                let size = count.saturating_mul(size_of::<(TextId, i64)>());
                budget.take(cost::heap(size))?;
                let mut list = Vec::with_capacity(count);
                list.extend(older);
                *place(&mut all, (key, value), budget)? = list;
            }
        }
    }
    Ok(all)
}

/// Adds the sources to a list. Both are sorted. A source that the list has already is as new as this
/// window.
fn join_sources(
    known: &mut Vec<TextId>,
    arriving: &mut [(TextId, i64)],
    now: i64,
    budget: &mut Budget,
) -> Result<(), LimitKind> {
    let len = known.len().saturating_add(arriving.len());
    budget.take(cost::heap(len.saturating_mul(size_of::<TextId>())))?;
    let mut joined = Vec::with_capacity(len);
    let mut old = known.iter().copied().peekable();
    for (source, window) in arriving {
        while let Some(id) = old.next_if(|id| *id < *source) {
            joined.push(id);
        }
        if old.next_if_eq(source).is_some() {
            *window = now.max(*window);
        }
        joined.push(*source);
    }
    joined.extend(old);
    *known = joined;
    Ok(())
}

/// The window of each source that is from a window before `last`, which is the last window of the new
/// state.
pub(super) fn older(
    waiting: &ByValue<Vec<TextId>>,
    windows: &Older,
    now: Window,
    last: Window,
    budget: &mut Budget,
) -> Result<ByValue<BTreeMap<TextId, i64>>, LimitKind> {
    let (now, last) = (now.number(), last.number());
    let mut all = BTreeMap::new();
    for (key, values) in waiting {
        let mut of_key = BTreeMap::new();
        for (value, sources) in values {
            let known = windows.get(&(*key, *value)).map_or(&[][..], Vec::as_slice);
            if known.is_empty() && now >= last {
                continue;
            }
            let mut known = known.iter().copied().peekable();
            let mut of_value = BTreeMap::new();
            for source in sources {
                // Both lists are sorted. A scanner is only in the first one.
                while known
                    .next_if(|(id, _)| id.cmp(source) == Ordering::Less)
                    .is_some()
                {}
                let window = known.next_if(|(id, _)| id == source);
                let window = window.map_or(now, |(_, window)| window);
                if window < last {
                    *place(&mut of_value, *source, budget)? = window;
                }
            }
            if !of_value.is_empty() {
                *place(&mut of_key, *value, budget)? = of_value;
            }
        }
        if !of_key.is_empty() {
            *place(&mut all, *key, budget)? = of_key;
        }
    }
    Ok(all)
}
