//! How much memory is counted. It is never less than what is used.

use crate::LimitKind;

/// A piece of memory: allocators round the size up and keep notes of their own.
pub(crate) const fn heap(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    bytes.saturating_add(bytes / 4).saturating_add(32)
}

/// A node of a `BTreeMap`: 11 entries, 12 children, and the place in the tree.
pub(crate) const fn node<K, V>() -> usize {
    let entry = size_of::<K>().saturating_add(size_of::<V>());
    heap(entry.saturating_mul(11).saturating_add(12 * 8 + 32))
}

/// An entry of a `BTreeMap`. All nodes but the first have at least 5 entries.
pub(crate) const fn entry<K, V>() -> usize {
    (node::<K, V>() / 5).saturating_add(1)
}

/// A `BTreeMap` with so many entries.
pub(crate) const fn map<K, V>(entries: usize) -> usize {
    if entries == 0 {
        return 0;
    }
    entry::<K, V>()
        .saturating_mul(entries)
        .saturating_add(node::<K, V>())
}

/// Makes place for one more element. The old memory stays counted, as both exist while it is copied.
pub(crate) fn grow<T>(
    list: &mut Vec<T>,
    take: &mut dyn FnMut(usize) -> Result<(), LimitKind>,
) -> Result<(), LimitKind> {
    if list.len() < list.capacity() {
        return Ok(());
    }
    let more = list.capacity().max(4);
    let size = list.capacity().saturating_add(more);
    take(heap(size.saturating_mul(size_of::<T>())))?;
    list.reserve_exact(more);
    Ok(())
}
