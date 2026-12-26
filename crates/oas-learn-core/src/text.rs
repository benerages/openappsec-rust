//! Texts that are stored once and have numbers.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::hash::{DefaultHasher, Hasher};
use std::mem;

use crate::LimitKind;
use crate::read::cost;

/// The number of a text in its [`Texts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TextId(u32);

/// The largest block for texts. A longer text has a block of its own.
const BLOCK: usize = 256 << 10;

/// The end of a list of texts with the same hash. No text has this number.
const NONE: u32 = u32::MAX;

/// Where a text is.
#[derive(Clone, Copy)]
struct Span {
    block: u32,
    start: u32,
    len: u32,
    /// The text before this one with the same hash.
    next: u32,
}

/// Stores each text once. The numbers have the order in which the texts came, not that of the texts.
///
/// The texts are in blocks that never move, so that no text is copied when more of them come. The index
/// is sorted by hash. So its work is known for any texts, and nothing in it is random.
#[derive(Clone, Default)]
pub struct Texts {
    store: Store,
    /// Hash -> the last text with it.
    index: BTreeMap<u64, u32>,
    empty: Option<TextId>,
}

#[derive(Clone, Default)]
struct Store {
    blocks: Vec<String>,
    /// The block that gets the next text.
    open: usize,
    /// The length of all texts.
    bytes: usize,
    spans: Vec<Span>,
}

fn hash(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(text.as_bytes());
    hasher.finish()
}

impl Store {
    /// Adds a text that is new and gives its number.
    fn add(
        &mut self,
        text: &str,
        next: u32,
        take: &mut dyn FnMut(usize) -> Result<(), LimitKind>,
    ) -> Result<u32, LimitKind> {
        let number = u32::try_from(self.spans.len()).map_err(|_| LimitKind::Memory)?;
        let len = u32::try_from(text.len()).map_err(|_| LimitKind::Memory)?;
        if number == NONE {
            return Err(LimitKind::Memory);
        }
        cost::grow(&mut self.spans, take)?;
        let (block, start) = self.copy(text, take)?;
        self.spans.push(Span {
            block,
            start,
            len,
            next,
        });
        Ok(number)
    }

    /// Copies a text into a block and gives its place.
    fn copy(
        &mut self,
        text: &str,
        take: &mut dyn FnMut(usize) -> Result<(), LimitKind>,
    ) -> Result<(u32, u32), LimitKind> {
        self.bytes = self.bytes.saturating_add(text.len());
        if text.is_empty() {
            return Ok((0, 0));
        }
        let fits = self
            .blocks
            .get(self.open)
            .is_some_and(|block| text.len() <= block.capacity().saturating_sub(block.len()));
        let mut place = self.open;
        if !fits {
            // A quarter of all that is there, so that small files stay small.
            let size = (self.bytes / 4).clamp(64, BLOCK);
            let alone = text.len() > size || (size == BLOCK && text.len() > BLOCK / 8);
            let size = if alone { text.len() } else { size };
            cost::grow(&mut self.blocks, take)?;
            take(cost::heap(size))?;
            place = self.blocks.len();
            self.blocks.push(String::with_capacity(size));
            // The rest of the open block stays in use after a long text.
            if !alone || place == 0 {
                self.open = place;
            }
        }
        let block = self.blocks.get_mut(place).ok_or(LimitKind::Memory)?;
        let start = u32::try_from(block.len()).map_err(|_| LimitKind::Memory)?;
        block.push_str(text);
        let place = u32::try_from(place).map_err(|_| LimitKind::Memory)?;
        Ok((place, start))
    }

    /// Looks for a text in the list that begins with the text `number`.
    fn find_from(&self, mut number: u32, text: &str) -> Option<TextId> {
        while number != NONE {
            let id = TextId(number);
            if self.get(id) == Some(text) {
                return Some(id);
            }
            number = self.span(id)?.next;
        }
        None
    }

    fn span(&self, id: TextId) -> Option<&Span> {
        self.spans.get(usize::try_from(id.0).ok()?)
    }

    fn get(&self, id: TextId) -> Option<&str> {
        let span = self.span(id)?;
        if span.len == 0 {
            return Some("");
        }
        let start = usize::try_from(span.start).ok()?;
        let end = start.checked_add(usize::try_from(span.len).ok()?)?;
        self.blocks
            .get(usize::try_from(span.block).ok()?)?
            .get(start..end)
    }
}

impl Texts {
    /// The number of a text, which is stored if it is new. `None` if there is no number left.
    pub fn add(&mut self, text: &str) -> Option<TextId> {
        self.add_counted(text, &mut |_| Ok(())).ok()
    }

    /// As `add`. `take` counts all memory before it is used.
    pub(crate) fn add_counted(
        &mut self,
        text: &str,
        take: &mut dyn FnMut(usize) -> Result<(), LimitKind>,
    ) -> Result<TextId, LimitKind> {
        if text.is_empty()
            && let Some(id) = self.empty
        {
            return Ok(id);
        }
        if self.index.is_empty() {
            take(cost::node::<u64, u32>())?;
        }
        let place = self.index.entry(hash(text));
        let next = match &place {
            Entry::Occupied(last) => *last.get(),
            Entry::Vacant(_) => NONE,
        };
        if let Some(id) = self.store.find_from(next, text) {
            return Ok(id);
        }
        take(cost::entry::<u64, u32>())?;
        let number = self.store.add(text, next, take)?;
        place.insert_entry(number);
        let id = TextId(number);
        if text.is_empty() {
            self.empty = Some(id);
        }
        Ok(id)
    }

    /// The number of a text that is stored.
    #[must_use]
    pub fn find(&self, text: &str) -> Option<TextId> {
        self.store.find_from(*self.index.get(&hash(text))?, text)
    }

    /// The text with a number. A number of other texts can give any text or `None`.
    #[must_use]
    pub fn get(&self, id: TextId) -> Option<&str> {
        self.store.get(id)
    }

    fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Adds all texts of `other`. The number `n` of `other` becomes the one at the place `n`.
    pub(crate) fn translate(&mut self, other: &Self) -> Translation {
        let numbers = 0..u32::try_from(other.store.spans.len()).unwrap_or(NONE);
        Translation(
            numbers
                .map(|n| other.get(TextId(n)).and_then(|text| self.add(text)))
                .collect(),
        )
    }
}

/// The new numbers of the texts that came from other [`Texts`].
pub(crate) struct Translation(Vec<Option<TextId>>);

impl Translation {
    /// `None` only for a number that is not from the other texts, or if there was no number left.
    pub(crate) fn get(&self, id: TextId) -> Option<TextId> {
        self.0.get(usize::try_from(id.0).ok()?).copied().flatten()
    }

    /// Translates a list. The result is sorted by the new numbers.
    pub(crate) fn list(&self, ids: &mut Vec<TextId>) {
        ids.retain_mut(|id| match self.get(*id) {
            Some(new) => {
                *id = new;
                true
            }
            None => false,
        });
        ids.sort_unstable();
    }
}

/// Key -> value -> sources. In files that is a list of keys, each with a list of values.
///
/// The parts of a key that is there more than once are joined. A key without values stays.
#[derive(Clone, Default)]
pub struct Groups {
    pub texts: Texts,
    /// The sources are sorted by number, and each is there once.
    pub entries: BTreeMap<TextId, BTreeMap<TextId, Vec<TextId>>>,
}

impl Groups {
    /// Adds all that is in `other`.
    pub fn merge(&mut self, other: Self) {
        if self.texts.is_empty() {
            *self = other;
            return;
        }
        let new = self.texts.translate(&other.texts);
        for (key, values) in other.entries {
            let Some(key) = new.get(key) else { continue };
            let known = self.entries.entry(key).or_default();
            for (value, mut sources) in values {
                let Some(value) = new.get(value) else {
                    continue;
                };
                new.list(&mut sources);
                match known.entry(value) {
                    Entry::Vacant(place) => {
                        place.insert(sources);
                    }
                    Entry::Occupied(mut place) => join(place.get_mut(), sources),
                }
            }
        }
    }
}

/// Joins two sorted lists.
fn join(all: &mut Vec<TextId>, mut more: Vec<TextId>) {
    if more.len() > all.len() {
        mem::swap(all, &mut more);
    }
    // Most sources are known, or are new and have a higher number than all others.
    more.retain(|id| all.binary_search(id).is_err());
    let in_order = more.first() > all.last();
    all.append(&mut more);
    if !in_order {
        // Two sorted parts: this sort finds them and works in linear time.
        all.sort();
    }
}
