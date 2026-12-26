//! Lists and maps with the rules of Go for fields that occur more than once.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::{cost, json::Reader};
use crate::{ReadError, TextId, Texts};

type Result<T> = std::result::Result<T, ReadError>;

/// What a list can have. A new element is empty, and `read` writes the next value over it.
pub(super) trait Element: Sized {
    fn new(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<Self>;
    fn read(&mut self, reader: &mut Reader<'_>, texts: &mut Texts) -> Result<()>;
}

/// A list keeps the values that were last at each place, also those behind its end: if the field
/// occurs again, a new element begins with them.
pub(super) struct List<T> {
    places: Vec<T>,
    len: usize,
    /// `false` for `null` and without the field.
    present: bool,
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self {
            places: Vec::new(),
            len: 0,
            present: false,
        }
    }
}

impl<T> List<T> {
    /// The elements. What was behind the end is gone.
    pub fn into_vec(mut self) -> Vec<T> {
        self.places.truncate(self.len);
        self.places
    }

    /// `None` for `null` and without the field.
    pub fn into_option(self) -> Option<Vec<T>> {
        self.present.then(|| self.into_vec())
    }
}

impl<T: Element> Element for List<T> {
    fn new(_: &mut Reader<'_>, _: &mut Texts) -> Result<Self> {
        Ok(Self::default())
    }

    fn read(&mut self, reader: &mut Reader<'_>, texts: &mut Texts) -> Result<()> {
        if reader.null()? {
            *self = Self::default();
            return Ok(());
        }
        let mut len = 0_usize;
        reader.array(|reader| {
            if len == self.places.len() {
                cost::grow(&mut self.places, &mut |bytes| reader.budget.take(bytes))?;
                self.places.push(T::new(reader, texts)?);
            }
            let place = self.places.get_mut(len).ok_or(ReadError::Damaged)?;
            len = len.saturating_add(1);
            place.read(reader, texts)
        })?;
        if len == 0 {
            // An empty list forgets all places.
            self.places = Vec::new();
        }
        self.len = len;
        self.present = true;
        Ok(())
    }
}

/// The number of the text that was read last.
pub(super) fn stored(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<TextId> {
    let (text, budget) = reader.last_and_budget();
    Ok(texts.add_counted(text, &mut |bytes| budget.take(bytes))?)
}

impl Element for TextId {
    fn new(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<Self> {
        Ok(texts.add_counted("", &mut |bytes| reader.budget.take(bytes))?)
    }

    fn read(&mut self, reader: &mut Reader<'_>, texts: &mut Texts) -> Result<()> {
        if !reader.null()? {
            reader.text()?;
            *self = stored(reader, texts)?;
        }
        Ok(())
    }
}

/// A level.
impl Element for f64 {
    fn new(_: &mut Reader<'_>, _: &mut Texts) -> Result<Self> {
        Ok(0.0)
    }

    fn read(&mut self, reader: &mut Reader<'_>, _: &mut Texts) -> Result<()> {
        if !reader.null()? {
            *self = reader.float()?;
        }
        Ok(())
    }
}

/// `{"key": ..., "value": ...}`
pub(super) struct Pair<T> {
    pub key: TextId,
    pub value: T,
}

impl<T: Element> Element for Pair<T> {
    fn new(reader: &mut Reader<'_>, texts: &mut Texts) -> Result<Self> {
        Ok(Self {
            key: TextId::new(reader, texts)?,
            value: T::new(reader, texts)?,
        })
    }

    fn read(&mut self, reader: &mut Reader<'_>, texts: &mut Texts) -> Result<()> {
        if reader.null()? {
            return Ok(());
        }
        reader.object(&["key", "value"], |reader, field| match field {
            0 => self.key.read(reader, texts),
            _ => self.value.read(reader, texts),
        })
    }
}

/// Reads a map into `map`. An entry with a name that is there already is replaced as a whole.
pub(super) fn map<V>(
    reader: &mut Reader<'_>,
    texts: &mut Texts,
    map: &mut BTreeMap<TextId, V>,
    mut value: impl FnMut(&mut Reader<'_>, &mut Texts) -> Result<V>,
) -> Result<()> {
    if reader.null()? {
        map.clear();
        return Ok(());
    }
    reader.entries(|reader| {
        let name = stored(reader, texts)?;
        let value = value(reader, texts)?;
        if map.is_empty() {
            reader.budget.take(cost::node::<TextId, V>())?;
        }
        match map.entry(name) {
            Entry::Occupied(mut place) => {
                place.insert(value);
            }
            Entry::Vacant(place) => {
                reader.budget.take(cost::entry::<TextId, V>())?;
                place.insert(value);
            }
        }
        Ok(())
    })
}
