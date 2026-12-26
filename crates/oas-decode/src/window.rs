//! Divides long values into parts.
//!
//! The parts never overlap, and the decoders get them as they are. With `LongValues::Overlapping`
//! each part also has the end of the one before it, which only a leaf puts in front of its text.

use crate::LongValues;

/// All parts but the last have this length.
const PART_BYTES: usize = 65_536;

/// Which part of a value this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Only,
    First,
    Middle,
    Last,
}

impl Window {
    /// Whether no part follows.
    pub(crate) fn is_end(self) -> bool {
        matches!(self, Self::Only | Self::Last)
    }
}

impl LongValues {
    /// So many bytes of a part are examined again with the next one. It is less than a part.
    fn overlap(self) -> usize {
        match self {
            Self::Parts => 0,
            Self::Overlapping { bytes } if bytes < PART_BYTES => bytes,
            Self::Overlapping { .. } => PART_BYTES / 2,
        }
    }
}

/// One part of a value.
#[derive(Debug)]
pub(crate) struct Cut {
    pub(crate) window: Window,
    /// The end of the part before, as it was in the value. Empty for the first part.
    pub(crate) overlap: Vec<u8>,
    pub(crate) bytes: Vec<u8>,
}

/// The bytes of a value that are in no part yet. How they arrive does not change the parts.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    bytes: Vec<u8>,
    /// So many of `bytes` were cut off already.
    done: usize,
    has_first: bool,
    /// The overlap for the next part.
    overlap: Vec<u8>,
}

impl Parts {
    pub(crate) fn of(value: Vec<u8>) -> Self {
        Self {
            bytes: value,
            ..Self::default()
        }
    }

    /// Takes no more than it needs to know whether a part is the last one, and returns the rest.
    pub(crate) fn fill<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        self.bytes.drain(..self.done.min(self.bytes.len()));
        self.done = 0;
        let missing = PART_BYTES.saturating_add(1).saturating_sub(self.left());
        let (new, rest) = data.split_at_checked(missing).unwrap_or((data, &[]));
        self.bytes.extend_from_slice(new);
        rest
    }

    /// The next part, if there is at least one byte behind it.
    pub(crate) fn cut(&mut self, long_values: LongValues) -> Option<Cut> {
        if self.left() <= PART_BYTES {
            return None;
        }
        let end = self.done.saturating_add(PART_BYTES);
        let bytes = self.bytes.get(self.done..end)?.to_vec();
        let start = PART_BYTES.saturating_sub(long_values.overlap());
        let next = bytes.get(start..).unwrap_or_default().to_vec();
        self.done = end;
        let window = if self.has_first {
            Window::Middle
        } else {
            Window::First
        };
        self.has_first = true;
        Some(Cut {
            window,
            overlap: std::mem::replace(&mut self.overlap, next),
            bytes,
        })
    }

    /// What is left at the end of the value. Call it after `cut` gave nothing.
    pub(crate) fn last(&mut self) -> Cut {
        let mut bytes = std::mem::take(&mut self.bytes);
        bytes.drain(..self.done.min(bytes.len()));
        self.done = 0;
        let window = if self.has_first {
            Window::Last
        } else {
            Window::Only
        };
        Cut {
            window,
            overlap: std::mem::take(&mut self.overlap),
            bytes,
        }
    }

    fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.done)
    }
}
