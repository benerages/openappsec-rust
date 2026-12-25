//! Divides long values into parts.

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

/// The bytes of a value that are in no part yet. How they arrive does not change the parts.
// Switch: task 30. `LongValues::Overlapping` acts like `Parts`.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    bytes: Vec<u8>,
    /// So many of `bytes` were cut off already.
    done: usize,
    has_first: bool,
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
    pub(crate) fn cut(&mut self) -> Option<(Window, Vec<u8>)> {
        if self.left() <= PART_BYTES {
            return None;
        }
        let end = self.done.saturating_add(PART_BYTES);
        let part = self.bytes.get(self.done..end)?.to_vec();
        self.done = end;
        let window = if self.has_first {
            Window::Middle
        } else {
            Window::First
        };
        self.has_first = true;
        Some((window, part))
    }

    /// What is left at the end of the value. Call it after `cut` gave nothing.
    pub(crate) fn last(&mut self) -> (Window, Vec<u8>) {
        let mut part = std::mem::take(&mut self.bytes);
        part.drain(..self.done.min(part.len()));
        self.done = 0;
        let window = if self.has_first {
            Window::Last
        } else {
            Window::Only
        };
        (window, part)
    }

    fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.done)
    }
}
