//! Divides long values into parts.

/// Which part of a value this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Only,
    First,
    Middle,
    Last,
}

// Stub: task 22. The division is missing.
// Switch: task 30. `LongValues::Overlapping` acts like `Parts`.
