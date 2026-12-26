//! Windows of time, in which the agents collect data.

/// The number of a window. A day has 12 of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Window(i64);

impl Window {
    /// The window with a number from the field `last_window` of a state.
    #[must_use]
    pub fn from_number(number: i64) -> Self {
        Self(number)
    }

    #[must_use]
    pub fn number(self) -> i64 {
        self.0
    }

    // Stub: learnd 06
    /// Reads a name such as `window_20000_3`.
    #[must_use]
    pub fn parse(_id: &str) -> Option<Self> {
        None
    }

    // Stub: learnd 06
    /// The name of the window, `window_<day>_<n>`.
    #[must_use]
    pub fn name(self) -> String {
        String::new()
    }

    // Stub: learnd 06
    #[must_use]
    pub fn next(self) -> Option<Self> {
        None
    }

    // Stub: learnd 06
    /// Whether data of this window does not wait any more in the window `later`.
    #[must_use]
    pub fn too_old(self, _later: Self) -> bool {
        false
    }
}
