//! Windows of time, in which the agents collect data.

use crate::parse_int;

const PER_DAY: i64 = 12;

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

    /// Reads a name such as `window_20000_3`: three parts, of which the last two are whole numbers. The
    /// first part can be any text. `None` for every other name, also if a number does not fit.
    #[must_use]
    pub fn parse(id: &str) -> Option<Self> {
        let mut parts = id.split('_');
        let (_, day, number) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let first = parse_int(day)?.checked_mul(PER_DAY)?;
        first.checked_add(parse_int(number)?).map(Self)
    }

    /// The name of the window, `window_<day>_<n>`. Both numbers are rounded towards zero.
    #[must_use]
    pub fn name(self) -> String {
        format!("window_{}_{}", self.0 / PER_DAY, self.0 % PER_DAY)
    }

    /// The window after this one. `None` for the last number.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    /// Whether data of this window does not wait any more in the window `later`.
    #[must_use]
    pub fn too_old(self, later: Self) -> bool {
        // Any two numbers of 64 bits have a distance that fits into 128.
        let distance = i128::from(later.0).saturating_sub(i128::from(self.0));
        distance > i128::from(PER_DAY).saturating_add(1)
    }
}
