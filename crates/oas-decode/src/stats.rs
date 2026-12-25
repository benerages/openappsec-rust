//! Which characters a value has.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Big,
    Little,
}

/// What the choice of a decoder asks about a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub slash: bool,
    pub colon: bool,
    pub amp: bool,
    pub semicolon: bool,
    pub pipe: bool,
    pub less: bool,
    pub quote: bool,
    pub percent: bool,
    pub equal: bool,
    pub two_equal: bool,
    pub space: bool,
    pub can_split_semicolon: bool,
    pub can_split_pipe: bool,
    pub url_encoded: bool,
    pub utf16: Option<Endian>,
}

impl Stats {
    pub fn of(_value: &[u8]) -> Self {
        Self::default() // Stub: task 13
    }
}
