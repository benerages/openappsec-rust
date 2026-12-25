//! Which characters a value has.

use crate::detect::{is_space, is_url_encoded};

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
    /// Everything is false for an empty value, and for one that starts like gzip.
    pub fn of(value: &[u8]) -> Self {
        if value.is_empty() || value.starts_with(b"\x1f\x8b") {
            return Self::default();
        }
        let mut stats = Self {
            can_split_semicolon: true,
            can_split_pipe: true,
            url_encoded: is_url_encoded(value),
            utf16: utf16(value),
            ..Self::default()
        };
        for &byte in value {
            match byte {
                b'/' => stats.slash = true,
                b':' => stats.colon = true,
                b'&' => stats.amp = true,
                b';' => stats.semicolon = true,
                b'|' => stats.pipe = true,
                b'<' => stats.less = true,
                b'"' => stats.quote = true,
                b'%' => stats.percent = true,
                b'=' => {
                    stats.two_equal = stats.equal;
                    stats.equal = true;
                }
                _ => {}
            }
            let space = is_space(byte);
            stats.space |= space;
            let both = byte.is_ascii_alphanumeric() || b".-_=,()".contains(&byte);
            stats.can_split_semicolon &= both || byte == b';';
            stats.can_split_pipe &= both || space || b":?[]/|+".contains(&byte);
        }
        stats
    }
}

/// The NUL bytes at even or at odd positions.
#[derive(Default)]
struct Zeros {
    run: usize,
    longest: usize,
}

/// The byte order, if every other byte of a part of the value is NUL.
fn utf16(value: &[u8]) -> Option<Endian> {
    let (units, []) = value.as_chunks::<2>() else {
        return None;
    };
    let (_, before_last) = units.split_last()?;
    if before_last.contains(&[0, 0]) {
        return None;
    }
    let (mut even, mut odd) = (Zeros::default(), Zeros::default());
    let mut after_zero = false;
    let mut count = |zeros: &mut Zeros, other: &mut Zeros, byte: u8| {
        if byte != 0 {
            zeros.run = 0;
        } else if after_zero {
            zeros.run = 0;
            other.run = 0;
        } else {
            zeros.run = zeros.run.saturating_add(1);
            zeros.longest = zeros.longest.max(zeros.run);
        }
        after_zero = byte == 0;
    };
    for [first, second] in units {
        count(&mut even, &mut odd, *first);
        count(&mut odd, &mut even, *second);
    }
    if even.longest.max(odd.longest) <= 2 {
        return None;
    }
    let big = match units.first() {
        Some([0xFE, 0xFF]) => true,
        Some([0xFF, 0xFE]) => false,
        _ => even.longest > odd.longest,
    };
    Some(if big { Endian::Big } else { Endian::Little })
}
