//! Behaviour that can differ from the C++ agent. Each improvement can be measured on its own.

use oas_decode::{LongValues, PartHeaders};

/// There is no default: each caller chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    pub header_values: HeaderValues,
    pub clean_headers: CleanHeaders,
    pub long_values: LongValues,
    pub part_headers: PartHeaders,
    pub value_work: ValueWork,
}

impl Switches {
    /// The behaviour of the C++ agent.
    pub const CPP: Self = Self {
        header_values: HeaderValues::Last,
        clean_headers: CleanHeaders::Model,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
        value_work: ValueWork::Unbounded,
    };

    /// `CPP` and every improvement that was accepted so far. File names and headers of parts are
    /// not examined yet, because their rule still blocks some ordinary names.
    pub const ACCEPTED: Self = Self {
        header_values: HeaderValues::Every,
        clean_headers: CleanHeaders::Strict,
        long_values: LongValues::Overlapping { bytes: 1024 },
        value_work: ValueWork::Bounded,
        ..Self::CPP
    };
}

/// Which values of a repeated header are examined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderValues {
    Last,
    Every,
}

/// Which rules tell that a header needs no scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanHeaders {
    Model,
    Strict,
    None,
}

/// Whether the scans of a value and of a request have limits of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueWork {
    /// Only `Limits` holds, and a text can be searched several times.
    Unbounded,
    /// `ValueLimits::BOUNDED` holds too, and no text is searched twice for a value.
    Bounded,
}

impl ValueWork {
    /// The limits that hold besides `Limits`.
    pub fn limits(self) -> Option<ValueLimits> {
        match self {
            Self::Unbounded => None,
            Self::Bounded => Some(ValueLimits::BOUNDED),
        }
    }
}

/// The most that scans may use. A count equal to its limit is still allowed.
///
/// Work is counted as in `Limits::work_bytes`. Texts are the bytes that the findings keep of what
/// the patterns matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueLimits {
    /// Work of one scan, for each byte of its value or name.
    pub scan_work_per_byte: u64,
    /// Work of one scan, in addition.
    pub scan_work_base: u64,
    /// Work of all scans of a request.
    pub request_work: u64,
    /// Work of the scans of names. It is a part of `request_work`.
    pub names_work: u64,
    /// Texts of one scan, for each byte of its value or name.
    pub scan_texts_per_byte: u64,
    /// Texts of one scan, in addition.
    pub scan_texts_base: u64,
    /// Texts of all scans of a request.
    pub request_texts: u64,
}

impl ValueLimits {
    pub const BOUNDED: Self = Self {
        scan_work_per_byte: 12,
        scan_work_base: 4096,
        request_work: 16 * 1024 * 1024,
        names_work: 1024 * 1024,
        scan_texts_per_byte: 24,
        scan_texts_base: 64 * 1024,
        request_texts: 8 * 1024 * 1024,
    };

    /// The most work of one scan of so many bytes.
    pub fn scan_work(&self, bytes: usize) -> u64 {
        share(self.scan_work_per_byte, bytes, self.scan_work_base)
    }

    /// The most texts of one scan of so many bytes.
    pub fn scan_texts(&self, bytes: usize) -> u64 {
        share(self.scan_texts_per_byte, bytes, self.scan_texts_base)
    }
}

fn share(per_byte: u64, bytes: usize, base: u64) -> u64 {
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    per_byte.saturating_mul(bytes).saturating_add(base)
}
