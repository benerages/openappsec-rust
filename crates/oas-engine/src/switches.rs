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

    /// `CPP` and every improvement that was accepted so far.
    pub const ACCEPTED: Self = Self::CPP;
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

/// Whether the work for one value has a limit of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueWork {
    Unbounded,
    Bounded,
}
