//! Behaviour that can differ from SmartSync. Each improvement can be measured on its own.

/// The default is the behaviour of SmartSync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    pub step: Step,
    pub sources: Sources,
    pub per_source: PerSource,
    pub evidence: Evidence,
    pub forget: Forget,
}

impl Switches {
    /// The behaviour of SmartSync.
    pub const GO: Self = Self {
        step: Step::Go,
        sources: Sources::Go,
        per_source: PerSource::Go,
        evidence: Evidence::Go,
        forget: Forget::Go,
    };
}

impl Default for Switches {
    fn default() -> Self {
        Self::GO
    }
}

// Stub: learnd 21
// Each of these gets its other variants there.

/// How much one window can raise a level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// More with every source.
    Go,
}

/// What counts as one source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sources {
    /// Every different text.
    Go,
}

/// How much one source can teach in a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerSource {
    /// All that it sent.
    Go,
}

/// What a value needs besides its level to be learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Nothing.
    Go,
}

/// When a learned value is forgotten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forget {
    /// Its level does not matter.
    Go,
}
