//! Decoders for request data with fixed limits.

mod limits;
mod sink;

pub use limits::{Budget, LimitKind, Limits};
pub use sink::{Outcome, Sink, ValueKind};
