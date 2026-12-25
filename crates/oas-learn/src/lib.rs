//! Holds the state of one asset and applies the events of the engine to it.

mod fp;
mod process;
mod reputation;
mod state;

pub use process::{Client, CommitMode, Processed, process};
pub use state::{AssetState, commit};
