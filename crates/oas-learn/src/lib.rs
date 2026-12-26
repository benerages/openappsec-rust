//! Holds the state of one asset and applies the events of the engine to it.

mod fp;
mod ongoing;
mod process;
mod reputation;
mod settings;
mod state;

pub use ongoing::Ongoing;
pub use process::{Client, CommitMode, Processed, process};
pub use state::{AssetState, commit};
