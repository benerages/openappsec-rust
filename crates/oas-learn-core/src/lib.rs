//! Learns from the files of the agents like SmartSync, without files, network or clock.
//!
//! A job reads its files with [`read()`], one [`Budget`] counts the memory of all of them, and
//! [`learn`] computes the new state of one window. [`write()`] gives the files back in the form that
//! the agents and SmartSync read.
//!
//! | Module | What it does |
//! |---|---|
//! | `limits` | limits and the budget of a job |
//! | `switches` | behaviour that can differ from SmartSync |
//! | `go`, `never` | functions that give the same as those of Go, and the paths that are never learned |
//! | `text`, `read`, `write` | texts that are stored once, and the files |
//! | `window`, `confidence` | windows of time, and the levels of the values |
//! | `step`, `groups`, `evidence` | what the switches need |
//! | `trust`, `scanners`, `central` | trusted sources, sources that look like scanners, and files with all data in one |
//!
//! The types with content of files have no `Debug`, so that their content cannot get into a log.

mod central;
mod confidence;
mod evidence;
mod go;
mod groups;
mod limits;
mod never;
mod read;
mod scanners;
mod step;
mod switches;
mod text;
mod trust;
mod window;
mod write;

pub use central::{Central, CentralEntry};
pub use confidence::{
    CarryOn, Decided, Decision, Decisions, INDICATORS, Input, LevelsEntry, Log, Output, Params,
    Report, SetEntry, State, StateFile, TYPES, learn, step,
};
pub use go::{clean_path, equal_fold, ln, parse_int, trim_space};
pub use limits::{Budget, LimitKind, Limits};
pub use never::never_learned;
pub use read::{Encoding, FromFile, ReadError, read};
pub use scanners::{Monitor, ScannerState, Suspects};
pub use switches::{Evidence, Forget, PerSource, Sources, Step, Switches};
pub use text::{Groups, TextId, Texts};
pub use trust::Trust;
pub use window::Window;
pub use write::{ToFile, write};
