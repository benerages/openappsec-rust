//! The process that runs along beside the C++ agent.
//!
//! The commands and exit codes are in `docs/behaviour/observer.md`.

use std::io::{self, Write};
use std::process::ExitCode;

// Stub: task 11
use flate2 as _;
use oas_ipc as _;
use rustix as _;
use serde as _;
use serde_json as _;
use signal_hook as _;

mod args;
mod connection;
mod health;
mod record;
mod stats;
mod watchdog;

// Stub: task 11
fn main() -> ExitCode {
    let _ = writeln!(io::stderr(), "this program does nothing yet");
    ExitCode::from(70)
}
