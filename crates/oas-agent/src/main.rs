//! The process that runs along beside the C++ agent.
//!
//! The commands and exit codes are in `docs/behaviour/observer.md`.

use std::io::{self, Write};
use std::process::ExitCode;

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
