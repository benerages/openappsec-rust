//! The program with the three roles.
//!
//! Without an argument it serves. `oas-learnd health` asks a process that serves whether it is ready.
//!
//! | Exit code | Meaning |
//! |---|---|
//! | 0 | ended by a signal, or `health`: it is ready |
//! | 1 | an error while it served, or `health`: it is not ready |
//! | 78 | a setting, a port, the storage or an argument cannot be used |

mod start;

use std::ffi::OsString;
use std::fmt;
use std::process::ExitCode;
use std::time::Duration;

use oas_learnd::config::{self, Config, ConfigError};
use oas_learnd::health;
use oas_learnd::log::{self, Level};

/// `EX_CONFIG` of `sysexits.h`.
const WRONG_SETUP: u8 = 78;
const FAILED: u8 = 1;

const HEALTH_TIME: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    start::log_panics();
    let mut arguments = std::env::args_os().skip(1);
    match (arguments.next(), arguments.next()) {
        (None, _) => serve(),
        (Some(name), None) if name == "health" => ask_health(),
        _ => fail(
            WRONG_SETUP,
            format_args!("use: oas-learnd to serve, or oas-learnd health to ask if it is ready"),
        ),
    }
}

fn variable(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

fn fail(code: u8, message: fmt::Arguments<'_>) -> ExitCode {
    log::write(Level::Error, message);
    ExitCode::from(code)
}

fn wrong_setting(code: u8, error: &ConfigError) -> ExitCode {
    fail(code, format_args!("{}: {}", error.variable, error.problem))
}

/// Docker knows only 0 and 1 here.
fn ask_health() -> ExitCode {
    match config::port(&variable) {
        Ok(port) if health::ask(port, HEALTH_TIME) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(FAILED),
        Err(error) => wrong_setting(FAILED, &error),
    }
}

fn serve() -> ExitCode {
    let config = match Config::read(&variable) {
        Ok(config) => config,
        Err(error) => return wrong_setting(WRONG_SETUP, &error),
    };
    log::set_level(config.level);
    for note in &config.notes {
        log::write(Level::Warning, format_args!("{note}"));
    }
    // The ports go first, so a used one is known before anything touches the storage.
    let mut listeners = Vec::new();
    for port in &config.ports {
        match start::listen(*port) {
            Ok(listener) => listeners.push(listener),
            Err(error) => {
                return fail(
                    WRONG_SETUP,
                    format_args!("port {port} cannot be opened: {}", error.kind()),
                );
            }
        }
    }
    log::write(Level::Info, format_args!("{}", start::first_line(&config)));
    match start::serve(config, listeners, &variable) {
        Ok(start::End::Done) => ExitCode::SUCCESS,
        Ok(start::End::Left) => {
            log::write(
                Level::Warning,
                format_args!("the process ends before all work is done"),
            );
            ExitCode::SUCCESS
        }
        Ok(start::End::Failed(error)) => {
            fail(FAILED, format_args!("the server failed: {}", error.kind()))
        }
        Err(start::Problem::Setup(problem)) => fail(WRONG_SETUP, format_args!("{problem}")),
        Err(start::Problem::System(error)) => {
            fail(FAILED, format_args!("the start failed: {}", error.kind()))
        }
    }
}
