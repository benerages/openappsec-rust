//! Generates steps for the learning services, plays them and compares the results.
//!
//! ```text
//! oas-learnd-eval generate --seed 1 --sequences 1000 [--faults] [--playable] steps.jsonl
//! ```
//!
//! The exit code is 0, or 1 if the program could not start, read or write.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::ExitCode;

use oas_learnd_eval::generate::{Options, generate};

// Stub: learnd 03
const USAGE: &str = "usage:
  oas-learnd-eval generate --seed N --sequences N [--faults] [--playable] STEPS";

/// The arguments after the command: options with a value, switches, and names of files.
struct Arguments {
    values: Vec<(String, String)>,
    switches: Vec<String>,
    files: Vec<String>,
}

impl Arguments {
    /// Each option is allowed once, in any order.
    fn read(
        mut from: impl Iterator<Item = String>,
        values: &[&str],
        switches: &[&str],
    ) -> Result<Self, String> {
        let mut read = Self {
            values: Vec::new(),
            switches: Vec::new(),
            files: Vec::new(),
        };
        while let Some(argument) = from.next() {
            let twice = read.values.iter().any(|(name, _)| *name == argument)
                || read.switches.contains(&argument);
            if twice {
                return Err(format!("{argument} is there twice"));
            }
            if values.contains(&argument.as_str()) {
                let Some(value) = from.next() else {
                    return Err(format!("{argument} needs a value"));
                };
                read.values.push((argument, value));
            } else if switches.contains(&argument.as_str()) {
                read.switches.push(argument);
            } else if argument.starts_with('-') {
                return Err(format!("unknown option {argument}"));
            } else {
                read.files.push(argument);
            }
        }
        Ok(read)
    }

    fn number(&self, name: &str) -> Result<u64, String> {
        let value = self.values.iter().find(|(option, _)| option == name);
        let Some((_, value)) = value else {
            return Err(format!("{name} is needed"));
        };
        value.parse().map_err(|_| format!("{name} needs a number"))
    }

    fn has(&self, switch: &str) -> bool {
        self.switches.iter().any(|name| name == switch)
    }

    /// The only file.
    fn file(&self) -> Result<&str, String> {
        match self.files.as_slice() {
            [file] => Ok(file),
            _ => Err("exactly one file is needed".to_owned()),
        }
    }
}

fn run_generate(arguments: impl Iterator<Item = String>) -> Result<ExitCode, String> {
    let arguments = Arguments::read(
        arguments,
        &["--seed", "--sequences"],
        &["--faults", "--playable"],
    )?;
    let options = Options {
        seed: arguments.number("--seed")?,
        sequences: arguments.number("--sequences")?,
        faults: arguments.has("--faults"),
        playable: arguments.has("--playable"),
    };
    let name = arguments.file()?;
    let file = File::create(name).map_err(|error| format!("{name}: {}", error.kind()))?;
    let mut out = BufWriter::new(file);
    generate(&options, &mut out).map_err(|error| error.to_string())?;
    out.flush()
        .map_err(|error| format!("{name}: {}", error.kind()))?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let result = match arguments.next().as_deref() {
        Some("generate") => run_generate(arguments),
        _ => Err(USAGE.to_owned()),
    };
    result.unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::from(1)
    })
}
