//! Generates steps for the learning services, plays them and compares the results.
//!
//! ```text
//! oas-learnd-eval generate --seed 1 --sequences 1000 [--faults] [--playable] steps.jsonl
//! oas-learnd-eval compare  --steps steps.jsonl --oracle answers.jsonl --allow differences.md [--answers other.jsonl]
//! oas-learnd-eval play     --steps steps.jsonl --storage URL --sync URL [--tree DIR] [--settle MS] record.jsonl
//! oas-learnd-eval load     --shape SHAPE [--work WORK] --connections N --seconds N URL report.json
//! ```
//!
//! | Exit code | Meaning |
//! |---|---|
//! | 0 | everything is equal or explained |
//! | 1 | the program could not start, read or write |
//! | 2 | the comparison is incomplete |
//! | 3 | something is unexplained |
//! | 4 | only a consent is missing |

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use oas_learnd_eval::compare::{Allowed, FileAnswers, OurAnswers, OurCode, compare};
use oas_learnd_eval::generate::{Options, generate};
use oas_learnd_eval::load::{self, Shape};
use oas_learnd_eval::play::{self, Address};

/// The largest list of differences.
const LIST_BYTES: u64 = 4 << 20;

const USAGE: &str = "usage:
  oas-learnd-eval generate --seed N --sequences N [--faults] [--playable] STEPS
  oas-learnd-eval compare --steps STEPS --oracle ANSWERS --allow LIST [--answers ANSWERS]
  oas-learnd-eval play --steps STEPS --storage URL --sync URL [--tree DIR] [--settle MS] RECORD
  oas-learnd-eval load --shape small|medium|large [--work window|get|put|events] --connections N --seconds N URL REPORT";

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

    fn value(&self, name: &str) -> Option<&str> {
        let value = self.values.iter().find(|(option, _)| option == name);
        value.map(|(_, value)| value.as_str())
    }

    fn needed(&self, name: &str) -> Result<&str, String> {
        self.value(name).ok_or_else(|| format!("{name} is needed"))
    }

    fn number(&self, name: &str) -> Result<u64, String> {
        let value = self.needed(name)?;
        value.parse().map_err(|_| format!("{name} needs a number"))
    }

    fn address(&self, name: &str) -> Result<Address, String> {
        Address::parse(self.needed(name)?).map_err(|error| format!("{name}: {error}"))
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

fn open(name: &str) -> Result<BufReader<File>, String> {
    let file = File::open(name).map_err(|error| format!("{name}: {}", error.kind()))?;
    Ok(BufReader::with_capacity(1 << 20, file))
}

/// Creates a file, and writes the last part of it at the end.
fn write_to(
    name: &str,
    write: impl FnOnce(&mut dyn Write) -> Result<(), String>,
) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("{name}: {}", error.kind());
    let mut out = BufWriter::new(File::create(name).map_err(failed)?);
    write(&mut out)?;
    out.flush().map_err(failed)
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
    write_to(arguments.file()?, |out| {
        generate(&options, out).map_err(|error| error.to_string())
    })?;
    Ok(ExitCode::SUCCESS)
}

fn run_compare(arguments: impl Iterator<Item = String>) -> Result<ExitCode, String> {
    let options = ["--steps", "--oracle", "--allow", "--answers"];
    let arguments = Arguments::read(arguments, &options, &[])?;
    if !arguments.files.is_empty() {
        return Err(USAGE.to_owned());
    }
    // the list goes first: without it nothing is compared
    let name = arguments.needed("--allow")?;
    let mut text = String::new();
    let mut list = open(name)?.take(LIST_BYTES.saturating_add(1));
    list.read_to_string(&mut text)
        .map_err(|error| format!("{name}: {}", error.kind()))?;
    if list.limit() == 0 {
        return Err(format!("{name}: over the limit"));
    }
    let allowed = Allowed::read(&text).map_err(|error| format!("{name}: {error}"))?;
    let steps = open(arguments.needed("--steps")?)?;
    let oracle = open(arguments.needed("--oracle")?)?;
    let mut ours: Box<dyn OurAnswers> = match arguments.value("--answers") {
        Some(name) => Box::new(FileAnswers::new(open(name)?)),
        None => Box::new(OurCode::default()),
    };
    let report = compare(steps, oracle, ours.as_mut(), &allowed);
    let report = report.map_err(|error| error.to_string())?;
    let written = std::io::stdout().write_all(report.to_string().as_bytes());
    written.map_err(|error| error.kind().to_string())?;
    Ok(ExitCode::from(report.exit_code()))
}

fn run_play(arguments: impl Iterator<Item = String>) -> Result<ExitCode, String> {
    let options = ["--steps", "--storage", "--sync", "--tree", "--settle"];
    let arguments = Arguments::read(arguments, &options, &[])?;
    let settle = match arguments.value("--settle") {
        Some(_) => arguments.number("--settle")?,
        None => 500,
    };
    let options = play::Options {
        storage: arguments.address("--storage")?,
        sync: arguments.address("--sync")?,
        tree: arguments.value("--tree").map(PathBuf::from),
        settle: Duration::from_millis(settle),
    };
    let steps = arguments.needed("--steps")?;
    let record = arguments.file()?;
    play::check(open(steps)?).map_err(|error| format!("{steps}: {error}"))?;
    let steps = open(steps)?;
    write_to(record, |out| {
        play::play(steps, &options, out).map_err(|error| error.to_string())
    })?;
    Ok(ExitCode::SUCCESS)
}

fn run_load(arguments: impl Iterator<Item = String>) -> Result<ExitCode, String> {
    let options = ["--shape", "--work", "--connections", "--seconds"];
    let arguments = Arguments::read(arguments, &options, &[])?;
    let [address, report] = arguments.files.as_slice() else {
        return Err("an address and a file for the report are needed".to_owned());
    };
    let options = load::Options {
        shape: match arguments.needed("--shape")? {
            "small" => Shape::Small,
            "medium" => Shape::Medium,
            "large" => Shape::Large,
            _ => return Err("--shape is small, medium or large".to_owned()),
        },
        work: match arguments.value("--work") {
            None | Some("window") => load::Work::Window,
            Some("get") => load::Work::Get,
            Some("put") => load::Work::Put,
            Some("events") => load::Work::Events,
            Some(_) => return Err("--work is window, get, put or events".to_owned()),
        },
        connections: arguments.number("--connections")?,
        time: Duration::from_secs(arguments.number("--seconds")?),
        address: Address::parse(address).map_err(|error| error.to_string())?,
    };
    let result = load::load(&options).map_err(|error| error.to_string())?;
    write_to(report, |out| {
        writeln!(out, "{}", result.to_json()).map_err(|error| error.kind().to_string())
    })?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let result = match arguments.next().as_deref() {
        Some("generate") => run_generate(arguments),
        Some("compare") => run_compare(arguments),
        Some("play") => run_play(arguments),
        Some("load") => run_load(arguments),
        _ => Err(USAGE.to_owned()),
    };
    result.unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::from(1)
    })
}
