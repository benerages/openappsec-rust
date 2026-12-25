//! Replays requests and compares results.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::process::ExitCode;
use std::str::FromStr;

use oas_eval::compare::{Allowed, compare};
use oas_eval::corpus::read_cases;
use oas_eval::decoder_cases::decoder_cases;
use oas_eval::import::import;
use oas_eval::replay::{Options, Target, is_source_header, replay};
use oas_eval::report::Report;

const USAGE: &str = "\
usage:
  oas-eval replay --target http://HOST[:PORT] --cases FILE --out REPORT.json
                  [--connections 1] [--block-status 403] [--source-header NAME]
  oas-eval import --set NAME --class CLASS [--first-id 1] IN.json OUT.jsonl
  oas-eval compare --oracle ANSWERS.jsonl --cases CASES.jsonl --allow DIFFERENCES.md
  oas-eval decoder-cases [--limit N] CASES.jsonl OUT.jsonl

exit codes: 0 complete, 1 could not start or convert, 2 incomplete run,
            3 a difference that is not listed
";

/// An empty input can be right, but is often the wrong file.
const NO_INPUTS: &str = "There were no inputs.";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Options as `--name value`, in any order, and the other arguments.
struct Arguments {
    options: BTreeMap<String, String>,
    others: Vec<String>,
}

impl Arguments {
    fn parse(arguments: impl Iterator<Item = OsString>, known: &[&str]) -> Result<Self> {
        let mut arguments = arguments.map(|argument| {
            argument
                .into_string()
                .map_err(|argument| format!("{} is not UTF-8", argument.display()))
        });
        let mut parsed = Self {
            options: BTreeMap::new(),
            others: Vec::new(),
        };
        while let Some(argument) = arguments.next().transpose()? {
            let Some(name) = argument.strip_prefix("--") else {
                parsed.others.push(argument);
                continue;
            };
            if !known.contains(&name) {
                return Err(format!("unknown option {argument}").into());
            }
            let value = arguments
                .next()
                .transpose()?
                .ok_or_else(|| format!("{argument} needs a value"))?;
            if parsed.options.insert(name.to_owned(), value).is_some() {
                return Err(format!("{argument} is given twice").into());
            }
        }
        Ok(parsed)
    }

    fn required(&mut self, name: &str) -> Result<String> {
        self.options
            .remove(name)
            .ok_or_else(|| format!("--{name} is missing").into())
    }

    fn number<T: FromStr>(&mut self, name: &str, default: T) -> Result<T> {
        match self.options.remove(name) {
            None => Ok(default),
            Some(text) => text
                .parse()
                .map_err(|_| format!("--{name} {text} is not a valid number").into()),
        }
    }

    fn others<const N: usize>(self, names: &str) -> Result<[String; N]> {
        self.others
            .try_into()
            .map_err(|_| format!("expected {names}").into())
    }
}

fn write_report(path: &str, report: &Report) -> Result<()> {
    let write = || {
        let mut out = BufWriter::new(File::create(path)?);
        serde_json::to_writer_pretty(&mut out, report)?;
        out.write_all(b"\n")?;
        out.flush()
    };
    write().map_err(|error| format!("cannot write {path}: {error}").into())
}

fn open(path: &str) -> Result<BufReader<File>> {
    match File::open(path) {
        Ok(file) => Ok(BufReader::new(file)),
        Err(error) => Err(format!("cannot open {path}: {error}").into()),
    }
}

/// Whether both paths lead to one regular file.
fn is_same_file(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    a.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Converts `input` to a file that is only there when `convert` succeeds, so that a part of it
/// never looks like the whole. Never writes over the input.
fn write_whole<T>(
    input: &str,
    output: &str,
    convert: impl FnOnce(BufReader<File>, &mut BufWriter<File>) -> io::Result<T>,
) -> Result<T> {
    let partial = format!("{output}.partial");
    let reader = open(input)?;
    for path in [output, &partial] {
        if is_same_file(input, path) {
            return Err(format!("cannot write {path}: it is the input").into());
        }
    }
    let write = || {
        let mut out = BufWriter::new(File::create(&partial)?);
        let result = convert(reader, &mut out)?;
        out.flush()?;
        fs::rename(&partial, output)?;
        Ok(result)
    };
    write().map_err(|error: io::Error| {
        let _ = fs::remove_file(&partial);
        format!("cannot convert {input}: {error}").into()
    })
}

fn warn_if_none(inputs: u64) -> io::Result<()> {
    if inputs == 0 {
        writeln!(io::stderr(), "{NO_INPUTS}")?;
    }
    Ok(())
}

fn run_replay(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let mut arguments = Arguments::parse(
        arguments,
        &[
            "target",
            "cases",
            "connections",
            "block-status",
            "source-header",
            "out",
        ],
    )?;
    let target = arguments.required("target")?;
    let cases = arguments.required("cases")?;
    let out = arguments.required("out")?;
    let connections = arguments.number("connections", std::num::NonZeroUsize::MIN)?;
    let block_status = arguments.number("block-status", 403)?;
    if !(200..=599).contains(&block_status) {
        return Err(format!("--block-status {block_status} is not between 200 and 599").into());
    }
    let source_header = arguments.options.remove("source-header");
    if let Some(name) = source_header
        .as_deref()
        .filter(|name| !is_source_header(name))
    {
        return Err(format!("--source-header {name:?} cannot carry the address").into());
    }
    let [] = arguments.others("only options")?;
    if is_same_file(&cases, &out) {
        return Err(format!("--out {out} is the file with the cases").into());
    }

    let target = Target::resolve(&target).map_err(|error| format!("{target}: {error}"))?;
    let cases = open(&cases)?;
    // Whoever reads the file during the run or after a kill must not find an older report.
    write_report(&out, &Report::default())?;
    let options = Options {
        target,
        connections,
        block_status,
        source_header,
    };
    let run = replay(read_cases(cases), &options);
    write_report(&out, &run.report)?;

    let mut errors = io::stderr().lock();
    for message in &run.messages {
        writeln!(errors, "{message}")?;
    }
    if let Some(stop) = &run.stopped {
        writeln!(errors, "The run ended early: {stop}")?;
    } else if run.report.classes.is_empty() {
        writeln!(errors, "{NO_INPUTS}")?;
    }
    let mut output = io::stdout().lock();
    write!(output, "{}", run.report)?;
    for (status, count) in &run.statuses {
        writeln!(output, "status {status}: {count}")?;
    }
    Ok(if run.report.complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn run_import(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let mut arguments = Arguments::parse(arguments, &["set", "class", "first-id"])?;
    let set = arguments.required("set")?;
    let class = arguments.required("class")?;
    let first_id = arguments.number("first-id", 1)?;
    let [input, output] = arguments.others("IN.json and OUT.jsonl")?;

    let count = write_whole(&input, &output, |reader, out| {
        import(reader, out, &set, &class, first_id)
    })?;
    warn_if_none(count)?;
    writeln!(io::stdout(), "{count} cases")?;
    Ok(ExitCode::SUCCESS)
}

fn run_decoder_cases(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let mut arguments = Arguments::parse(arguments, &["limit"])?;
    let limit = arguments.number("limit", u64::MAX)?;
    let [input, output] = arguments.others("CASES.jsonl and OUT.jsonl")?;

    let written = write_whole(&input, &output, |reader, out| {
        decoder_cases(reader, out, limit)
    })?;
    warn_if_none(written.inputs)?;
    writeln!(
        io::stdout(),
        "{} inputs in {} lines",
        written.inputs,
        written.lines
    )?;
    Ok(ExitCode::SUCCESS)
}

fn run_compare(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let mut arguments = Arguments::parse(arguments, &["oracle", "cases", "allow"])?;
    let oracle = arguments.required("oracle")?;
    let cases = arguments.required("cases")?;
    let allow = arguments.required("allow")?;
    let [] = arguments.others("only options")?;

    let document =
        fs::read_to_string(&allow).map_err(|error| format!("cannot read {allow}: {error}"))?;
    let allowed = Allowed::parse(&document).map_err(|error| format!("{allow}: {error}"))?;
    let result = compare(open(&cases)?, open(&oracle)?, &allowed);
    if let Some(stop) = &result.stopped {
        writeln!(io::stderr(), "The run ended early: {stop}")?;
    }
    write!(io::stdout(), "{result}")?;
    Ok(if !result.is_complete() {
        ExitCode::from(2)
    } else if result.unexplained > 0 {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next().unwrap_or_default();
    let result = match command.to_str() {
        Some("replay") => run_replay(arguments),
        Some("import") => run_import(arguments),
        Some("compare") => run_compare(arguments),
        Some("decoder-cases") => run_decoder_cases(arguments),
        _ => Err(USAGE.into()),
    };
    result.unwrap_or_else(|error| {
        let _ = writeln!(io::stderr(), "{error}");
        ExitCode::FAILURE
    })
}
