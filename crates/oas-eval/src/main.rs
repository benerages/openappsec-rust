//! Replays requests and compares results.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;

use flate2::read::GzDecoder;
use oas_engine::{Confidence, Learned, Model, NothingLearned};
use oas_eval::compare::{Allowed, compare};
use oas_eval::compare_requests::{
    Level, Sequence, Setup, Summary, compare_all, compare_request_with, open_consents,
    replay_request,
};
use oas_eval::corpus::read_cases;
use oas_eval::decoder_cases::decoder_cases;
use oas_eval::import::import;
use oas_eval::judge::{self, Settings, StateMode, judge, parse_switch};
use oas_eval::learned::TestLearned;
use oas_eval::oracle::read_answers;
use oas_eval::policy::TestPolicy;
use oas_eval::replay::{Options, Target, is_source_header, replay};
use oas_eval::report::Report;
use oas_eval::requests::{apply_cases, request_cases};
use sha2::{Digest, Sha256};

const USAGE: &str = "\
usage:
  oas-eval replay --target http://HOST[:PORT] --cases FILE --out REPORT.json
                  [--connections 1] [--block-status 403] [--source-header NAME]
  oas-eval import --set NAME --class CLASS [--first-id 1] IN.json OUT.jsonl
  oas-eval compare --oracle ANSWERS.jsonl --cases CASES.jsonl --allow DIFFERENCES
  oas-eval decoder-cases [--limit N] CASES.jsonl OUT.jsonl
  oas-eval request-cases [--held-out FILE] CASES.jsonl OUT.jsonl
  oas-eval compare-requests --oracle ANSWERS.jsonl --cases REQUESTS.jsonl --allow DIFFERENCES
                  --model WAAP.DATA [--policy FILE] [--learned FILE] [--classes CASES.jsonl]
                  [--stage all|values|scans|scores|stage2] [--replay scans|scores] [--sequence]
  oas-eval apply-cases ANSWERS.jsonl OUT.jsonl
  oas-eval judge --cases CASES.jsonl --model WAAP.DATA
                  [--from cpp|accepted] [--switch NAME=VALUE,...]
                  --confidence critical|high|medium --state fresh|sequence
                  (compares the settings of --from, by default accepted, with those that
                  --switch makes of them; --from cpp alone compares with all that is accepted;
                  an unknown NAME or VALUE lists the known ones)

exit codes: 0 complete, 1 could not start or convert, 2 incomplete run,
            3 a difference that is not listed,
            4 a listed difference waits for a consent,
            5 complete, but compare-requests has not compared some requests: they are over a
              limit, near a threshold or equal but for doubtful joins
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

    /// One of the known words, if the option is there.
    fn choice<T: Copy>(&mut self, name: &str, known: &[(&str, T)]) -> Result<Option<T>> {
        let Some(text) = self.options.remove(name) else {
            return Ok(None);
        };
        match known.iter().find(|(word, _)| *word == text) {
            Some((_, value)) => Ok(Some(*value)),
            None => {
                let words: Vec<_> = known.iter().map(|(word, _)| *word).collect();
                Err(format!("--{name} {text} is not one of: {}", words.join(", ")).into())
            }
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

    let allowed = Allowed::read(Path::new(&allow))?;
    let result = compare(open(&cases)?, open(&oracle)?, &allowed);
    if let Some(stop) = &result.stopped {
        writeln!(io::stderr(), "The run ended early: {stop}")?;
    }
    write!(io::stdout(), "{result}")?;
    Ok(if !result.is_complete() {
        ExitCode::from(2)
    } else if result.unexplained > 0 {
        ExitCode::from(3)
    } else if result.consent_open > 0 {
        ExitCode::from(4)
    } else {
        ExitCode::SUCCESS
    })
}

fn run_request_cases(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let mut arguments = Arguments::parse(arguments, &["held-out"])?;
    let held_out = arguments.options.remove("held-out");
    let [input, output] = arguments.others("CASES.jsonl and OUT.jsonl")?;

    let prepared = match &held_out {
        None => write_whole(&input, &output, |reader, out| {
            request_cases(reader, out, None)
        })?,
        Some(held_out) => {
            let partial = format!("{held_out}.partial");
            for path in [held_out, &partial] {
                let outputs = [output.clone(), format!("{output}.partial")];
                if is_same_file(&input, path)
                    || outputs.contains(path)
                    || is_same_file(&output, path)
                {
                    return Err(format!("cannot write {path}: it has another use").into());
                }
            }
            let result = write_whole(&input, &output, |reader, out| {
                let mut rest = BufWriter::new(File::create(&partial)?);
                let prepared = request_cases(reader, out, Some(&mut rest))?;
                rest.flush()?;
                fs::rename(&partial, held_out)?;
                Ok(prepared)
            });
            if result.is_err() {
                let _ = fs::remove_file(&partial);
            }
            result?
        }
    };
    warn_if_none(prepared.cases())?;
    let mut out = io::stdout().lock();
    writeln!(out, "requests: {}", prepared.written)?;
    if held_out.is_some() {
        writeln!(out, "held out: {}", prepared.held_out)?;
    }
    writeln!(out, "repeated: {}", prepared.repeated)?;
    writeln!(out, "URI too long: {}", prepared.long_uri)?;
    writeln!(out, "headers too long: {}", prepared.long_headers)?;
    Ok(ExitCode::SUCCESS)
}

fn run_apply_cases(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let arguments = Arguments::parse(arguments, &[])?;
    let [input, output] = arguments.others("ANSWERS.jsonl and OUT.jsonl")?;

    let count = write_whole(&input, &output, |reader, out| apply_cases(reader, out))?;
    warn_if_none(count)?;
    writeln!(io::stdout(), "{count} inputs")?;
    Ok(ExitCode::SUCCESS)
}

fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|error| format!("cannot read {path}: {error}").into())
}

fn sha256(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads `waap.data`, also if it is compressed with gzip.
fn read_model(path: &str) -> Result<Vec<u8>> {
    let data = read(path)?;
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Ok(data);
    }
    let mut unpacked = Vec::new();
    match GzDecoder::new(&data[..]).read_to_end(&mut unpacked) {
        Ok(_) => Ok(unpacked),
        Err(error) => Err(format!("cannot read {path}: {error}").into()),
    }
}

fn load_model(path: &str, data: &[u8]) -> Result<Model> {
    Model::load(data).map_err(|error| format!("cannot load the model {path}: {error}").into())
}

fn run_compare_requests(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    // The only option without a value.
    let mut is_sequence = false;
    let mut arguments = Arguments::parse(
        arguments.filter(|argument| {
            let is_option = argument == "--sequence";
            is_sequence |= is_option;
            !is_option
        }),
        &[
            "oracle", "cases", "allow", "model", "policy", "learned", "classes", "stage", "replay",
        ],
    )?;
    let oracle = arguments.required("oracle")?;
    let cases = arguments.required("cases")?;
    let allow = arguments.required("allow")?;
    let model = arguments.required("model")?;
    let policy = arguments.options.remove("policy");
    let learned = arguments.options.remove("learned");
    let classes = arguments.options.remove("classes");
    let stages = [
        ("all", Level::Verdict),
        ("values", Level::Values),
        ("scans", Level::Scans),
        ("scores", Level::Scores),
        ("stage2", Level::Stage2),
    ];
    let stage = arguments.choice("stage", &stages)?;
    let steps = [("scans", Level::Scans), ("scores", Level::Scores)];
    let step = arguments.choice("replay", &steps)?;
    if stage.is_some() && step.is_some() {
        return Err("--stage and --replay cannot be used together".into());
    }
    if is_sequence && step.is_some() {
        return Err("--replay has no state, so --sequence cannot be used with it".into());
    }
    let stage = stage.unwrap_or(Level::Verdict);
    let [] = arguments.others("only options")?;

    let allowed = Allowed::read(Path::new(&allow))?;
    let open_entries = open_consents(Path::new(&allow))?;
    let named = |path: &str, error: String| format!("{path}: {error}");
    let mut policy_hash = None;
    let policy = match &policy {
        Some(path) => {
            let text = read(path)?;
            policy_hash = Some(sha256(&text));
            Some(TestPolicy::from_json(&text).map_err(|error| named(path, error))?)
        }
        None => None,
    };
    let learned: Box<dyn Learned> = match &learned {
        Some(path) => {
            Box::new(TestLearned::from_json(&read(path)?).map_err(|error| named(path, error))?)
        }
        None => Box::new(NothingLearned),
    };
    let mut names = BTreeMap::new();
    if let Some(path) = &classes {
        for case in read_cases(open(path)?) {
            let case = case.map_err(|error| named(path, error.to_string()))?;
            names.insert(case.id, case.class);
        }
    }

    let data = read_model(&model)?;
    let cases = open(&cases)?;
    let answers = read_answers(open(&oracle)?)?;
    answers
        .header()
        .ok_or_else(|| format!("{oracle}: the first line has no \"tool\""))?
        .check(&sha256(&data), policy_hash.as_deref(), is_sequence)
        .map_err(|error| named(&oracle, error))?;
    let model = load_model(&model, &data)?;
    let setup = Setup {
        model: &model,
        learned: &*learned,
        policy: policy.as_ref(),
    };

    let mut summary = Summary::default();
    let mut sequence = is_sequence.then(Sequence::default);
    compare_all(cases, answers, &mut summary, |summary, case, cpp| {
        let (result, verdicts) = match step {
            Some(step) => (replay_request(case, cpp, &setup, step), None),
            None => {
                let compared = match &mut sequence {
                    None => compare_request_with(case, cpp, &allowed, &setup, stage),
                    Some(sequence) => {
                        let (compared, follows) =
                            sequence.compare(case, cpp, &allowed, &setup, stage);
                        if follows {
                            summary.add_follows(case.id);
                        }
                        compared
                    }
                };
                if compared.has_joined_parts {
                    summary.add_joined_parts();
                }
                if compared.has_doubtful_parts {
                    summary.add_doubtful_parts(case.id);
                }
                let verdicts = (stage == Level::Verdict).then_some(compared.verdicts);
                (compared.result, verdicts)
            }
        };
        let class = names.get(&case.id).map_or("", String::as_str);
        let new = verdicts.as_ref();
        summary.add(case.id, class, &result, &cpp.verdict, new, &open_entries);
    });
    if let Some(stop) = &summary.stopped {
        writeln!(io::stderr(), "The run ended early: {stop}")?;
    }
    write!(io::stdout(), "{summary}")?;
    Ok(ExitCode::from(summary.exit_code()))
}

fn run_judge(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    let known = ["cases", "model", "switch", "from", "confidence", "state"];
    let mut arguments = Arguments::parse(arguments, &known)?;
    let cases = arguments.required("cases")?;
    let model = arguments.required("model")?;
    let known = [("cpp", Settings::CPP), ("accepted", Settings::ACCEPTED)];
    let from = arguments.choice("from", &known)?;
    let before = from.unwrap_or(Settings::ACCEPTED);
    let switches = arguments.options.remove("switch");
    let has_switch = switches.is_some();
    let after = match switches {
        Some(switches) => switches
            .split(',')
            .try_fold(before, |settings, switch| parse_switch(switch, settings))?,
        None => Settings::ACCEPTED,
    };
    if before == after && !has_switch {
        return Err("--switch or --from cpp is missing".into());
    }
    let confidences = [
        ("critical", Confidence::Critical),
        ("high", Confidence::High),
        ("medium", Confidence::Medium),
    ];
    let confidence = arguments.choice("confidence", &confidences)?;
    let confidence = confidence.ok_or("--confidence is missing")?;
    let states = [
        ("fresh", StateMode::Fresh),
        ("sequence", StateMode::Sequence),
    ];
    let state = arguments.choice("state", &states)?;
    let state = state.ok_or("--state is missing")?;
    let [] = arguments.others("only options")?;

    let reader = open(&cases)?;
    let model = load_model(&model, &read_model(&model)?)?;
    let options = judge::Options {
        model: &model,
        settings: [before, after],
        confidence,
        state,
    };
    let judgement = judge(reader, &options).map_err(|error| format!("{cases}: {error}"))?;
    if judgement.counts.classes.is_empty() {
        return Err(NO_INPUTS.into());
    }
    let mut out = io::stdout().lock();
    writeln!(out, "before: {before:?}\nafter: {after:?}")?;
    write!(out, "{judgement}")?;
    Ok(ExitCode::SUCCESS)
}

// Stub: task 13a
fn run_drive(_arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    Err("drive is not there yet".into())
}

// Stub: task 13b
fn run_feed(_arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    Err("feed is not there yet".into())
}

// Stub: task 14
fn run_compare_live(_arguments: impl Iterator<Item = OsString>) -> Result<ExitCode> {
    Err("compare-live is not there yet".into())
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next().unwrap_or_default();
    let result = match command.to_str() {
        Some("replay") => run_replay(arguments),
        Some("import") => run_import(arguments),
        Some("compare") => run_compare(arguments),
        Some("decoder-cases") => run_decoder_cases(arguments),
        Some("request-cases") => run_request_cases(arguments),
        Some("compare-requests") => run_compare_requests(arguments),
        Some("apply-cases") => run_apply_cases(arguments),
        Some("judge") => run_judge(arguments),
        Some("drive") => run_drive(arguments),
        Some("feed") => run_feed(arguments),
        Some("compare-live") => run_compare_live(arguments),
        _ => Err(USAGE.into()),
    };
    result.unwrap_or_else(|error| {
        let _ = writeln!(io::stderr(), "{error}");
        ExitCode::FAILURE
    })
}
