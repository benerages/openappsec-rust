//! Counts what the engine blocks, without C++.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::BufRead;
use std::time::Duration;

use oas_decode::{Limits, LongValues, PartHeaders};
use oas_engine::{
    CleanHeaders, Confidence, Engine, HeaderValues, Model, NoExceptions, NoTrace, NothingLearned,
    RequestExceptions, RequestHead, Rules, Switches, ValueWork, WhenIncomplete,
};
use oas_learn::{AssetState, Client, CommitMode, process};

use crate::corpus::{Case, read_cases};
use crate::requests::{increase, last_header};

/// So many requests are in memory at the same time.
const BATCH: usize = 1024;

/// The verdicts for one request.
#[derive(Clone, Copy, Debug)]
pub struct Judged<'a> {
    pub class: &'a str,
    pub id: u64,
    /// Whether it is blocked without the switch.
    pub before: bool,
    /// Whether it is blocked with the switch.
    pub after: bool,
}

/// Requests of one class, and how many of them are blocked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassCount {
    pub requests: u64,
    pub before: u64,
    pub after: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub classes: BTreeMap<String, ClassCount>,
    /// The ids whose verdict the switch changes, in their order.
    pub changed: Vec<u64>,
}

impl Counts {
    fn add(&mut self, judged: &Judged<'_>) {
        let class = self.classes.entry(judged.class.to_owned()).or_default();
        increase(&mut class.requests);
        if judged.before {
            increase(&mut class.before);
        }
        if judged.after {
            increase(&mut class.after);
        }
        if judged.before != judged.after {
            self.changed.push(judged.id);
        }
    }
}

pub fn count<'a>(judged: impl IntoIterator<Item = Judged<'a>>) -> Counts {
    let mut counts = Counts::default();
    for judged in judged {
        counts.add(&judged);
    }
    counts
}

/// Everything in which the two runs can differ, and that `parse_switch` can change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub switches: Switches,
    /// The engine does not know it, so it is not in `Switches`.
    pub commit: CommitMode,
    /// `Rules::incomplete`.
    pub incomplete: WhenIncomplete,
}

impl Settings {
    /// The behaviour of the C++ agent.
    pub const CPP: Self = Self {
        switches: Switches::CPP,
        commit: CommitMode::Twice,
        incomplete: WhenIncomplete::Report,
    };

    /// `CPP` and every improvement that was accepted so far.
    pub const ACCEPTED: Self = Self {
        switches: Switches::ACCEPTED,
        incomplete: WhenIncomplete::Block,
        ..Self::CPP
    };
}

/// Changes one of the `settings`: `NAME=VALUE`, with `-` between the words. The error names what
/// is known.
pub fn parse_switch(text: &str, settings: Settings) -> Result<Settings, String> {
    let (name, value) = text.split_once('=').unwrap_or((text, ""));
    let mut settings = settings;
    let changed = &mut settings.switches;
    let known = match name {
        "header-values" => {
            let known = [("last", HeaderValues::Last), ("every", HeaderValues::Every)];
            set(&mut changed.header_values, value, &known)
        }
        "clean-headers" => {
            let known = [
                ("model", CleanHeaders::Model),
                ("strict", CleanHeaders::Strict),
                ("none", CleanHeaders::None),
            ];
            set(&mut changed.clean_headers, value, &known)
        }
        "long-values" => {
            let bytes = value.strip_prefix("overlapping:");
            if let Some(bytes) = bytes.and_then(|bytes| bytes.parse().ok()) {
                changed.long_values = LongValues::Overlapping { bytes };
                Ok(())
            } else {
                set(
                    &mut changed.long_values,
                    value,
                    &[("parts", LongValues::Parts)],
                )
                .map_err(|known| format!("{known}, overlapping:BYTES"))
            }
        }
        "value-work" => {
            let known = [
                ("unbounded", ValueWork::Unbounded),
                ("bounded", ValueWork::Bounded),
            ];
            set(&mut changed.value_work, value, &known)
        }
        "part-headers" => {
            let known = [
                ("ignored", PartHeaders::Ignored),
                ("examined", PartHeaders::Examined),
            ];
            set(&mut changed.part_headers, value, &known)
        }
        "commit" => {
            let known = [("twice", CommitMode::Twice), ("once", CommitMode::Once)];
            set(&mut settings.commit, value, &known)
        }
        "incomplete" => {
            let known = [
                ("report", WhenIncomplete::Report),
                ("block", WhenIncomplete::Block),
            ];
            set(&mut settings.incomplete, value, &known)
        }
        _ => {
            return Err(format!(
                "no switch has the name {name:?}. Known: header-values, clean-headers, \
                 long-values, value-work, part-headers, commit, incomplete"
            ));
        }
    };
    known.map_err(|known| format!("{name} has no value {value:?}. Known: {known}"))?;
    Ok(settings)
}

/// The error has the known names.
fn set<T: Copy>(field: &mut T, value: &str, known: &[(&str, T)]) -> Result<(), String> {
    match known.iter().find(|(name, _)| *name == value) {
        Some((_, value)) => {
            *field = *value;
            Ok(())
        }
        None => {
            let names: Vec<_> = known.iter().map(|(name, _)| *name).collect();
            Err(names.join(", "))
        }
    }
}

/// What a request finds of the requests before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateMode {
    /// Every request has a new state.
    Fresh,
    /// The state goes on.
    Sequence,
}

pub struct Options<'a> {
    pub model: &'a Model,
    /// Without and with the switch.
    pub settings: [Settings; 2],
    pub confidence: Confidence,
    pub state: StateMode,
}

#[derive(Clone, Debug, Default)]
pub struct Judgement {
    pub counts: Counts,
    /// Requests that hit a limit, without and with the switch.
    pub over_a_limit: [u64; 2],
    /// `None` if the system does not tell.
    pub cpu_time: [Option<Duration>; 2],
}

/// Judges every case twice, without and with the switch.
pub fn judge(cases: impl BufRead, options: &Options<'_>) -> Result<Judgement, String> {
    let mut judgement = Judgement {
        cpu_time: [Some(Duration::ZERO); 2],
        ..Judgement::default()
    };
    let mut states = [AssetState::new(), AssetState::new()];
    let mut cases = read_cases(cases);
    loop {
        let batch: Vec<_> = cases
            .by_ref()
            .take(BATCH)
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?;
        if batch.is_empty() {
            return Ok(judgement);
        }
        let mut blocks = [Vec::new(), Vec::new()];
        let runs = options.settings.iter().zip(&mut states).zip(&mut blocks);
        let totals = judgement
            .cpu_time
            .iter_mut()
            .zip(&mut judgement.over_a_limit);
        for (((settings, state), blocks), (total, over_a_limit)) in runs.zip(totals) {
            let start = cpu_time();
            for case in &batch {
                let (block, is_complete) = judge_one(case, options, *settings, state);
                blocks.push(block);
                if !is_complete {
                    increase(over_a_limit);
                }
            }
            let used = cpu_time()
                .zip(start)
                .and_then(|(end, start)| end.checked_sub(start));
            *total = total
                .zip(used)
                .map(|(total, used)| total.saturating_add(used));
        }
        let [before, after] = blocks;
        for ((case, before), after) in batch.iter().zip(before).zip(after) {
            judgement.counts.add(&Judged {
                class: &case.class,
                id: case.id,
                before,
                after,
            });
        }
    }
}

/// Whether the request is blocked, and whether no limit was hit.
fn judge_one(
    case: &Case,
    options: &Options<'_>,
    settings: Settings,
    state: &mut AssetState,
) -> (bool, bool) {
    let engine = Engine {
        model: options.model,
        learned: &NothingLearned,
        exceptions: &NoExceptions,
        limits: Limits::default(),
        switches: settings.switches,
        any_score: false,
    };
    let headers: Vec<_> = case
        .headers
        .iter()
        .map(|(name, value)| (&**name, &**value))
        .collect();
    let client = Client {
        // As in `replay`, each site has one client.
        source: case.site.as_bytes(),
        user_agent: last_header(headers.iter().copied(), "user-agent").unwrap_or_default(),
    };
    let head = RequestHead {
        method: case.method.as_bytes(),
        uri: &case.uri,
        headers: &headers,
    };
    if options.state == StateMode::Fresh {
        *state = AssetState::new();
    }
    let processed = process(
        state,
        &engine,
        &client,
        &head,
        &case.body,
        &Rules {
            incomplete: settings.incomplete,
            ..rules(options.confidence)
        },
        &mut |_| RequestExceptions::default(),
        settings.commit,
        &mut NoTrace,
    );
    let last = processed.last.as_ref();
    let block = processed.after_head.block || last.is_some_and(|verdict| verdict.block);
    (block, processed.report.is_complete())
}

/// Blocks from this confidence on. A limit is only reported.
pub(crate) fn rules(confidence: Confidence) -> Rules {
    Rules {
        enabled: true,
        prevent: Some(confidence),
        log_all: false,
        incomplete: WhenIncomplete::Report,
    }
}

/// The CPU time of the main thread, which does all the work.
fn cpu_time() -> Option<Duration> {
    let text = fs::read_to_string("/proc/self/schedstat").ok()?;
    let nanoseconds = text.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanoseconds))
}

impl fmt::Display for Judgement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (class, count) in &self.counts.classes {
            writeln!(
                f,
                "{class}: {} requests, blocked: {}, with the switch: {}",
                count.requests, count.before, count.after
            )?;
        }
        let [before, after] = self.over_a_limit;
        writeln!(f, "over a limit: {before}, with the switch: {after}")?;
        let [before, after] = self.cpu_time.map(|time| match time {
            Some(time) => format!("{:.3} s", time.as_secs_f64()),
            None => "unknown".to_owned(),
        });
        writeln!(f, "CPU time: {before}, with the switch: {after}")?;
        writeln!(f, "changed by the switch: {}", self.counts.changed.len())?;
        for id in &self.counts.changed {
            writeln!(f, "id {id}")?;
        }
        Ok(())
    }
}
