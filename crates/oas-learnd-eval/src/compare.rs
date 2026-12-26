//! Compares the answers of two sides by their meaning.
//!
//! `docs/learnd/behaviour/steps.md` has the rules, in "Answers", "Runs" and "Comparison". [`judge`]
//! decides about one sequence and knows only the steps and the answers. [`compare`] reads the files as
//! streams, one sequence at a time, and counts.
//!
//! | Module | What it does |
//! |---|---|
//! | `lines` | the answers of a sequence, from the oracle or from a record of `play` |
//! | `canonical` | which values are equal, and where they differ first |
//! | `allowed`, `entries` | the list of intended differences, and the rules for its entries |
//! | `ours`, `memory`, `go_names` | our answers, with a storage in memory |

mod allowed;
mod canonical;
mod entries;
mod go_names;
mod lines;
mod memory;
mod ours;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::fmt;
use std::io::BufRead;

use canonical::first_difference;
use entries::{ASSET_PATH, Context, Run, explain, is_special};
use lines::is_ordered;

pub use allowed::{Allowed, ListError};
pub use entries::OtherAsset;
pub use lines::{Alternative, Got, Item, Items};
pub use memory::Memory;
pub use ours::{Job, OurCode, state_path};

use crate::generate::{Action, Answer, LineError, Step, Steps, Sync, Written, runs};

/// Our answers to one sequence.
pub struct Ours {
    pub items: Vec<Item>,
    pub asset: OtherAsset,
}

/// Where our answers come from.
pub trait OurAnswers {
    /// The answers to a sequence. The sequences come in the order of the file with steps.
    ///
    /// # Errors
    ///
    /// The line that cannot be read.
    fn answers(&mut self, sequence: &[Step]) -> Result<Ours, LineError>;

    /// Whether there are answers that belong to no sequence.
    ///
    /// # Errors
    ///
    /// The line that cannot be read.
    fn is_left(&mut self) -> Result<bool, LineError> {
        Ok(false)
    }
}

/// Our answers from a file, in the form of the oracle or of `play`.
pub struct FileAnswers<R>(Items<R>);

impl<R: BufRead> FileAnswers<R> {
    pub fn new(from: R) -> Self {
        Self(Items::new(from))
    }
}

impl<R: BufRead> OurAnswers for FileAnswers<R> {
    fn answers(&mut self, sequence: &[Step]) -> Result<Ours, LineError> {
        Ok(Ours {
            items: self.0.take(id_of(sequence))?,
            asset: OtherAsset::NotTested,
        })
    }

    fn is_left(&mut self) -> Result<bool, LineError> {
        self.0.has_more()
    }
}

impl OurAnswers for OurCode {
    fn answers(&mut self, sequence: &[Step]) -> Result<Ours, LineError> {
        let answers = self.run(sequence);
        let items = |answers: Vec<(u64, Answer)>| -> Vec<Item> {
            let items = answers.into_iter();
            items
                .map(|(step, answer)| Item::of_ours(step, answer))
                .collect()
        };
        let mut asset = OtherAsset::Different;
        if let Some(sync) = special_asset(sequence) {
            let (other, base) = with_plain_asset(sequence, sync);
            let same = |((_, a), (_, b)): (&(u64, Answer), (u64, Answer))| {
                Got::Answer(a.clone()).text() == Got::Answer(with_base(b, &base)).text()
            };
            if answers.iter().zip(self.run(&other)).all(same) {
                let names = self.run_with_names_of_go(sequence, &sync.tenant, &sync.asset);
                asset = OtherAsset::Same(items(names));
            }
        }
        Ok(Ours {
            items: items(answers),
            asset,
        })
    }
}

fn id_of(sequence: &[Step]) -> u64 {
    sequence.first().map_or(0, |step| step.id)
}

/// A report of the asset, if all are for the same one and its name is special.
fn special_asset(sequence: &[Step]) -> Option<&Sync> {
    let mut syncs = sequence.iter().filter_map(|step| match &step.action {
        Action::Sync(sync) => Some(sync),
        _ => None,
    });
    let first = syncs.next().filter(|sync| is_special(&sync.asset))?;
    let same = |other: &Sync| (&other.tenant, &other.asset) == (&first.tenant, &first.asset);
    syncs.all(same).then_some(first)
}

/// The same sequence for the asset `A`, and the first two parts of the names of its files before.
fn with_plain_asset(sequence: &[Step], sync: &Sync) -> (Vec<Step>, String) {
    let (tenant, asset) = (&sync.tenant, &sync.asset);
    let base = format!("{tenant}/{}/", ours::decoded(asset));
    let plain = format!("{tenant}/A/");
    let rename = |path: &mut String| {
        if let Some(rest) = path.strip_prefix(&base) {
            *path = format!("{plain}{rest}");
        }
    };
    let mut other = sequence.to_vec();
    for step in &mut other {
        match &mut step.action {
            Action::Put(put) => rename(&mut put.path),
            Action::Delete(delete) => rename(&mut delete.path),
            Action::Fault(fault) => rename(&mut fault.path),
            Action::Sync(sync) => "A".clone_into(&mut sync.asset),
            _ => {}
        }
    }
    (other, base)
}

/// Gives the files of the asset `A` the names that they have for another one.
fn with_base(mut answer: Answer, base: &str) -> Answer {
    let tenant = base.split('/').next().unwrap_or_default();
    let plain = format!("{tenant}/A/");
    for Written(path, _, _) in answer.written.iter_mut().flatten() {
        if let Some(rest) = path.strip_prefix(&plain) {
            *path = format!("{base}{rest}");
        }
    }
    answer
}

/// A step that nothing explains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub sequence: u64,
    pub step: u64,
    /// The file or the request.
    pub file: Option<String>,
    /// The first place that differs, without its content.
    pub at: String,
}

/// The result for one sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Equal,
    OrderDependent,
    /// The entries that explain all differences.
    Listed(BTreeSet<&'static str>),
    Unexplained(Vec<Place>),
    Incomplete,
}

fn locate(sequence: u64, item: &Item, go: &Got, ours: &Got) -> Place {
    let place = |file: Option<&str>, at: &str| Place {
        sequence,
        step: item.step,
        file: file.map(str::to_owned),
        at: at.to_owned(),
    };
    if let (Got::Http(go), Got::Http(ours)) = (go, ours) {
        let mut parts = go.iter().zip(ours);
        let part = parts.find(|(a, b)| a != b).map_or("answer", |(a, _)| a.0);
        return place(Some(&item.name), part);
    }
    if let (Got::State(go, _), Got::State(ours, _)) = (go, ours)
        && go != ours
    {
        return place(Some(&item.name), "content_type");
    }
    let (Some(go), Some(ours)) = (go.answer(), ours.answer()) else {
        return place(Some(&item.name), "form of the answer");
    };
    let failed = |answer: &Answer| answer.error.as_ref().map(|error| !error.is_empty());
    if failed(go) != failed(ours) {
        return place(None, "error");
    }
    if go.locked != ours.locked {
        return place(None, "locked");
    }
    if go.encoding != ours.encoding {
        return place(None, "encoding");
    }
    let empty = Vec::new();
    let (a, b) = (
        go.written.as_ref().unwrap_or(&empty),
        ours.written.as_ref().unwrap_or(&empty),
    );
    let others: BTreeMap<&str, &Written> = b.iter().map(|file| (file.0.as_str(), file)).collect();
    for Written(path, encoding, value) in a {
        let Some(other) = others.get(path.as_str()) else {
            return place(Some(path), "only the first side has the file");
        };
        if other.1 != *encoding {
            return place(Some(path), "encoding");
        }
        if canonical::canonical(value, false) != canonical::canonical(&other.2, false) {
            return place(Some(path), &first_difference(value, &other.2, false));
        }
    }
    if let Some(file) = b
        .iter()
        .find(|file| !a.iter().any(|other| other.0 == file.0))
    {
        return place(Some(&file.0), "only the second side has the file");
    }
    match (&go.value, &ours.value) {
        (Some(a), Some(b)) => {
            let at = first_difference(a, b, is_ordered(go));
            place(None, &format!("value {at}"))
        }
        _ => place(None, "value"),
    }
}

/// The different combinations of answers that the runs gave: for each step the place of its answer.
type Combinations = BTreeSet<Vec<usize>>;

/// Whether both sides have an answer to each step, in all runs that were asked for. Gives the
/// combinations of both sides.
fn complete(sequence: &[Step], go: &[Item], ours: &[Item]) -> Option<(Combinations, Combinations)> {
    let is_record = |items: &[Item]| items.iter().any(|item| !item.name.is_empty());
    let steps = |items: &[Item]| items.iter().map(|item| item.step).collect::<Vec<_>>();
    if steps(go) != steps(ours) || is_record(go) != is_record(ours) {
        return None;
    }
    if is_record(go) {
        let mut played = sequence
            .iter()
            .filter(|step| matches!(step.action, Action::Put(_) | Action::Sync(_)));
        let known: BTreeSet<u64> = sequence.iter().map(|step| step.step).collect();
        let steps = steps(go);
        if !played.all(|step| steps.contains(&step.step))
            || !steps.iter().all(|step| known.contains(step))
        {
            return None;
        }
    } else {
        let expected = sequence.iter().filter(|step| step.has_answer());
        if !expected.map(|step| step.step).eq(steps(go)) {
            return None;
        }
        if go.iter().any(|item| item.runs < runs(sequence)) {
            return None;
        }
    }
    Some((combinations(go)?, combinations(ours)?))
}

fn combinations(items: &[Item]) -> Option<Combinations> {
    let Some(first) = items.first() else {
        return Some(BTreeSet::from([Vec::new()]));
    };
    if items.iter().any(|item| item.runs != first.runs) {
        return None;
    }
    let places: Option<Vec<Vec<usize>>> = items.iter().map(Item::by_run).collect();
    let places = places?;
    let mut all = BTreeSet::new();
    for run in 0..usize::try_from(first.runs).ok()? {
        let answers: Option<Vec<usize>> = places.iter().map(|p| p.get(run).copied()).collect();
        all.insert(answers?);
    }
    Some(all)
}

/// The names and answers of one run, as texts that are equal if the answers are.
fn texts<'a>(items: &'a [Item], run: &[usize]) -> Vec<&'a str> {
    let items = items.iter().zip(run);
    let texts = items.flat_map(|(item, place)| {
        let text = item.answers.get(*place).map(|answer| answer.text.as_str());
        [item.name.as_str(), text.unwrap_or_default()]
    });
    texts.collect()
}

/// Compares the answers to one sequence. If a file with our answers has several runs, each of them needs
/// a run of Go.
#[must_use]
pub fn judge(sequence: &[Step], go: &[Item], ours: &Ours, allowed: &Allowed) -> Verdict {
    let untested = matches!(ours.asset, OtherAsset::NotTested);
    let verdict = judge_items(sequence, go, &ours.items, allowed, untested);
    let OtherAsset::Same(names) = &ours.asset else {
        return verdict;
    };
    if !matches!(verdict, Verdict::Unexplained(_)) || !allowed.explains_files(ASSET_PATH) {
        return verdict;
    }
    // only the names of the files are left as the reason if our code gives the answers of Go with them
    match judge_items(sequence, go, names, allowed, false) {
        Verdict::Equal | Verdict::OrderDependent => Verdict::Listed(BTreeSet::from([ASSET_PATH])),
        Verdict::Listed(mut entries) => {
            entries.insert(ASSET_PATH);
            Verdict::Listed(entries)
        }
        Verdict::Unexplained(_) | Verdict::Incomplete => verdict,
    }
}

fn judge_items(
    sequence: &[Step],
    go: &[Item],
    ours: &[Item],
    allowed: &Allowed,
    untested: bool,
) -> Verdict {
    let Some((runs_of_go, runs_of_ours)) = complete(sequence, go, ours) else {
        return Verdict::Incomplete;
    };
    let mut verdict = if go.iter().any(|item| item.answers.len() > 1) {
        Verdict::OrderDependent
    } else {
        Verdict::Equal
    };
    let mut entries = BTreeSet::new();
    let known: HashSet<Vec<&str>> = runs_of_go.iter().map(|run| texts(go, run)).collect();
    for our_run in &runs_of_ours {
        if known.contains(&texts(ours, our_run)) {
            continue; // one run of Go gives all of these answers
        }
        let mut best: Option<Result<BTreeSet<&'static str>, Vec<Place>>> = None;
        for go_run in &runs_of_go {
            let run = |items, places| Run { items, places };
            let context = Context {
                sequence,
                step: 0,
                go: run(go, go_run),
                ours: run(ours, our_run),
                untested,
            };
            let result = explained(&context, allowed);
            let better = match (&best, &result) {
                (None, _) | (Some(Err(_)), Ok(_)) => true,
                (Some(Ok(old)), Ok(new)) => new.len() < old.len(),
                (Some(Err(old)), Err(new)) => new.len() < old.len(),
                (Some(Ok(_)), Err(_)) => false,
            };
            if better {
                best = Some(result);
            }
        }
        match best {
            Some(Ok(some)) => entries.extend(some),
            Some(Err(places)) => return Verdict::Unexplained(places),
            None => return Verdict::Incomplete,
        }
    }
    if !entries.is_empty() {
        verdict = Verdict::Listed(entries);
    }
    verdict
}

/// The entries for all steps that differ, or the steps that no entry explains.
fn explained(
    context: &Context<'_>,
    allowed: &Allowed,
) -> Result<BTreeSet<&'static str>, Vec<Place>> {
    let mut entries = BTreeSet::new();
    let mut places = Vec::new();
    for ((a, answer_of_go), (b, our_answer)) in context.go.answers().zip(context.ours.answers()) {
        if a.name != b.name {
            places.push(Place {
                sequence: id_of(context.sequence),
                step: a.step,
                file: Some(a.name.clone()),
                at: "request".to_owned(),
            });
            continue;
        }
        if answer_of_go.text == our_answer.text {
            continue;
        }
        let context = Context {
            step: a.step,
            ..*context
        };
        match explain(&context, &answer_of_go.got, our_answer, allowed) {
            Some(entry) => {
                entries.insert(entry);
            }
            None => places.push(locate(
                id_of(context.sequence),
                a,
                &answer_of_go.got,
                &our_answer.got,
            )),
        }
    }
    if places.is_empty() {
        Ok(entries)
    } else {
        Err(places)
    }
}

/// Numbers of sequences and of the windows in them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    pub sequences: u64,
    pub windows: u64,
}

impl Count {
    fn add(&mut self, windows: u64) {
        self.sequences = self.sequences.saturating_add(1);
        self.windows = self.windows.saturating_add(windows);
    }
}

/// The result for all sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub equal: Count,
    pub order_dependent: Count,
    pub listed: Count,
    pub unexplained: Count,
    pub incomplete: Count,
    /// How many sequences each entry has explained.
    pub entries: BTreeMap<&'static str, u64>,
    /// The same for entries whose condition could not be tested.
    pub not_tested: BTreeMap<&'static str, u64>,
    /// The entries among them without a consent.
    pub open: BTreeSet<&'static str>,
    pub places: Vec<Place>,
    /// There are answers that belong to no sequence.
    pub left_over: bool,
}

impl Report {
    /// 0 if all is equal or explained, 2 if something is missing or could not be tested or there is no
    /// sequence, 3 if something is unexplained, and 4 if only a consent is missing.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        let counts = [
            self.equal,
            self.order_dependent,
            self.listed,
            self.unexplained,
        ];
        let is_empty = counts.iter().all(|count| count.sequences == 0);
        let is_untested = !self.not_tested.is_empty();
        if self.incomplete.sequences > 0 || self.left_over || is_empty || is_untested {
            2
        } else if self.unexplained.sequences > 0 {
            3
        } else if !self.open.is_empty() {
            4
        } else {
            0
        }
    }

    fn add(&mut self, verdict: Verdict, windows: u64, untested: bool, allowed: &Allowed) {
        match verdict {
            Verdict::Equal => self.equal.add(windows),
            Verdict::OrderDependent => self.order_dependent.add(windows),
            Verdict::Incomplete => self.incomplete.add(windows),
            Verdict::Unexplained(places) => {
                self.unexplained.add(windows);
                self.places.extend(places);
            }
            Verdict::Listed(entries) => {
                self.listed.add(windows);
                for entry in entries {
                    let untested = untested && entry == ASSET_PATH;
                    let counts = if untested {
                        &mut self.not_tested
                    } else {
                        &mut self.entries
                    };
                    let count = counts.entry(entry).or_default();
                    *count = count.saturating_add(1);
                    if !allowed.is_given(entry) {
                        self.open.insert(entry);
                    }
                }
            }
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts = [
            ("equal", self.equal),
            ("order-dependent", self.order_dependent),
            ("listed", self.listed),
            ("unexplained", self.unexplained),
            ("incomplete", self.incomplete),
        ];
        writeln!(f, "{:<16} {:>9} {:>9}", "", "sequences", "windows")?;
        for (name, count) in counts {
            writeln!(f, "{name:<16} {:>9} {:>9}", count.sequences, count.windows)?;
        }
        for (title, entries) in [
            ("entries", &self.entries),
            ("entries that could not be tested", &self.not_tested),
        ] {
            if !entries.is_empty() {
                writeln!(f, "{title}:")?;
            }
            for (entry, count) in entries {
                let open = if self.open.contains(entry) {
                    ", the consent is open"
                } else {
                    ""
                };
                writeln!(f, "  {entry}: {count} sequences{open}")?;
            }
        }
        if self.left_over {
            writeln!(f, "there are answers that belong to no sequence")?;
        }
        if !self.places.is_empty() {
            writeln!(f, "unexplained:")?;
        }
        for place in &self.places {
            write!(f, "  sequence {} step {}: ", place.sequence, place.step)?;
            if let Some(file) = &place.file {
                write!(f, "{file}: ")?;
            }
            writeln!(f, "{}", place.at)?;
        }
        Ok(())
    }
}

/// The file that cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareError {
    Steps(LineError),
    Oracle(LineError),
    Answers(LineError),
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Steps(error) => write!(f, "steps: {error}"),
            Self::Oracle(error) => write!(f, "answers of the oracle: {error}"),
            Self::Answers(error) => write!(f, "our answers: {error}"),
        }
    }
}

impl Error for CompareError {}

/// Compares all sequences, one at a time.
///
/// # Errors
///
/// The file and the line that cannot be read.
pub fn compare(
    steps: impl BufRead,
    oracle: impl BufRead,
    ours: &mut dyn OurAnswers,
    allowed: &Allowed,
) -> Result<Report, CompareError> {
    let mut oracle = Items::new(oracle);
    let mut report = Report::default();
    for sequence in Steps::new(steps) {
        let sequence = sequence.map_err(CompareError::Steps)?;
        let go = oracle
            .take(id_of(&sequence))
            .map_err(CompareError::Oracle)?;
        let ours = ours.answers(&sequence).map_err(CompareError::Answers)?;
        let is_sync = |step: &&Step| matches!(step.action, Action::Sync(_));
        let windows = sequence.iter().filter(is_sync).count();
        let windows = u64::try_from(windows).unwrap_or(u64::MAX);
        let verdict = judge(&sequence, &go, &ours, allowed);
        let untested = matches!(ours.asset, OtherAsset::NotTested);
        report.add(verdict, windows, untested, allowed);
    }
    report.left_over = oracle.has_more().map_err(CompareError::Oracle)?
        | ours.is_left().map_err(CompareError::Answers)?;
    Ok(report)
}
