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
//! | `ours`, `memory` | our answers, with a storage in memory |

mod allowed;
mod canonical;
mod entries;
mod lines;
mod memory;
mod ours;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::fmt;
use std::io::BufRead;

use canonical::first_difference;
use entries::{ASSET_PATH, Context, explain, is_special};
use lines::is_ordered;

pub use allowed::{Allowed, ListError};
pub use entries::OtherAsset;
pub use lines::{Alternative, Got, Item, Items};
pub use memory::Memory;
pub use ours::{Job, OurCode, state_path};

use crate::generate::{Action, Answer, LineError, Step, Steps, Written, runs};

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
        let asset = match with_plain_asset(sequence) {
            Some((other, base)) => {
                let same = |(a, b): (&(u64, Answer), (u64, Answer))| {
                    let b = with_base(b.1, &base);
                    let text = |answer: Answer| Alternative::new(None, answer).text;
                    text(a.1.clone()) == text(b)
                };
                let mut pairs = answers.iter().zip(self.run(&other));
                if pairs.all(same) {
                    OtherAsset::Same
                } else {
                    OtherAsset::Different
                }
            }
            None => OtherAsset::Different,
        };
        let items = answers.into_iter();
        let items = items
            .map(|(step, answer)| Item::of_ours(step, answer))
            .collect();
        Ok(Ours { items, asset })
    }
}

fn id_of(sequence: &[Step]) -> u64 {
    sequence.first().map_or(0, |step| step.id)
}

/// The same sequence for the asset `A`, and the first two parts of the names of its files before. There
/// is none without a special asset, or with more than one asset.
fn with_plain_asset(sequence: &[Step]) -> Option<(Vec<Step>, String)> {
    let syncs = sequence.iter().filter_map(|step| match &step.action {
        Action::Sync(sync) => Some((&sync.tenant, &sync.asset)),
        _ => None,
    });
    let names: BTreeSet<_> = syncs.collect();
    let mut names = names.into_iter();
    let (Some((tenant, asset)), None) = (names.next(), names.next()) else {
        return None;
    };
    if !is_special(asset) {
        return None;
    }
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
    Some((other, base))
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
    let (go, ours) = match (go, ours) {
        (Got::Answer(go), Got::Answer(ours)) => (go, ours),
        (Got::Http(go), Got::Http(ours)) => {
            let mut parts = go.iter().zip(ours);
            let part = parts.find(|(a, b)| a != b).map_or("answer", |(a, _)| a.0);
            return place(Some(&item.name), part);
        }
        _ => return place(None, "form of the answer"),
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
    let Some((runs_of_go, runs_of_ours)) = complete(sequence, go, &ours.items) else {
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
        if known.contains(&texts(&ours.items, our_run)) {
            continue; // one run of Go gives all of these answers
        }
        let differs = |go_run: &[usize]| -> Vec<usize> {
            let pairs = go.iter().zip(&ours.items).zip(go_run.iter().zip(our_run));
            let pairs = pairs.enumerate().filter(|(_, ((a, b), (at, our)))| {
                let text = |item: &Item, place: usize| {
                    item.answers.get(place).map(|answer| answer.text.clone())
                };
                a.name != b.name || text(a, **at) != text(b, **our)
            });
            pairs.map(|(place, _)| place).collect()
        };
        let mut best: Option<Result<BTreeSet<&'static str>, Vec<Place>>> = None;
        for go_run in &runs_of_go {
            let result = explained(
                sequence,
                go,
                ours,
                allowed,
                (go_run, our_run),
                &differs(go_run),
            );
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
    sequence: &[Step],
    go: &[Item],
    ours: &Ours,
    allowed: &Allowed,
    (go_run, our_run): (&[usize], &[usize]),
    differs: &[usize],
) -> Result<BTreeSet<&'static str>, Vec<Place>> {
    let mut entries = BTreeSet::new();
    let mut places = Vec::new();
    for place in differs {
        let answer = |items: &'_ [Item], run: &[usize]| {
            let item = items.get(*place)?;
            Some((item.clone(), item.answers.get(*run.get(*place)?)?.clone()))
        };
        let (Some((a, answer_of_go)), Some((b, our_answer))) =
            (answer(go, go_run), answer(&ours.items, our_run))
        else {
            continue;
        };
        if a.name != b.name {
            places.push(Place {
                sequence: id_of(sequence),
                step: a.step,
                file: Some(a.name),
                at: "request".to_owned(),
            });
            continue;
        }
        let context = Context {
            sequence,
            step: a.step,
            go,
            run: go_run,
            asset: ours.asset,
        };
        let entry = match &answer_of_go.got {
            Got::Answer(answer) => explain(&context, answer, &our_answer, allowed),
            Got::Http(_) => None,
        };
        match entry {
            Some(entry) => {
                entries.insert(entry);
            }
            None => places.push(locate(
                id_of(sequence),
                &a,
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
    /// 0 if all is equal or explained, 2 if something is missing, 3 if something is unexplained, and 4
    /// if only a consent is missing.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.incomplete.sequences > 0 || self.left_over {
            2
        } else if self.unexplained.sequences > 0 {
            3
        } else if !self.open.is_empty() {
            4
        } else {
            0
        }
    }

    fn add(&mut self, verdict: Verdict, windows: u64, asset: OtherAsset, allowed: &Allowed) {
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
                    let untested = entry == ASSET_PATH && asset == OtherAsset::NotTested;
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
        report.add(verdict, windows, ours.asset, allowed);
    }
    report.left_over = oracle.has_more().map_err(CompareError::Oracle)?
        | ours.is_left().map_err(CompareError::Answers)?;
    Ok(report)
}
