//! Joins suggestions for the same events and leaves out those with too few.
//!
//! A finding says that a URL, a source, a parameter or a value has many events, and has the numbers of
//! their logs. [`collapse`] drops the findings that others contain, and [`enough`] says if one that is
//! left has enough events for a suggestion.

use std::collections::BTreeSet;

use super::Criteria;
use super::event::same_name;

/// The part of its numbers, in percent, that a contained finding may have for itself.
const OWN_NUMBERS: usize = 10;

/// What a finding is about. The order is the one in which findings with the same count are looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKind {
    ParameterValue,
    Url,
    Source,
    ParameterName,
}

impl FindingKind {
    /// The name in the files and answers.
    pub fn name(self) -> &'static str {
        match self {
            Self::ParameterValue => "parameterValue",
            Self::Url => "url",
            Self::Source => "source",
            Self::ParameterName => "parameterName",
        }
    }

    /// Finds the kind without upper and lower case. PostgreSQL gives the names in lower case.
    pub fn from_name(name: &str) -> Option<Self> {
        let all = [
            Self::ParameterValue,
            Self::Url,
            Self::Source,
            Self::ParameterName,
        ];
        all.into_iter().find(|kind| same_name(name, kind.name()))
    }
}

/// A row of the queries for suggestions.
#[derive(Clone)]
pub struct Finding {
    pub kind: FindingKind,
    pub title: String,
    /// `Critical` or `High`, as in the table.
    pub severity: String,
    pub count: i64,
    pub sources: i64,
    pub urls: i64,
    pub attack_types: Vec<String>,
    /// The numbers of the logs. A finding without them is dropped.
    pub log_ids: Vec<i64>,
    pub asset_name: String,
}

/// The requests of an asset by severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeverityCounts {
    pub total: i64,
    pub high: i64,
    pub critical: i64,
}

/// Drops the findings of an asset that others contain, and sorts those that stay.
///
/// The order of the input does not matter. Next to the findings it needs 12 bytes for each number of a
/// log: a sorted list of all numbers, and how often each of them is there.
pub fn collapse(mut findings: Vec<Finding>) -> Vec<Finding> {
    // What follows the title only counts for findings with the same title, from two queries.
    findings.sort_unstable_by(|a, b| {
        let order = (a.count, a.kind, &a.severity, &a.title);
        order
            .cmp(&(b.count, b.kind, &b.severity, &b.title))
            .then_with(|| a.log_ids.cmp(&b.log_ids))
            .then_with(|| (a.sources, a.urls).cmp(&(b.sources, b.urls)))
            .then_with(|| a.attack_types.cmp(&b.attack_types))
            .then_with(|| a.asset_name.cmp(&b.asset_name))
    });
    let mut counts = Counts::new(&findings);
    findings.retain(|finding| {
        let contained = counts.contain(&finding.log_ids);
        if contained {
            counts.remove(&finding.log_ids);
        }
        !contained
    });
    findings
}

/// In how many findings each number of a log is.
struct Counts {
    /// Sorted, each once.
    numbers: Vec<i64>,
    counts: Vec<u32>,
}

impl Counts {
    fn new(findings: &[Finding]) -> Self {
        let length = findings.iter().map(|finding| finding.log_ids.len());
        let length = length.fold(0, usize::saturating_add);
        let mut numbers = Vec::with_capacity(length);
        for finding in findings {
            numbers.extend_from_slice(&finding.log_ids);
        }
        numbers.sort_unstable();
        let runs = numbers.chunk_by(|a, b| a == b);
        let counts = runs.map(|run| u32::try_from(run.len()).unwrap_or(u32::MAX));
        let counts = counts.collect();
        numbers.dedup();
        Self { numbers, counts }
    }

    /// If only a small part of these numbers is in no other finding.
    fn contain(&self, log_ids: &[i64]) -> bool {
        let allowed = log_ids.len().saturating_mul(OWN_NUMBERS) / 100;
        let own = log_ids.iter().filter(|number| {
            let place = self.numbers.binary_search(number);
            place.is_ok_and(|place| self.counts.get(place) == Some(&1))
        });
        own.take(allowed.saturating_add(1)).count() <= allowed
    }

    fn remove(&mut self, log_ids: &[i64]) {
        for number in log_ids {
            let place = self.numbers.binary_search(number).ok();
            if let Some(count) = place.and_then(|place| self.counts.get_mut(place)) {
                *count = count.saturating_sub(1);
            }
        }
    }
}

/// If a finding has enough events: a fixed number, or a part of all requests with its severity.
///
/// `severity` is `None` if there is no telemetry for the asset. Then only the fixed number counts.
#[allow(clippy::cast_precision_loss)]
pub fn enough(finding: &Finding, severity: Option<&SeverityCounts>, criteria: &Criteria) -> bool {
    if finding.count >= criteria.min_events {
        return true;
    }
    severity.is_some_and(|counts| {
        let requests = if finding.severity == "Critical" {
            counts.critical
        } else {
            counts.high
        };
        // In this order, as the last bit can depend on it.
        finding.count as f64 >= requests as f64 / (100.0 / criteria.min_ratio)
    })
}

/// The attack types of a finding, each once and sorted. A text of the table can have several.
pub fn attack_types(from: &[String]) -> Vec<String> {
    let types = from.iter().flat_map(|texts| texts.split(", "));
    let types: BTreeSet<_> = types.filter(|text| *text != "General").collect();
    if types.is_empty() {
        return vec!["uncategorized indication".to_owned()];
    }
    types.into_iter().map(str::to_owned).collect()
}
