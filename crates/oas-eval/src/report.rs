//! Counts by class.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct Report {
    /// Every case was sent and answered.
    pub complete: bool,
    pub classes: BTreeMap<String, ClassCount>,
    /// Time from sending a request to the end of its answer, over all passed and blocked requests.
    pub p50_us: u64,
    pub p99_us: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct ClassCount {
    /// Includes `blocked`, `rejected` and `errors`.
    pub sent: u64,
    pub blocked: u64,
    /// The server did not accept the request, so the WAF may not have seen it.
    pub rejected: u64,
    pub errors: u64,
}

impl ClassCount {
    /// The share of blocked requests among those that were passed or blocked. `None` without any.
    pub fn blocked_percent(&self) -> Option<f64> {
        let without_verdict = self.errors.saturating_add(self.rejected);
        let verdicts = self.sent.saturating_sub(without_verdict);
        (verdicts > 0).then_some(100.0 * self.blocked as f64 / verdicts as f64)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.complete {
            "complete"
        } else {
            "incomplete"
        };
        writeln!(f, "The run is {state}.")?;
        writeln!(
            f,
            "{:<16} {:>9} {:>9} {:>9} {:>9} {:>9}",
            "class", "sent", "blocked", "rejected", "errors", "rate"
        )?;
        for (class, count) in &self.classes {
            let rate = match count.blocked_percent() {
                Some(rate) => format!("{rate:.2} %"),
                None => "-".to_owned(),
            };
            writeln!(
                f,
                "{class:<16} {:>9} {:>9} {:>9} {:>9} {rate:>9}",
                count.sent, count.blocked, count.rejected, count.errors
            )?;
        }
        writeln!(f, "p50 {} us, p99 {} us", self.p50_us, self.p99_us)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    Passed(Duration),
    Blocked(Duration),
    /// The server did not accept the request.
    Rejected,
    /// There was no answer that counts.
    Error,
}

/// Collects outcomes for a report.
#[derive(Debug, Default)]
pub struct Tally {
    classes: BTreeMap<String, ClassCount>,
    micros: Vec<u64>,
}

impl Tally {
    pub fn record(&mut self, class: &str, outcome: Outcome) {
        if !self.classes.contains_key(class) {
            self.classes.insert(class.to_owned(), ClassCount::default());
        }
        let Some(count) = self.classes.get_mut(class) else {
            return;
        };
        count.sent = count.sent.saturating_add(1);
        let time = match outcome {
            Outcome::Passed(time) => time,
            Outcome::Blocked(time) => {
                count.blocked = count.blocked.saturating_add(1);
                time
            }
            Outcome::Rejected => {
                count.rejected = count.rejected.saturating_add(1);
                return;
            }
            Outcome::Error => {
                count.errors = count.errors.saturating_add(1);
                return;
            }
        };
        self.micros
            .push(u64::try_from(time.as_micros()).unwrap_or(u64::MAX));
    }

    /// `all_sent` tells whether the run reached the end of the cases.
    pub fn finish(mut self, all_sent: bool) -> Report {
        self.micros.sort_unstable();
        let answered = !self.classes.is_empty() && self.classes.values().all(|c| c.errors == 0);
        Report {
            complete: all_sent && answered,
            p50_us: percentile(&self.micros, 50),
            p99_us: percentile(&self.micros, 99),
            classes: self.classes,
        }
    }
}

/// The smallest value that at least `percent` of all values do not exceed.
fn percentile(sorted: &[u64], percent: usize) -> u64 {
    let rank = sorted.len().saturating_mul(percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}
