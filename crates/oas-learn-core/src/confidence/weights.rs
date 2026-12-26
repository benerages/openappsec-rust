//! What the decisions and the detection of scanners mean for the sources and keys of a window.

use super::push;
use crate::{Budget, Decided, Decisions, LimitKind, Params, Suspects, TextId, Texts, equal_fold};

/// The titles of all benign decisions with this type.
fn benign<'a>(decisions: &'a Decisions, kind: &'static str) -> impl Iterator<Item = &'a str> {
    let decisions = decisions.0.iter();
    decisions
        .filter(move |one| one.decided == Decided::Benign && equal_fold(&one.event_type, kind))
        .map(|one| one.title.as_str())
}

/// The benign parameters, sorted.
pub(super) struct Titles<'a>(Vec<&'a str>);

impl<'a> Titles<'a> {
    pub fn new(decisions: &'a Decisions, budget: &mut Budget) -> Result<Self, LimitKind> {
        let mut titles = Vec::new();
        for title in benign(decisions, "parameterName") {
            push(&mut titles, title, budget)?;
        }
        titles.sort_unstable();
        Ok(Self(titles))
    }

    /// Whether a key is benign. Its title is the part after the first `#`, or the whole key without one.
    pub fn has_key(&self, key: &str) -> bool {
        let title = key.split_once('#').map_or(key, |(_, title)| title);
        self.0.binary_search(&title).is_ok()
    }
}

/// How much each source counts. The lists are sorted and have only sources of the window.
pub(super) struct Weights {
    benign: Vec<TextId>,
    /// Without the benign ones.
    scanners: Vec<TextId>,
    /// What a benign source counts more than another one.
    more: u64,
}

impl Weights {
    pub fn new(
        texts: &Texts,
        decisions: &Decisions,
        scanners: Option<&Suspects>,
        params: &Params,
        budget: &mut Budget,
    ) -> Result<Self, LimitKind> {
        let mut weights = Self {
            benign: Vec::new(),
            scanners: Vec::new(),
            more: u64::from(params.min_sources).saturating_sub(1),
        };
        for source in benign(decisions, "source") {
            if let Some(id) = texts.find(source) {
                push(&mut weights.benign, id, budget)?;
            }
        }
        weights.benign.sort_unstable();
        for source in scanners.into_iter().flat_map(|suspects| &suspects.0) {
            if let Some(id) = texts.find(source)
                && !contains(&weights.benign, id)
            {
                push(&mut weights.scanners, id, budget)?;
            }
        }
        weights.scanners.sort_unstable();
        Ok(weights)
    }

    /// The count of a set of sources.
    pub fn count(&self, sources: &[TextId]) -> u64 {
        let benign = |sources: &[TextId]| {
            let found = sources.iter().filter(|id| contains(&self.benign, **id));
            u64::try_from(found.count()).unwrap_or(u64::MAX)
        };
        let all = u64::try_from(sources.len()).unwrap_or(u64::MAX);
        if self.benign.is_empty() {
            return all;
        }
        all.saturating_add(benign(sources).saturating_mul(self.more))
    }

    /// Removes the scanners from a set of sources. Says whether there was one.
    pub fn leave_out(&self, sources: &mut Vec<TextId>) -> bool {
        if self.scanners.is_empty() {
            return false;
        }
        let before = sources.len();
        sources.retain(|id| !contains(&self.scanners, *id));
        sources.len() < before
    }
}

fn contains(sorted: &[TextId], id: TextId) -> bool {
    sorted.binary_search(&id).is_ok()
}
