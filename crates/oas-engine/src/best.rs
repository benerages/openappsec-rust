//! Keeps the best finding.

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::Location;

use crate::{FieldScore, Finding, Findings, Signatures};

/// A finding with a lower score is none, unless every score counts.
const MIN_SCORE: f64 = 1.4_f32 as f64;
const GENERAL: &str = "General";

/// Whether a result becomes the best finding. Of two equal scores the first stays.
pub(crate) fn is_better(score: f64, best: Option<&Finding>, any_score: bool) -> bool {
    (any_score || score >= MIN_SCORE) && best.is_none_or(|best| score > best.score.score)
}

/// Adds what is not there yet.
pub(crate) fn unite<T: PartialEq>(list: &mut Vec<T>, more: Vec<T>) {
    for item in more {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}

pub(crate) fn unite_patterns(
    patterns: &mut BTreeMap<String, Vec<Vec<u8>>>,
    more: BTreeMap<String, Vec<Vec<u8>>>,
) {
    for (name, texts) in more {
        unite(patterns.entry(name).or_default(), texts);
    }
}

/// A finding of a scan. `text` is the text of the finding.
pub(crate) fn finding(
    location: Location,
    name: &[u8],
    text: Vec<u8>,
    findings: &Findings,
    score: FieldScore,
    signatures: &Signatures,
) -> Finding {
    let types = findings.patterns.keys();
    let types = types.flat_map(|name| signatures.attack_types(name));
    let mut attack_types: BTreeSet<String> = types.cloned().collect();
    drop_general(&mut attack_types);
    Finding {
        location,
        name: name.to_vec(),
        text,
        score,
        patterns: findings.patterns.clone(),
        attack_types,
    }
}

/// `General` says nothing beside another type.
fn drop_general(types: &mut BTreeSet<String>) {
    if types.len() > 1 {
        types.remove(GENERAL);
    }
}

/// A finding that does not come from a scan.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fixed {
    XmlEntity,
    UrlInsteadOfFile,
    UnsignedToken,
}

impl Fixed {
    pub(crate) fn finding(self, location: Location, name: &[u8], text: Vec<u8>) -> Finding {
        let (score, keyword, attack_type) = match self {
            Self::XmlEntity => (10.0, "xml_entity", "XML External Entity"),
            Self::UrlInsteadOfFile => (10.0, "url_instead_of_file", "URL instead of file"),
            Self::UnsignedToken => (9.0, "alg:none", "JWT"),
        };
        Finding {
            location,
            name: name.to_vec(),
            text,
            score: FieldScore {
                score,
                score_unfiltered: score,
                keywords: vec![keyword.into()],
                scored: Vec::new(),
                filtered: Vec::new(),
                // Only a token has a part.
                parts: match self {
                    Self::UnsignedToken => vec![score],
                    Self::XmlEntity | Self::UrlInsteadOfFile => Vec::new(),
                },
                pairs: Vec::new(),
            },
            patterns: BTreeMap::new(),
            attack_types: BTreeSet::from([attack_type.to_owned()]),
        }
    }
}

/// Merges `new` into the best finding, which keeps its score. Without one, `new` is the best.
pub(crate) fn merge(best: &mut Option<Finding>, new: Finding) {
    let Some(old) = best else {
        *best = Some(new);
        return;
    };
    let after = if old.text.is_empty() {
        &new.text
    } else {
        &old.text
    };
    old.text = [&*new.text, after].join(&b'?');
    old.location = new.location;
    old.name = new.name;
    unite(&mut old.score.keywords, new.score.keywords);
    unite(&mut old.score.parts, new.score.parts);
    unite_patterns(&mut old.patterns, new.patterns);
    old.attack_types.extend(new.attack_types);
    drop_general(&mut old.attack_types);
}
