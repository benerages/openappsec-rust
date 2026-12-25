//! Which words of a finding count, and what they add up to.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oas_decode::{Budget, LimitKind, Location, SampleType, TypeSet};
use regex::bytes::Regex;
use serde_json::Value;

use crate::score::{member, pairs, texts, wrong_form};
use crate::signatures::single;
use crate::{Findings, LoadError, Pool, ScoreModel};

type Words = HashSet<Vec<u8>>;

/// The word lists of the model.
pub struct KeywordLists {
    /// Harmless words by the name of a learned type.
    of_types: HashMap<String, Words>,
    /// Harmless words by the name of a parameter.
    of_parameters: HashMap<Vec<u8>, Words>,
    always: Words,
    /// Matches a whole word that is usual in WBXML.
    wbxml: Regex,
}

impl KeywordLists {
    /// Gets all of `waap.data`, because `waap_kw_type_map` belongs to it too.
    pub fn from_json(data: &Value) -> Result<Self, LoadError> {
        let place = "waap.data";
        let map_name = "waap_kw_type_map";
        let types = pairs(member(data, place, map_name)?, map_name, "keywordsTypeMap")?;
        let mut of_types = HashMap::new();
        for (name, words) in types {
            let words = texts(words, "keywordsTypeMap")?;
            of_types.entry(name.to_owned()).or_insert(words);
        }

        let signatures = member(data, place, "waap_signatures")?;
        let entry = |name| member(signatures, "waap_signatures", name);
        let name = "filter_parameters";
        let parameters = entry(name)?.as_object().ok_or_else(|| wrong_form(name))?;
        let of_parameters = parameters
            .iter()
            .map(|(parameter, words)| Ok((parameter.as_bytes().to_vec(), texts(words, name)?)))
            .collect::<Result<_, _>>()?;
        let name = "remove_keywords_always";
        let always = texts(entry(name)?, name)?;
        let name = "wbxml_data_kw_filter";
        let pattern = entry(name)?.as_str().ok_or_else(|| wrong_form(name))?;
        Ok(Self {
            of_types,
            of_parameters,
            always,
            wbxml: single(name, pattern)?,
        })
    }
}

/// Read only. Lookups and nothing else; the rules that use them are in `score_field`.
pub trait Learned {
    /// `key` comes from `filter_key`.
    fn types(&self, key: &[u8]) -> TypeSet;
    /// `key` is a parameter key or the name of a type.
    fn is_confident(&self, key: &[u8], keyword: &[u8]) -> bool;
}

pub struct NothingLearned;

impl Learned for NothingLearned {
    fn types(&self, _key: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_confident(&self, _key: &[u8], _keyword: &[u8]) -> bool {
        false
    }
}

/// The findings in one value and what the score depends on besides them.
#[derive(Clone, Copy, Debug)]
pub struct Hit<'a> {
    pub location: Location,
    pub name: &'a [u8],
    pub filter_key: &'a [u8],
    pub findings: &'a Findings,
    /// Words that an exception takes out.
    pub ignored: &'a BTreeSet<Vec<u8>>,
    pub types: TypeSet,
    pub wbxml: bool,
    pub any_score: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldScore {
    pub score: f64,
    pub score_unfiltered: f64,
    pub keywords: Vec<Vec<u8>>,
    /// The words that the score was computed from.
    pub scored: Vec<Vec<u8>>,
    /// The words that were taken out.
    pub filtered: Vec<Vec<u8>>,
    pub parts: Vec<f64>,
    pub pairs: Vec<Vec<u8>>,
}

/// An error means that there is no score, and not that the value has none.
pub fn score_field(
    model: &ScoreModel,
    learned: &dyn Learned,
    lists: &KeywordLists,
    hit: &Hit<'_>,
    budget: &mut Budget,
) -> Result<FieldScore, LimitKind> {
    let of_parameter = lists.of_parameters.get(hit.name);
    // Free text can have any word. HTML has a table of its own.
    let is_free_text = has_free_text(hit.types) && !is_html(hit);
    let mut keywords = Vec::new();
    let mut unfiltered = Vec::new();
    let mut filtered = Vec::new();
    for keyword in all_keywords(hit.findings) {
        let is_removed = !hit.any_score && lists.always.contains(keyword);
        let is_wbxml = hit.wbxml && lists.wbxml.is_match(keyword);
        if !is_removed && !is_wbxml {
            unfiltered.push(keyword);
        }
        if is_free_text || is_harmless(keyword, learned, lists, hit) {
            filtered.push(keyword.to_vec());
        } else if is_removed || of_parameter.is_some_and(|words| words.contains(keyword)) {
            // It goes away and is not listed.
        } else if is_wbxml {
            filtered.push(keyword.to_vec());
        } else {
            keywords.push(keyword);
        }
    }

    let pool = if hit.location == Location::Header {
        Pool::Headers
    } else {
        Pool::Base
    };
    let scored = scored_list(&keywords, budget)?;
    let result = model.score(pool, &scored);
    // `keywords` has nothing that `unfiltered` does not have.
    let score_unfiltered = if keywords.len() == unfiltered.len() {
        result.score
    } else {
        model.score(pool, &scored_list(&unfiltered, budget)?).score
    };
    Ok(FieldScore {
        score: result.score,
        score_unfiltered,
        keywords: keywords.into_iter().map(<[u8]>::to_vec).collect(),
        scored,
        filtered,
        parts: result.parts,
        pairs: result.pairs,
    })
}

/// The keywords, and the name of each pattern that has no keyword among its texts.
fn all_keywords(findings: &Findings) -> BTreeSet<&[u8]> {
    let keywords: BTreeSet<&[u8]> = findings.keywords.iter().map(Vec::as_slice).collect();
    let mut all = keywords.clone();
    for (name, texts) in &findings.patterns {
        if !texts.iter().any(|text| keywords.contains(text.as_slice())) {
            all.insert(name.as_bytes());
        }
    }
    all
}

fn has_free_text(types: TypeSet) -> bool {
    types
        .iter()
        .any(|kind| kind.name().starts_with("free_text"))
}

fn is_html(hit: &Hit<'_>) -> bool {
    let name = hit.filter_key.strip_suffix(b".html");
    hit.types.contains(SampleType::HtmlInput) || name.is_some_and(|name| !name.is_empty())
}

/// Whether the keyword was learned for the parameter or one of its types, or an exception has it.
fn is_harmless(keyword: &[u8], learned: &dyn Learned, lists: &KeywordLists, hit: &Hit<'_>) -> bool {
    let trimmed = trim(keyword);
    let is_confident = |key: &[u8]| {
        learned.is_confident(key, keyword)
            || (trimmed.len() < keyword.len() && learned.is_confident(key, trimmed))
    };
    let is_of_type = |kind: SampleType| {
        let words = lists.of_types.get(kind.name());
        words.is_some_and(|words| words.contains(keyword)) || is_confident(kind.name().as_bytes())
    };
    hit.ignored.contains(keyword)
        || is_confident(hit.filter_key)
        || hit.types.iter().any(is_of_type)
}

/// The keywords without white space, sorted and without those that are part of others.
fn scored_list(keywords: &[&[u8]], budget: &mut Budget) -> Result<Vec<Vec<u8>>, LimitKind> {
    let without_space = |keyword: &&[u8]| -> Vec<u8> {
        let bytes = keyword.iter().copied();
        bytes.filter(|byte| !is_space(*byte)).collect()
    };
    let entries: Vec<Vec<u8>> = keywords.iter().map(without_space).collect();
    let joined = entries.join(&b' ');
    // First the whole sum: what goes over the limit is not begun.
    for _ in &entries {
        budget.work(joined.len())?;
    }
    let joined = one_char_each(&joined);
    let mut times = BTreeMap::<Vec<u8>, usize>::new();
    for entry in entries {
        let times = times.entry(entry).or_default();
        *times = times.saturating_add(1);
    }
    times.retain(|entry, times| {
        // The search of the standard library takes linear time for every text.
        *times > 1 || joined.matches(&one_char_each(entry)).nth(1).is_none()
    });
    Ok(times.into_keys().collect())
}

/// Each byte as the character with its number, so that a search for a text finds the same as one
/// for bytes.
fn one_char_each(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn trim(keyword: &[u8]) -> &[u8] {
    let is_other = |byte: &u8| !is_space(*byte);
    let start = keyword.iter().position(is_other).unwrap_or(keyword.len());
    let end = keyword.iter().rposition(is_other).unwrap_or(keyword.len());
    keyword.get(start..=end).unwrap_or_default()
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}
