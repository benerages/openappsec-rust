//! The points for a list of words.

use std::collections::{HashMap, HashSet};

use oas_decode::detect::unquote;
use serde_json::Value;

use crate::LoadError;

const BASE: &str = "base_scores";
const HEADERS: &str = "headers_scores";

const DEFAULT_KEYWORD_SCORE: f64 = 2.0;
const DEFAULT_KEYWORD_COEF: f32 = 0.3;
/// The most that an unknown pair gets.
const DEFAULT_COMBI_SCORE: f64 = 1.0;
const DEFAULT_COMBI_COEF: f32 = 0.8;

/// The points of a model. Immutable.
pub struct ScoreModel {
    base: Points,
    /// All other pools by name.
    others: HashMap<String, Points>,
}

/// The part of the model that applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool<'a> {
    Base,
    Headers,
    Named(&'a str),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelScore {
    pub score: f64,
    /// The points of each word and pair.
    pub parts: Vec<f64>,
    pub pairs: Vec<Vec<u8>>,
}

/// One pool.
struct Points {
    entries: HashMap<Vec<u8>, Entry>,
    linear: Option<Linear>,
}

#[derive(Clone)]
struct Entry {
    /// `new_score` in a linear pool.
    score: f64,
    coef: f64,
    /// The default counts for such a pair, and not its entry.
    is_special: bool,
    links: Vec<Vec<u8>>,
}

struct Linear {
    intercept: f64,
    log_nnz_coef: f64,
}

impl ScoreModel {
    /// Gets all of `waap.data`.
    pub fn from_json(data: &Value) -> Result<Self, LoadError> {
        let name = "waap_scores";
        let scores = member(data, "waap.data", name)?;
        let version = match member(scores, name, "version") {
            Err(LoadError::Missing(_)) => Some(0),
            version => version?.as_u64(),
        };
        match version {
            Some(0) => Ok(Self {
                base: Points::from_json(scores, name, true)?,
                others: HashMap::new(),
            }),
            Some(1) => {
                let mut pools = HashMap::new();
                for (key, value) in pairs(scores, name, "scorePools")? {
                    let points = Points::from_json(value, "scorePools", false)?;
                    pools.entry(key.to_owned()).or_insert(points);
                }
                let base = pools.remove(BASE).ok_or(LoadError::Missing(BASE))?;
                Ok(Self {
                    base,
                    others: pools,
                })
            }
            _ => Err(LoadError::Json(format!("{name} has an unknown version"))),
        }
    }

    /// `sorted` is sorted by bytes.
    pub fn score(&self, pool: Pool<'_>, sorted: &[Vec<u8>]) -> ModelScore {
        let name = match pool {
            Pool::Base => BASE,
            Pool::Headers => HEADERS,
            Pool::Named(name) => name,
        };
        let is_base = name == BASE;
        let own = if is_base {
            Some(&self.base)
        } else {
            self.others.get(name)
        };
        // Without the pool the kind of a pair is not known, but its score is that of the base.
        let has_kinds = own.is_some();
        let points = own.unwrap_or(&self.base);

        let mut parts = Vec::new();
        let mut coefs = Vec::new();
        let mut add = |(score, coef)| {
            parts.push(score);
            coefs.push(coef);
        };
        let of_word = |word: &[u8]| {
            let unknown = (DEFAULT_KEYWORD_SCORE, f64::from(DEFAULT_KEYWORD_COEF));
            points.get(word).map_or(unknown, Entry::numbers)
        };
        for word in sorted {
            add(of_word(word));
        }

        let mut pairs: Vec<Vec<u8>> = Vec::new();
        // The names in `pairs`, up to date only where a word has links.
        let mut known = HashSet::new();
        let mut copied = 0;
        let mut rest = sorted;
        while let [word, tail @ ..] = rest {
            rest = tail;
            if let Some(next) = tail.first() {
                let pair = pair_name(word, next);
                let entry = points.get(&pair);
                add(match entry {
                    Some(entry) if !(has_kinds && entry.is_special) => entry.numbers(),
                    _ => {
                        let default = if is_base {
                            let half = (of_word(word).0 + of_word(next).0) / 2.0;
                            half.min(DEFAULT_COMBI_SCORE)
                        } else {
                            DEFAULT_COMBI_SCORE
                        };
                        (default, f64::from(DEFAULT_COMBI_COEF))
                    }
                });
                pairs.push(pair);
            }
            let links = points.get(word).map_or(&[][..], |entry| &entry.links);
            if links.is_empty() {
                continue;
            }
            known.extend(pairs.iter().skip(copied).cloned());
            let mut later = tail;
            for link in links {
                let before = later.partition_point(|word| word < link);
                later = later.get(before..).unwrap_or_default();
                let Some((_, after)) = later.split_first().filter(|(word, _)| *word == link) else {
                    continue;
                };
                later = after;
                let pair = pair_name(word, link);
                if known.insert(pair.clone()) {
                    let unknown = (0.0, f64::from(DEFAULT_COMBI_COEF));
                    add(points.get(&pair).map_or(unknown, Entry::numbers));
                    pairs.push(pair);
                }
            }
            copied = pairs.len();
        }
        let score = match &points.linear {
            Some(linear) => linear.score(&coefs),
            None => parts.iter().fold(1.0, |score, part| {
                10.0 - (10.0 - score) * 10.0 / (part / 3.0 + 10.0)
            }),
        };
        ModelScore {
            score,
            parts,
            pairs,
        }
    }
}

fn pair_name(one: &[u8], next: &[u8]) -> Vec<u8> {
    [one, next].join(&b' ')
}

impl Linear {
    fn score(&self, coefs: &[f64]) -> f64 {
        if coefs.is_empty() {
            return 10.0 / (1.0 + libm::exp(-self.intercept));
        }
        // An `f64` counts exactly as far as a list can get.
        let more = coefs.iter().fold(1.0, |count, _| count + 1.0);
        let start = self.intercept + self.log_nnz_coef * libm::log(more);
        let odds = coefs.iter().fold(start, |sum, coef| sum + coef);
        1.0 / (1.0 + libm::exp(-odds)) * 10.0
    }
}

impl Points {
    /// `decode` says whether the keys are percent encoded.
    fn from_json(pool: &Value, name: &str, decode: bool) -> Result<Self, LoadError> {
        let stats_name = "keyword_stats";
        let stats = member(pool, name, stats_name)?;
        for count in ["false_positives", "true_positives"] {
            required_number(stats, stats_name, count)?;
        }
        let intercept = number(stats, stats_name, "intercept")?;
        let log_nnz_coef = number(stats, stats_name, "log_nnz_coef")?;
        let linear = intercept
            .zip(log_nnz_coef)
            .map(|(intercept, log_nnz_coef)| Linear {
                intercept,
                log_nnz_coef,
            });

        let key_of = |key: &str| {
            let mut decoded = Vec::new();
            if decode {
                unquote(key.as_bytes(), true, &mut decoded);
            } else {
                decoded.extend_from_slice(key.as_bytes());
            }
            decoded
        };
        let mut entries = HashMap::new();
        let mut cut_keys = Vec::new();
        for (key, value) in pairs(pool, name, "keyword_data")? {
            let entry = Entry::from_json(key, value, linear.is_some())?;
            if let Some((before, _)) = key.split_once('\0') {
                cut_keys.push((key_of(before), entry.clone()));
            }
            entries.entry(key_of(key)).or_insert(entry);
        }
        // Only now all whole keys are known. They come first.
        for (key, entry) in cut_keys {
            entries.entry(key).or_insert(entry);
        }
        // The statistics of a pool without keywords do not count.
        let linear = linear.filter(|_| !entries.is_empty());
        Ok(Self { entries, linear })
    }

    fn get(&self, key: &[u8]) -> Option<&Entry> {
        self.entries.get(key)
    }
}

impl Entry {
    fn from_json(key: &str, value: &Value, is_linear: bool) -> Result<Self, LoadError> {
        let place = format!("the keyword {key:?}");
        for count in ["false_positives", "true_positives"] {
            required_number(value, &place, count)?;
        }
        let score = positive(required_number(value, &place, "score")?, &place, "score")?;
        let kind = member(value, &place, "type")?.as_u64();
        let kind = kind.filter(|kind| *kind <= 3);
        let kind = kind.ok_or_else(|| wrong_form(&format!("type of {place}")))?;
        let new_score = number(value, &place, "new_score")?
            .map(|score| positive(score, &place, "new_score"))
            .transpose()?;
        let coef = number(value, &place, "coef")?;
        let (new_score, coef) = new_score.zip(coef).unwrap_or_default();
        let links = match member(value, &place, "special_links") {
            Err(LoadError::Missing(_)) => Vec::new(),
            links => texts(links?, "special_links")?,
        };
        Ok(Self {
            score: if is_linear { new_score } else { score },
            coef,
            is_special: kind == 3,
            links,
        })
    }

    /// Score and coefficient.
    fn numbers(&self) -> (f64, f64) {
        (self.score, self.coef)
    }
}

pub(crate) fn wrong_form(name: &str) -> LoadError {
    LoadError::Json(format!("{name} has another form"))
}

/// An entry of an object. `place` names the object.
pub(crate) fn member<'m>(
    object: &'m Value,
    place: &str,
    name: &'static str,
) -> Result<&'m Value, LoadError> {
    let object = object.as_object().ok_or_else(|| wrong_form(place))?;
    object.get(name).ok_or(LoadError::Missing(name))
}

/// A map in the form of a list of objects with `key` and `value`.
pub(crate) fn pairs<'m>(
    object: &'m Value,
    place: &str,
    name: &'static str,
) -> Result<Vec<(&'m str, &'m Value)>, LoadError> {
    let list = member(object, place, name)?.as_array();
    let pairs = list.ok_or_else(|| wrong_form(name))?.iter().map(|pair| {
        let key = member(pair, name, "key")?.as_str();
        let key = key.ok_or_else(|| wrong_form(&format!("a key of {name}")))?;
        Ok((key, member(pair, name, "value")?))
    });
    pairs.collect()
}

/// A list of texts, as any collection.
pub(crate) fn texts<C: FromIterator<Vec<u8>>>(list: &Value, name: &str) -> Result<C, LoadError> {
    let bytes = |text: &Value| Some(text.as_str()?.as_bytes().to_vec());
    let texts = list
        .as_array()
        .and_then(|list| list.iter().map(bytes).collect());
    texts.ok_or_else(|| wrong_form(name))
}

fn bad_number(place: &str, name: &str) -> LoadError {
    LoadError::Number {
        field: format!("{name} of {place}"),
    }
}

fn required_number(object: &Value, place: &str, name: &'static str) -> Result<f64, LoadError> {
    let number = member(object, place, name)?.as_f64();
    let number = number.filter(|number| number.is_finite());
    number.ok_or_else(|| bad_number(place, name))
}

/// `None` if it is missing.
fn number(object: &Value, place: &str, name: &'static str) -> Result<Option<f64>, LoadError> {
    match required_number(object, place, name) {
        Err(LoadError::Missing(_)) => Ok(None),
        number => number.map(Some),
    }
}

fn positive(score: f64, place: &str, name: &str) -> Result<f64, LoadError> {
    if score >= 0.0 {
        Ok(score)
    } else {
        Err(bad_number(place, name))
    }
}
