//! The score of a list of keywords. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)]

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_engine::{ModelScore, Pool, ScoreModel};
use oas_eval::golden::read_lines;
use serde_json::Value;

const SPECIAL: u64 = 3;

struct Line {
    id: Value,
    pool: String,
    keywords: Vec<Vec<u8>>,
    cpp: ModelScore,
}

impl Line {
    fn has_nul(&self) -> bool {
        self.keywords.iter().any(|keyword| keyword.contains(&0))
    }

    fn score(&self, model: &ScoreModel) -> ModelScore {
        let pool = match self.pool.as_str() {
            "base_scores" => Pool::Base,
            "headers_scores" => Pool::Headers,
            other => panic!("{other}"),
        };
        model.score(pool, &self.keywords)
    }
}

fn texts(list: &Value) -> Vec<Vec<u8>> {
    let list = list.as_array().unwrap().iter();
    list.map(|text| STANDARD.decode(text.as_str().unwrap()).unwrap())
        .collect()
}

fn lines() -> Vec<Line> {
    let cases: Vec<Value> = read_lines("score.cases");
    let answers: Vec<Value> = read_lines("score.oracle");
    assert_eq!(cases.len(), 2050);
    assert_eq!(answers.len(), 2050);
    let lines = cases.iter().zip(&answers).map(|(case, answer)| {
        assert_eq!(case["id"], answer["id"]);
        let result = &answer["result"];
        let parts = result["parts"].as_array().unwrap().iter();
        Line {
            id: case["id"].clone(),
            pool: case["pool"].as_str().unwrap().to_owned(),
            keywords: texts(&case["keywords"]),
            cpp: ModelScore {
                score: result["score"].as_f64().unwrap(),
                parts: parts.map(|part| part.as_f64().unwrap()).collect(),
                pairs: texts(&result["pairs"]),
            },
        }
    });
    let lines: Vec<_> = lines.collect();
    let of_base = lines.iter().filter(|line| line.pool == "base_scores");
    assert_eq!(of_base.count(), 1640);
    lines
}

fn data() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    serde_json::from_reader(GzDecoder::new(File::open(path).unwrap())).unwrap()
}

/// The entries of the only pool of the model.
fn entries(data: &mut Value) -> &mut Vec<Value> {
    let entries = data["waap_scores"]["keyword_data"].as_array_mut();
    entries.unwrap()
}

fn before_nul(key: &str) -> &str {
    key.split('\0').next().unwrap()
}

fn is_close(one: f64, other: f64) -> bool {
    (one - other).abs() <= 1e-9 * one.abs().max(other.abs())
}

fn is_same(one: &ModelScore, other: &ModelScore) -> bool {
    let mut parts = one.parts.iter().zip(&other.parts);
    one.pairs == other.pairs
        && one.parts.len() == other.parts.len()
        && parts.all(|(one, other)| is_close(*one, *other))
        && is_close(one.score, other.score)
}

/// What the text says, for a pool that is not linear and has no links.
struct Simple {
    /// The first entry of each key.
    whole: HashMap<Vec<u8>, f64>,
    /// The first entry of each key without the NUL and what follows.
    cut: HashMap<Vec<u8>, f64>,
}

impl Simple {
    fn new(data: &mut Value) -> Self {
        assert!(data["waap_scores"].get("version").is_none());
        assert!(
            data["waap_scores"]["keyword_stats"]
                .get("intercept")
                .is_none()
        );
        let (mut whole, mut cut) = (HashMap::new(), HashMap::new());
        for entry in entries(data) {
            let (key, value) = (entry["key"].as_str().unwrap(), &entry["value"]);
            assert!(value.get("special_links").is_none());
            assert_ne!(value["type"], SPECIAL);
            // No key has a "+". An escape of two digits is in none of them.
            assert!(!key.contains('+'));
            let score = value["score"].as_f64().unwrap();
            whole.entry(key.into()).or_insert(score);
            cut.entry(before_nul(key).into()).or_insert(score);
        }
        Self { whole, cut }
    }

    fn get(&self, key: &[u8]) -> Option<f64> {
        self.whole.get(key).or_else(|| self.cut.get(key)).copied()
    }

    fn score(&self, line: &Line) -> ModelScore {
        let of_word = |word: &Vec<u8>| self.get(word).unwrap_or(2.0);
        let mut parts: Vec<f64> = line.keywords.iter().map(of_word).collect();
        let mut pairs = Vec::new();
        for two in line.keywords.windows(2) {
            let default = match line.pool.as_str() {
                "base_scores" => f64::min(1.0, (of_word(&two[0]) + of_word(&two[1])) / 2.0),
                _ => 1.0,
            };
            let pair = two.join(&b' ');
            parts.push(self.get(&pair).unwrap_or(default));
            pairs.push(pair);
        }
        // 10 minus the result is a product of one factor for each part.
        let rest: f64 = parts.iter().map(|part| 30.0 / (part + 30.0)).product();
        ModelScore {
            score: 10.0 - 9.0 * rest,
            parts,
            pairs,
        }
    }
}

#[test]
fn with_cut_keys_all_lists_are_equal() {
    let mut data = data();
    let mut seen = HashSet::new();
    let mut with_nul = 0;
    entries(&mut data).retain_mut(|entry| {
        let key = entry["key"].as_str().unwrap();
        with_nul += usize::from(key.contains('\0'));
        let cut = before_nul(key).to_owned();
        entry["key"] = cut.clone().into();
        seen.insert(cut)
    });
    assert_eq!(with_nul, 29);
    let model = ScoreModel::from_json(&data).unwrap();
    for line in lines() {
        let ours = line.score(&model);
        assert!(
            is_same(&ours, &line.cpp),
            "{}: {ours:?}, C++ has {:?}",
            line.id,
            line.cpp
        );
    }
}

#[test]
fn only_a_keyword_with_a_nul_byte_makes_a_difference() {
    let listed = include_str!("../../../docs/differences/score.md");
    assert!(listed.lines().any(|line| line == "## score-key-nul"));

    let mut data = data();
    let model = ScoreModel::from_json(&data).unwrap();
    let simple = Simple::new(&mut data);
    let (mut equal, mut higher) = (0, 0);
    for line in lines() {
        let (ours, cpp) = (line.score(&model), &line.cpp);
        let context = format!("{}: {ours:?}, C++ has {cpp:?}", line.id);
        assert!(is_same(&ours, &simple.score(&line)), "{context}");
        if !line.has_nul() {
            assert!(is_same(&ours, cpp), "{context}");
            equal += 1;
            continue;
        }
        assert_eq!(ours.pairs, cpp.pairs, "{context}");
        assert_eq!(ours.parts.len(), cpp.parts.len(), "{context}");
        let parts = ours.parts.iter().zip(&cpp.parts);
        let numbers = || parts.clone().chain([(&ours.score, &cpp.score)]);
        assert!(
            numbers().all(|(ours, cpp)| ours >= cpp || is_close(*ours, *cpp)),
            "{context}"
        );
        assert!(
            numbers().any(|(ours, cpp)| ours > cpp && !is_close(*ours, *cpp)),
            "{context}"
        );
        higher += 1;
    }
    assert_eq!((equal, higher), (2002, 48));
}
