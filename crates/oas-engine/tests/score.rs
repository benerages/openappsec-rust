//! The points for a list of words, and how they are loaded.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)]
// The numbers are those of docs/behaviour/score.md.
#![allow(clippy::excessive_precision)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_engine::{KeywordLists, LoadError, Model, ModelScore, Pool, ScoreModel};
use serde_json::{Value, json};

static TEXT: LazyLock<String> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut text = String::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_string(&mut text).unwrap();
    text
});

static MODEL: LazyLock<ScoreModel> =
    LazyLock::new(|| ScoreModel::from_json(&serde_json::from_str(&TEXT).unwrap()).unwrap());

fn words(words: &[&str]) -> Vec<Vec<u8>> {
    words.iter().map(|word| word.as_bytes().to_vec()).collect()
}

fn is_close(one: f64, other: f64) -> bool {
    (one - other).abs() <= 1e-9 * one.abs().max(other.abs())
}

#[track_caller]
fn check(found: &ModelScore, parts: &[f64], score: f64) {
    assert_eq!(found.parts.len(), parts.len(), "{found:?}");
    let mut pairs = found.parts.iter().zip(parts);
    assert!(
        pairs.all(|(one, other)| is_close(*one, *other)),
        "{found:?}"
    );
    assert!(is_close(found.score, score), "{found:?}");
}

fn keyword(key: &str, score: f64, kind: u8) -> Value {
    let counts = json!({"false_positives": 1, "true_positives": 2, "score": score, "type": kind});
    json!({"key": key, "value": counts})
}

fn linear_keyword(key: &str, new_score: f64, coef: f64) -> Value {
    let mut entry = keyword(key, 9.0, 1);
    entry["value"]["new_score"] = json!(new_score);
    entry["value"]["coef"] = json!(coef);
    entry
}

fn pool(keywords: &[Value]) -> Value {
    json!({
        "keyword_data": keywords,
        "keyword_stats": {"false_positives": 1, "true_positives": 2},
    })
}

fn linear_pool(keywords: &[Value]) -> Value {
    let mut pool = pool(keywords);
    pool["keyword_stats"]["intercept"] = json!(-2.0);
    pool["keyword_stats"]["log_nnz_coef"] = json!(0.1);
    pool
}

fn pools(pools: &[(&str, Value)]) -> Value {
    let pools = pools
        .iter()
        .map(|(name, pool)| json!({"key": name, "value": pool}));
    json!({"version": 1, "scorePools": pools.collect::<Vec<_>>()})
}

fn load(scores: &Value) -> Result<ScoreModel, LoadError> {
    ScoreModel::from_json(&json!({"waap_scores": scores}))
}

#[test]
fn the_rows_of_the_table() {
    let rows: [(&[&str], &[f64], f64); 7] = [
        (&[], &[], 1.0),
        (&["nosuch"], &[2.0], 1.5625),
        (
            &["probing", "repetition"],
            &[1.0; 3],
            1.843_174_112_987_146_2,
        ),
        (
            &["select", "union"],
            &[1.0, 10.0, 10.0],
            5.100_806_451_612_903_9,
        ),
        (
            &["../", "/etc/passwd"],
            &[10.0, 10.0, 6.878_301_856_094_059_2],
            5.881_724_690_235_350_8,
        ),
        (
            &["/etc/passwd", "select"],
            &[10.0, 1.0, 1.0],
            3.678_459_937_565_036_4,
        ),
        (
            &["nosuch1", "nosuch2", "nosuch3"],
            &[2.0, 2.0, 2.0, 1.0, 1.0],
            3.054_948_661_875_650_7,
        ),
    ];
    for (list, parts, score) in rows {
        check(&MODEL.score(Pool::Base, &words(list)), parts, score);
        check(
            &MODEL.score(Pool::Named("base_scores"), &words(list)),
            parts,
            score,
        );
    }
}

#[test]
fn a_key_with_a_nul_byte_counts_as_a_whole() {
    let rows: [(&[&str], &[f64], f64); 5] = [
        (&[""], &[10.0], 3.25),
        (&["\0"], &[10.0], 3.25),
        (
            &["\0", "/etc/passwd"],
            &[10.0, 10.0, 8.558_177_360_815_987],
            6.061_146_807_360_763,
        ),
        (&["\0\0"], &[4.344_798_280_141_932], 2.138_547_508_776_219_4),
        (
            &["\u{1}\0\0", "repetition"],
            &[3.866_617_123_549_112_5, 1.0, 3.801_751_342_513_644],
            3.152_476_060_545_738_3,
        ),
    ];
    for (list, parts, score) in rows {
        check(&MODEL.score(Pool::Base, &words(list)), parts, score);
    }
}

#[test]
fn a_cut_key_gets_the_first_entry_unless_it_has_one() {
    let entries = [
        keyword("a\0x", 3.0, 1),
        keyword("a\0y", 4.0, 1),
        keyword("b\0", 5.0, 1),
        keyword("b", 6.0, 1),
        keyword("b", 7.0, 1),
    ];
    let model = load(&pool(&entries)).unwrap();
    let of = |word: &str| model.score(Pool::Base, &words(&[word])).parts;
    let found = ["a", "a\0x", "a\0y", "b", "b\0", "a\0"].map(of);
    assert_eq!(found, [3.0, 3.0, 4.0, 6.0, 5.0, 2.0].map(|part| vec![part]));
}

#[test]
fn keys_of_version_0_are_decoded_and_those_of_version_1_are_not() {
    let entries = [keyword("a%2bb+c", 5.0, 1)];
    for version in [None, Some(0)] {
        let mut scores = pool(&entries);
        if let Some(version) = version {
            scores["version"] = json!(version);
        }
        let model = load(&scores).unwrap();
        assert_eq!(model.score(Pool::Base, &words(&["a+b c"])).parts, [5.0]);
        assert_eq!(model.score(Pool::Base, &words(&["a%2bb+c"])).parts, [2.0]);
    }
    let model = load(&pools(&[("base_scores", pool(&entries))])).unwrap();
    assert_eq!(model.score(Pool::Base, &words(&["a%2bb+c"])).parts, [5.0]);
}

#[test]
fn a_linear_model() {
    // The parts are from `new_score`, the result is only from the coefficients.
    let entries = [
        linear_keyword("a", 4.0, 0.5),
        linear_keyword("a b", 3.0, -0.25),
    ];
    let model = load(&linear_pool(&entries)).unwrap();
    // The coefficients of "a", of the unknown "b" and of the pair: 0.5, 0.3, -0.25.
    let found = model.score(Pool::Base, &words(&["a", "b"]));
    check(&found, &[4.0, 2.0, 3.0], 2.122_575_915_580_064_5);
    let nothing = model.score(Pool::Base, &[]);
    check(&nothing, &[], 1.192_029_220_221_175_5);

    // One of the two numbers is not enough.
    for name in ["intercept", "log_nnz_coef"] {
        let mut scores = linear_pool(&entries);
        scores["keyword_stats"]
            .as_object_mut()
            .unwrap()
            .remove(name);
        let model = load(&scores).unwrap();
        assert_eq!(
            model.score(Pool::Base, &words(&["a"])).parts,
            [9.0],
            "{name}"
        );
        check(&model.score(Pool::Base, &[]), &[], 1.0);
    }
}

#[test]
fn a_pool_without_keywords_is_not_linear() {
    let scores = pools(&[
        ("base_scores", pool(&[keyword("a", 1.0, 1)])),
        ("headers_scores", linear_pool(&[])),
    ]);
    let model = load(&scores).unwrap();
    let list = words(&["nosuch"]);
    check(&model.score(Pool::Headers, &list), &[2.0], 1.5625);
    check(&model.score(Pool::Headers, &[]), &[], 1.0);
    // The same for the only pool of version 0.
    let model = load(&linear_pool(&[])).unwrap();
    check(&model.score(Pool::Base, &list), &[2.0], 1.5625);
}

#[test]
fn a_coefficient_alone_does_not_count() {
    for name in ["coef", "new_score"] {
        let mut entry = linear_keyword("a", 4.0, 0.5);
        entry["value"].as_object_mut().unwrap().remove(name);
        let model = load(&linear_pool(&[entry])).unwrap();
        let expected = 10.0 / (1.0 + (2.0 - 0.1 * 2.0_f64.ln()).exp());
        check(&model.score(Pool::Base, &words(&["a"])), &[0.0], expected);
    }
}

#[test]
fn links_follow_the_pair_of_their_keyword() {
    let mut first = keyword("a", 1.0, 1);
    // "b" is the neighbour. "0" comes before "a", "c" is no keyword. "e" does not come back.
    first["value"]["special_links"] = json!(["0", "b", "c", "d", "f", "e"]);
    let mut second = keyword("d", 4.0, 1);
    second["value"]["special_links"] = json!(["f", "f"]);
    let entries = [
        first,
        second,
        keyword("a b", 5.0, 3),
        keyword("a d", 6.0, 3),
        keyword("b d", 0.0, 2),
    ];
    let scores = pools(&[
        ("base_scores", pool(&entries)),
        ("other", pool(&entries)),
        ("empty", pool(&[])),
    ]);
    let model = load(&scores).unwrap();
    let list = words(&["a", "b", "d", "e", "f"]);
    let found = model.score(Pool::Base, &list);
    // "a b" is special, so the pair has the default, which is at most 1.
    let parts = [1.0, 2.0, 4.0, 2.0, 2.0, 1.0, 6.0, 0.0, 0.0, 1.0, 0.0, 1.0];
    assert_eq!(found.parts, parts);
    let pairs = ["a b", "a d", "a f", "b d", "d e", "d f", "e f"];
    assert_eq!(found.pairs, words(&pairs));
    assert_eq!(model.score(Pool::Named("other"), &list), found);

    // A pool that is there is used, also if it knows nothing.
    let found = model.score(Pool::Named("empty"), &list);
    assert_eq!(found.parts, [2.0, 2.0, 2.0, 2.0, 2.0, 1.0, 1.0, 1.0, 1.0]);
    // Without the pool the kind is unknown, so the pair has its entry.
    let found = model.score(Pool::Named("missing"), &list);
    assert_eq!(found.parts[5..8], [5.0, 6.0, 0.0]);
}

#[test]
fn a_link_in_a_linear_model() {
    let mut entry = linear_keyword("a", 1.0, 0.5);
    entry["value"]["special_links"] = json!(["c"]);
    let model = load(&pools(&[("base_scores", linear_pool(&[entry]))])).unwrap();
    let found = model.score(Pool::Base, &words(&["a", "b", "c"]));
    let known = f64::from(0.3_f32);
    let pair = f64::from(0.8_f32);
    let lo = -2.0 + 0.1 * 7.0_f64.ln() + 0.5 + known + known + pair + pair + pair;
    let expected = 1.0 / (1.0 + (-lo).exp()) * 10.0;
    check(&found, &[1.0, 2.0, 2.0, 1.0, 0.0, 1.0], expected);
    assert_eq!(found.pairs, words(&["a b", "a c", "b c"]));
}

#[test]
fn the_default_of_a_pair_is_half_the_sum_but_at_most_1() {
    let entries = [
        keyword("a", 0.25, 1),
        keyword("b", 0.5, 1),
        keyword("c", 5.0, 1),
    ];
    let model = load(&pool(&entries)).unwrap();
    let last = |list: &[&str], pool| *model.score(pool, &words(list)).parts.last().unwrap();
    assert!(is_close(last(&["a", "b"], Pool::Base), 0.375));
    assert!(is_close(last(&["b", "c"], Pool::Base), 1.0));
    assert!(is_close(last(&["a", "b"], Pool::Headers), 1.0));
}

#[test]
fn a_header_uses_the_base_pool_if_it_has_none() {
    let list = words(&["select", "union"]);
    let expected = MODEL.score(Pool::Base, &list);
    for pool in [Pool::Headers, Pool::Named("headers_scores")] {
        assert_eq!(MODEL.score(pool, &list), expected);
    }
    // The model has no such pair, and "0.1" and "0.2" would give 0.15 in the base pool.
    let entries = [keyword("a", 0.1, 1), keyword("b", 0.2, 1)];
    let model = load(&pool(&entries)).unwrap();
    let found = model.score(Pool::Headers, &words(&["a", "b"]));
    assert_eq!(found.parts, [0.1, 0.2, 1.0]);

    let headers = pool(&[keyword("a", 7.0, 1)]);
    let scores = pools(&[("base_scores", pool(&entries)), ("headers_scores", headers)]);
    let found = load(&scores).unwrap().score(Pool::Headers, &words(&["a"]));
    assert_eq!(found.parts, [7.0]);
}

#[test]
fn numbers_at_the_end_of_the_range_give_a_score() {
    let entries = [
        linear_keyword("a", 1.0, f64::MAX),
        linear_keyword("b", 1.0, f64::MAX),
    ];
    for (intercept, expected) in [(f64::MAX, 10.0), (-f64::MAX, 0.0)] {
        let mut scores = linear_pool(&entries);
        scores["keyword_stats"]["intercept"] = json!(intercept);
        scores["keyword_stats"]["log_nnz_coef"] = json!(intercept);
        let found = load(&scores)
            .unwrap()
            .score(Pool::Base, &words(&["a", "b"]));
        assert!(is_close(found.score, expected), "{found:?}");
    }
    let model = load(&pool(&[keyword("a", f64::MAX, 1)])).unwrap();
    let found = model.score(Pool::Base, &words(&["a", "a"]));
    assert!(is_close(found.score, 10.0), "{found:?}");
}

#[test]
fn the_model_of_testdata_loads_as_a_whole_or_not_at_all() {
    let model = Model::load(TEXT.as_bytes()).map_err(|error| error.to_string());
    let model = model.unwrap_or_else(|error| panic!("{error}"));
    let found = model.scores.score(Pool::Base, &words(&["select", "union"]));
    assert!(is_close(found.score, 5.100_806_451_612_903_9));

    let data: Value = serde_json::from_str(&TEXT).unwrap();
    for name in ["waap_scores", "waap_kw_type_map"] {
        let mut data = data.clone();
        data.as_object_mut().unwrap().remove(name);
        let error = Model::load(&serde_json::to_vec(&data).unwrap()).err();
        assert_eq!(error, Some(LoadError::Missing(name)));
    }
}

/// Removes an entry of an object.
fn without(value: &Value, path: &str, name: &str) -> Value {
    let mut value = value.clone();
    let object = value.pointer_mut(path).unwrap().as_object_mut().unwrap();
    object.remove(name).unwrap();
    value
}

#[test]
fn an_entry_that_is_missing_is_an_error_with_its_name() {
    let error = ScoreModel::from_json(&json!({})).err();
    assert_eq!(error, Some(LoadError::Missing("waap_scores")));
    let old = pool(&[keyword("a", 1.0, 1)]);
    let new = pools(&[("base_scores", old.clone())]);
    let missing = |scores: &Value, path: &str, name: &'static str| {
        let error = load(&without(scores, path, name)).err();
        assert_eq!(error, Some(LoadError::Missing(name)), "{path}");
    };
    for (scores, start) in [(&old, ""), (&new, "/scorePools/0/value")] {
        for name in ["keyword_data", "keyword_stats"] {
            missing(scores, start, name);
        }
        for name in ["key", "value"] {
            missing(scores, &format!("{start}/keyword_data/0"), name);
        }
        for name in ["false_positives", "true_positives", "score", "type"] {
            missing(scores, &format!("{start}/keyword_data/0/value"), name);
        }
        for name in ["false_positives", "true_positives"] {
            missing(scores, &format!("{start}/keyword_stats"), name);
        }
    }
    missing(&new, "", "scorePools");
    missing(&new, "/scorePools/0", "key");
    missing(&new, "/scorePools/0", "value");
    // All other pools fall back to this one.
    let error = load(&pools(&[("other", old)])).err();
    assert_eq!(error, Some(LoadError::Missing("base_scores")));
}

#[test]
fn another_form_or_version_is_an_error() {
    let mut entry = linear_keyword("a", 1.0, 0.5);
    entry["value"]["special_links"] = json!(["b"]);
    let scores = pools(&[("base_scores", linear_pool(&[entry]))]);
    assert!(load(&scores).is_ok());
    let base = "/scorePools/0/value";
    for path in [
        "",
        "/version",
        "/scorePools",
        "/scorePools/0",
        "/scorePools/0/key",
        base,
        &format!("{base}/keyword_data"),
        &format!("{base}/keyword_data/0"),
        &format!("{base}/keyword_data/0/key"),
        &format!("{base}/keyword_data/0/value"),
        &format!("{base}/keyword_data/0/value/type"),
        &format!("{base}/keyword_data/0/value/special_links"),
        &format!("{base}/keyword_data/0/value/special_links/0"),
        &format!("{base}/keyword_stats"),
    ] {
        for other in [json!(null), json!(true), json!(4), json!(1.5), json!(-1)] {
            let mut scores = scores.clone();
            *scores.pointer_mut(path).unwrap() = other.clone();
            let error = load(&scores).err();
            assert!(
                matches!(error, Some(LoadError::Json(_))),
                "{path} {other}: {error:?}"
            );
        }
    }
    let mut old = pool(&[]);
    for version in [json!(2), json!("0"), json!(null), json!(0.5)] {
        old["version"] = version.clone();
        assert!(matches!(load(&old), Err(LoadError::Json(_))), "{version}");
    }
}

#[test]
fn a_number_that_is_none_or_a_score_below_0_is_an_error() {
    let scores = linear_pool(&[linear_keyword("a", 1.0, 0.5)]);
    let entry = "/keyword_data/0/value";
    let field = |path: String, value: Value| {
        let mut scores = scores.clone();
        *scores.pointer_mut(&path).unwrap() = value.clone();
        let error = load(&scores).err();
        assert!(
            matches!(error, Some(LoadError::Number { .. })),
            "{path} {value}: {error:?}"
        );
    };
    for name in [
        "false_positives",
        "true_positives",
        "score",
        "new_score",
        "coef",
    ] {
        // `json!` makes null of a number that is not finite.
        for value in [json!(f64::NAN), json!(f64::INFINITY), json!("1")] {
            field(format!("{entry}/{name}"), value);
        }
    }
    for name in ["score", "new_score"] {
        field(format!("{entry}/{name}"), json!(-0.001));
    }
    for name in [
        "false_positives",
        "true_positives",
        "intercept",
        "log_nnz_coef",
    ] {
        field(format!("/keyword_stats/{name}"), json!(f64::NAN));
    }
    let mut entry = keyword("a", 1.0, 1);
    entry["value"]["coef"] = json!(null);
    assert!(matches!(
        load(&pool(&[entry])),
        Err(LoadError::Number { .. })
    ));
}

/// A generator with a fixed start.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(end).unwrap()).unwrap()
    }
}

/// The paths of all values.
fn paths(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![(String::new(), value)];
    while let Some((path, value)) = open.pop() {
        match value {
            Value::Array(list) => {
                let list = list.iter().enumerate();
                open.extend(list.map(|(at, value)| (format!("{path}/{at}"), value)));
            }
            Value::Object(object) => {
                open.extend(
                    object
                        .iter()
                        .map(|(name, value)| (format!("{path}/{name}"), value)),
                );
            }
            _ => {}
        }
        found.push(path);
    }
    found
}

fn change(data: &mut Value, random: &mut Random) {
    let paths = paths(data);
    let path = &paths[random.below(paths.len())];
    match random.below(3) {
        0 => {
            let others = [
                json!(null),
                json!(-1),
                json!(0),
                json!(3),
                json!(1e308),
                json!(-1e308),
                json!(""),
                json!("a\u{0}b"),
                json!([]),
                json!({}),
                json!("(?P<x"),
            ];
            *data.pointer_mut(path).unwrap() = others[random.below(others.len())].clone();
        }
        1 => {
            let Some((parent, name)) = path.rsplit_once('/') else {
                return;
            };
            match data.pointer_mut(parent).unwrap() {
                Value::Array(list) => drop(list.remove(name.parse().unwrap())),
                Value::Object(object) => drop(object.remove(name)),
                _ => {}
            }
        }
        _ => {
            let other = data
                .pointer(&paths[random.below(paths.len())])
                .unwrap()
                .clone();
            *data.pointer_mut(path).unwrap() = other;
        }
    }
}

#[test]
fn a_changed_model_is_a_model_or_an_error() {
    let mut entry = linear_keyword("a", 1.0, 0.5);
    entry["value"]["special_links"] = json!(["b", "c"]);
    let entries = [entry, keyword("a b", 2.0, 3), keyword("\0c", 3.0, 1)];
    let lists = json!({
        "filter_parameters": {"p": ["a"]},
        "remove_keywords_always": ["b"],
        "wbxml_data_kw_filter": "^(a|b)$",
    });
    let old = linear_pool(&entries);
    let new = pools(&[
        ("base_scores", pool(&entries)),
        ("headers_scores", old.clone()),
    ]);
    let mut random = Random(18);
    let mut loaded = [0, 0];
    let mut failed = [0, 0];
    for round in 0..20_000 {
        let mut data = json!({
            "waap_scores": if round % 2 == 0 { &old } else { &new },
            "waap_signatures": lists,
            "waap_kw_type_map": {"keywordsTypeMap": [{"key": "html_input", "value": ["a"]}]},
        });
        for _ in 0..=random.below(3) {
            change(&mut data, &mut random);
        }
        match ScoreModel::from_json(&data) {
            Ok(model) => {
                loaded[0] += 1;
                for pool in [Pool::Base, Pool::Headers] {
                    let found = model.score(pool, &words(&["", "a", "b", "c"]));
                    assert!((0.0..=10.0).contains(&found.score), "{data}: {found:?}");
                    assert!(
                        found.parts.iter().all(|part| *part >= 0.0),
                        "{data}: {found:?}"
                    );
                }
            }
            Err(_) => failed[0] += 1,
        }
        match KeywordLists::from_json(&data) {
            Ok(_) => loaded[1] += 1,
            Err(_) => failed[1] += 1,
        }
    }
    let counts = [loaded, failed];
    assert!(
        counts.iter().flatten().all(|count| *count >= 1000),
        "{counts:?}"
    );
}
