//! Which keywords of a value count.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Budget, LimitKind, Limits, Location, SampleType, TypeSet};
use oas_engine::{
    FieldScore, Findings, Hit, KeywordLists, Learned, LoadError, NothingLearned, Pool, ScoreModel,
    score_field,
};
use serde_json::{Value, json};

struct Loaded {
    data: Value,
    model: ScoreModel,
    lists: KeywordLists,
}

static LOADED: LazyLock<Loaded> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let file = GzDecoder::new(File::open(path).unwrap());
    let data: Value = serde_json::from_reader(file).unwrap();
    Loaded {
        model: ScoreModel::from_json(&data).unwrap(),
        lists: KeywordLists::from_json(&data).unwrap(),
        data,
    }
});

/// Pairs of a key and a keyword.
struct Confident(&'static [(&'static str, &'static str)]);

impl Learned for Confident {
    fn types(&self, _key: &[u8]) -> TypeSet {
        TypeSet::default()
    }

    fn is_confident(&self, key: &[u8], keyword: &[u8]) -> bool {
        let pair = (key, keyword);
        let mut pairs = self.0.iter();
        pairs.any(|(key, keyword)| (key.as_bytes(), keyword.as_bytes()) == pair)
    }
}

fn words(words: &[&str]) -> Vec<Vec<u8>> {
    words.iter().map(|word| word.as_bytes().to_vec()).collect()
}

fn found(keywords: &[&str]) -> Findings {
    Findings {
        keywords: words(keywords),
        ..Findings::default()
    }
}

/// The usual case; each test changes what it is about.
struct Case {
    findings: Findings,
    name: &'static str,
    key: &'static str,
    ignored: BTreeSet<Vec<u8>>,
    types: TypeSet,
    wbxml: bool,
    any_score: bool,
    work: u64,
}

fn case(keywords: &[&str]) -> Case {
    Case {
        findings: found(keywords),
        name: "q",
        key: "url_param#q",
        ignored: BTreeSet::new(),
        types: TypeSet::default(),
        wbxml: false,
        any_score: false,
        work: Limits::default().work_bytes,
    }
}

impl Case {
    fn with_type(mut self, kind: SampleType) -> Self {
        self.types.insert(kind);
        self
    }

    fn try_score(&self, learned: &dyn Learned) -> Result<FieldScore, LimitKind> {
        let hit = Hit {
            location: Location::UrlParam,
            name: self.name.as_bytes(),
            filter_key: self.key.as_bytes(),
            findings: &self.findings,
            ignored: &self.ignored,
            types: self.types,
            wbxml: self.wbxml,
            any_score: self.any_score,
        };
        let mut budget = Budget::new(Limits {
            work_bytes: self.work,
            ..Limits::default()
        });
        score_field(&LOADED.model, learned, &LOADED.lists, &hit, &mut budget)
    }

    fn score_with(&self, learned: &dyn Learned) -> FieldScore {
        self.try_score(learned).unwrap()
    }

    fn score(&self) -> FieldScore {
        self.score_with(&NothingLearned)
    }
}

fn score_of(list: &[&str]) -> f64 {
    LOADED.model.score(Pool::Base, &words(list)).score
}

#[test]
fn a_keyword_inside_another_is_dropped() {
    let result = case(&["union", "select", "unionselect"]).score();
    assert_eq!(result.keywords, words(&["select", "union", "unionselect"]));
    assert_eq!(result.scored, words(&["unionselect"]));
    assert_eq!(result.filtered, words(&[]));
    assert_eq!(result.parts, [2.0]);
}

#[test]
fn the_rows_of_the_table_with_n() {
    for (list, scored) in [
        // n is 1.
        (&["a", "b"][..], &["a", "b"][..]),
        // n is 2, both as a whole entry: white space goes away, also inside.
        (&["a b", "ab"], &["ab"]),
        (&["a\t\n\u{b}\u{c}\r b", " ab ", "c"], &["ab", "c"]),
        // It occurs in others too.
        (&["a b", "ab", "abc"], &["ab", "abc"]),
        // It occurs in one other.
        (&["ab", "abc"], &["abc"]),
        // Without overlap, "aa" is once in itself and once in "aaa".
        (&["aa", "aaa"], &["aaa"]),
        (&["aa"], &["aa"]),
        // No occurrence goes over the space between two entries.
        (&["a", "ba", "ab"], &["ab", "ba"]),
        (&["xa", "bx", "ab"], &["ab", "bx", "xa"]),
    ] {
        assert_eq!(case(list).score().scored, words(scored), "{list:?}");
    }
    let bytes = vec![b"\xe9".to_vec(), b"\xc3\xa9".to_vec(), b"\xc3".to_vec()];
    let mut case = case(&[]);
    case.findings.keywords = bytes;
    assert_eq!(
        case.score().scored,
        [b"\xc3\xa9".to_vec(), b"\xe9".to_vec()]
    );
}

#[test]
fn the_empty_keyword() {
    for (list, scored) in [
        (&[""][..], &[""][..]),
        (&[" "], &[""]),
        // It is twice in the joined text, and twice an entry.
        (&["", " "], &[""]),
        (&["", "a"], &["a"]),
        (&["", " ", "a"], &["", "a"]),
        (&[], &[]),
    ] {
        assert_eq!(case(list).score().scored, words(scored), "{list:?}");
    }
}

#[test]
fn the_order_of_keywords_does_not_matter() {
    let list = ["union", "/etc/passwd", "select", "selec t", "un", "../", ""];
    let expected = case(&list).score();
    let mut turned = list;
    for _ in list {
        turned.rotate_left(1);
        assert_eq!(case(&turned).score(), expected);
        let mut back = turned;
        back.reverse();
        assert_eq!(case(&back).score(), expected);
    }
    // A keyword that is there twice is one keyword.
    let twice = [list, list].concat();
    assert_eq!(case(&twice).score(), expected);
}

#[test]
fn the_name_of_a_pattern_counts_if_none_of_its_texts_is_a_keyword() {
    let mut case = case(&["select"]);
    for (name, texts) in [
        ("one", &["select", "x"][..]),
        ("two", &["selec", "x"]),
        ("three", &[]),
        ("four", &["two"]),
    ] {
        let patterns = &mut case.findings.patterns;
        patterns.insert(name.to_owned(), words(texts));
    }
    let result = case.score();
    assert_eq!(result.keywords, words(&["four", "select", "three", "two"]));
}

#[test]
fn a_free_text_parameter_filters_every_keyword() {
    for kind in [SampleType::FreeText, SampleType::FreeTextFrench] {
        let result = case(&["union", "select"]).with_type(kind).score();
        assert_eq!(result.keywords, words(&[]));
        assert_eq!(result.scored, words(&[]));
        assert_eq!(result.filtered, words(&["select", "union"]));
        assert_eq!(result.score, 1.0);
        assert_eq!(result.score_unfiltered, score_of(&["select", "union"]));
    }
    let result = case(&["select"]).with_type(SampleType::LongRandomText);
    assert_eq!(result.score().filtered, words(&[]));
}

#[test]
fn a_free_text_parameter_that_is_html_keeps_them() {
    let html = case(&["select"]).with_type(SampleType::FreeText);
    let html = html.with_type(SampleType::HtmlInput);
    assert_eq!(html.score().keywords, words(&["select"]));
    for (key, kept) in [
        ("url_param#a.html", true),
        ("x.html", true),
        (".html", false),
        ("url_param#html", false),
        ("url_param#a.html.b", false),
        ("url_param#a.HTML", false),
    ] {
        let mut case = case(&["select"]).with_type(SampleType::FreeText);
        case.key = key;
        assert_eq!(!case.score().keywords.is_empty(), kept, "{key}");
    }
}

#[test]
fn a_keyword_of_a_learned_type_is_filtered() {
    let list = ["<iframe", " <iframe", "select"];
    let result = case(&list).with_type(SampleType::HtmlInput).score();
    // The table has the text without white space, and only this text.
    assert_eq!(result.keywords, words(&[" <iframe", "select"]));
    assert_eq!(result.filtered, words(&["<iframe"]));
    assert_eq!(case(&list).score().filtered, words(&[]));
    let other = case(&list).with_type(SampleType::Urls).score();
    assert_eq!(other.filtered, words(&[]));
}

#[test]
fn a_confident_keyword_is_filtered() {
    let learned = Confident(&[("url_param#q", "select"), ("url_param#x", "union")]);
    let result = case(&["select", "union"]).score_with(&learned);
    assert_eq!(result.keywords, words(&["union"]));
    assert_eq!(result.filtered, words(&["select"]));
}

#[test]
fn a_confident_keyword_of_a_type_is_filtered() {
    let learned = Confident(&[("urls", "select"), ("urls", "union")]);
    let list = ["select", "\t union\n", "../"];
    let result = case(&list).with_type(SampleType::Urls).score_with(&learned);
    assert_eq!(result.keywords, words(&["../"]));
    assert_eq!(result.filtered, words(&["\t union\n", "select"]));
    // Without the type nothing is learned.
    assert_eq!(case(&list).score_with(&learned).filtered, words(&[]));
}

#[test]
fn a_confident_keyword_with_spaces_around_it_is_filtered() {
    let learned = Confident(&[("url_param#q", "or 1"), ("url_param#q", " x ")]);
    let list = [" \t\n\u{b}\u{c}\ror 1\r\u{c}\u{b}\n\t ", "or1", " x ", "x"];
    let result = case(&list).score_with(&learned);
    assert_eq!(result.keywords, words(&["or1", "x"]));
    assert_eq!(result.filtered, words(&[list[0], " x "]));
}

#[test]
fn an_ignored_keyword_is_filtered() {
    let mut case = case(&["select", "union", " union"]);
    case.ignored = BTreeSet::from([b"union".to_vec()]);
    let result = case.score();
    assert_eq!(result.keywords, words(&[" union", "select"]));
    assert_eq!(result.filtered, words(&["union"]));
}

#[test]
fn keywords_of_the_parameter_and_removed_keywords_are_not_listed_as_filtered() {
    let list = ["and", "/users.php", "select"];
    let mut case = case(&list);
    case.name = "jql";
    let result = case.score();
    assert_eq!(result.keywords, words(&["select"]));
    assert_eq!(result.filtered, words(&[]));

    case.any_score = true;
    let result = case.score();
    assert_eq!(result.keywords, words(&["/users.php", "select"]));
    assert_eq!(result.filtered, words(&[]));

    // The name counts as it is.
    for name in ["q", "JQL", "jql1", ""] {
        case.name = name;
        assert_eq!(
            case.score().keywords,
            words(&["/users.php", "and", "select"])
        );
    }
}

#[test]
fn wbxml_keywords_are_filtered_and_listed() {
    let mut case = case(&["and", " id ", "<body", "select", "and select"]);
    assert_eq!(case.score().filtered, words(&[]));
    case.wbxml = true;
    let result = case.score();
    assert_eq!(result.keywords, words(&["and select", "select"]));
    assert_eq!(result.filtered, words(&[" id ", "<body", "and"]));
    // The score of all keywords has no keywords of WBXML either.
    assert_eq!(result.score, result.score_unfiltered);
}

#[test]
fn score_unfiltered_leaves_out_steps_2_to_4() {
    let mut case = case(&["and", "/users.php", "select", "union", "../"]);
    case.name = "jql";
    case.ignored = BTreeSet::from([b"union".to_vec()]);
    let learned = Confident(&[("url_param#q", "select")]);
    let result = case.score_with(&learned);
    assert_eq!(result.keywords, words(&["../"]));
    assert_eq!(result.filtered, words(&["select", "union"]));
    assert_eq!(result.score, score_of(&["../"]));
    let all = ["../", "and", "select", "union"];
    assert_eq!(result.score_unfiltered, score_of(&all));
    assert_ne!(result.score, result.score_unfiltered);
}

#[test]
fn the_parts_and_pairs_are_those_of_the_scored_list() {
    let result = case(&["un ion", "select"]).score();
    let expected = LOADED.model.score(Pool::Base, &words(&["select", "union"]));
    assert_eq!(result.scored, words(&["select", "union"]));
    assert_eq!(result.score, expected.score);
    assert_eq!(result.score_unfiltered, expected.score);
    assert_eq!(result.parts, expected.parts);
    assert_eq!(result.pairs, expected.pairs);
}

#[test]
fn a_header_has_its_own_pool() {
    let entry = |score: f64| {
        let value = json!({"false_positives": 0, "true_positives": 0, "score": score, "type": 1});
        json!({
            "keyword_data": [{"key": "a", "value": value}],
            "keyword_stats": {"false_positives": 0, "true_positives": 0},
        })
    };
    let pools = json!([
        {"key": "base_scores", "value": entry(3.0)},
        {"key": "headers_scores", "value": entry(4.0)},
    ]);
    let data = json!({"waap_scores": {"version": 1, "scorePools": pools}});
    let model = ScoreModel::from_json(&data).unwrap();
    for (location, part) in [
        (Location::Header, 4.0),
        (Location::Cookie, 3.0),
        (Location::Url, 3.0),
        (Location::UrlParam, 3.0),
        (Location::Referer, 3.0),
        (Location::RefererParam, 3.0),
        (Location::Body, 3.0),
    ] {
        let hit = Hit {
            location,
            name: b"",
            filter_key: b"",
            findings: &found(&["a"]),
            ignored: &BTreeSet::new(),
            types: TypeSet::default(),
            wbxml: false,
            any_score: false,
        };
        let mut budget = Budget::new(Limits::default());
        let result = score_field(&model, &NothingLearned, &LOADED.lists, &hit, &mut budget);
        assert_eq!(result.unwrap().parts, [part], "{location:?}");
    }
}

/// The length of the joined text for each entry.
fn joined_work(list: &[&str]) -> u64 {
    let spaces = |byte: &u8| byte.is_ascii_whitespace() || *byte == 0x0b;
    let bytes: usize = list
        .iter()
        .map(|word| word.bytes().filter(|byte| !spaces(byte)).count())
        .sum();
    let joined = bytes + list.len().saturating_sub(1);
    u64::try_from(joined * list.len()).unwrap()
}

#[test]
fn a_limit_is_an_error() {
    let list = ["select", "union", "sel ect", "un", "a\tb"];
    let mut case = case(&list);
    let work = joined_work(&list);
    assert_eq!(work, 5 * (6 + 5 + 6 + 2 + 2 + 4));
    // Both scores are from one list, and it counts once.
    case.work = work;
    let result = case.try_score(&NothingLearned).unwrap();
    assert_eq!(
        result,
        Case {
            work: u64::MAX,
            ..case
        }
        .score()
    );

    let mut case = self::case(&list);
    case.work = work - 1;
    assert_eq!(case.try_score(&NothingLearned), Err(LimitKind::Work));

    // Without "union" there are two lists.
    let learned = Confident(&[("url_param#q", "union")]);
    let both = work + joined_work(&["select", "sel ect", "un", "a\tb"]);
    case.work = both;
    assert!(case.try_score(&learned).is_ok());
    case.work = both - 1;
    assert_eq!(case.try_score(&learned), Err(LimitKind::Work));

    // Keywords that both lists lose make no second list.
    let mut case = self::case(&["/users.php", "select", "union"]);
    case.work = joined_work(&["select", "union"]);
    assert!(case.try_score(&NothingLearned).is_ok());

    let mut case = self::case(&[]);
    case.work = 0;
    assert_eq!(case.score().score, 1.0);
}

#[test]
fn scoring_twice_gives_the_same() {
    // One budget and one model serve many values.
    let case = case(&["select", "union", "un"]);
    let mut budget = Budget::new(Limits::default());
    let hit = Hit {
        location: Location::UrlParam,
        name: b"q",
        filter_key: b"url_param#q",
        findings: &case.findings,
        ignored: &case.ignored,
        types: case.types,
        wbxml: false,
        any_score: false,
    };
    for _ in 0..3 {
        let result = score_field(
            &LOADED.model,
            &NothingLearned,
            &LOADED.lists,
            &hit,
            &mut budget,
        );
        assert_eq!(result.unwrap(), case.score());
    }
}

#[test]
fn word_lists_that_are_missing_or_have_another_form_are_an_error() {
    let small = json!({
        "waap_kw_type_map": LOADED.data["waap_kw_type_map"],
        "waap_signatures": {
            "filter_parameters": {"p": ["a"]},
            "remove_keywords_always": ["b"],
            "wbxml_data_kw_filter": "^a$",
        },
    });
    assert!(KeywordLists::from_json(&small).is_ok());
    for path in [
        "/waap_kw_type_map",
        "/waap_kw_type_map/keywordsTypeMap",
        "/waap_kw_type_map/keywordsTypeMap/0/key",
        "/waap_kw_type_map/keywordsTypeMap/0/value",
        "/waap_signatures",
        "/waap_signatures/filter_parameters",
        "/waap_signatures/remove_keywords_always",
        "/waap_signatures/wbxml_data_kw_filter",
    ] {
        let (parent, name) = path.rsplit_once('/').unwrap();
        let mut data = small.clone();
        let object = data.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        object.remove(name).unwrap();
        let error = KeywordLists::from_json(&data).err();
        assert!(
            matches!(error, Some(LoadError::Missing(found)) if found == name),
            "{path}"
        );
    }
    for path in [
        "/waap_kw_type_map",
        "/waap_kw_type_map/keywordsTypeMap",
        "/waap_kw_type_map/keywordsTypeMap/0",
        "/waap_kw_type_map/keywordsTypeMap/0/key",
        "/waap_kw_type_map/keywordsTypeMap/0/value",
        "/waap_kw_type_map/keywordsTypeMap/0/value/0",
        "/waap_signatures",
        "/waap_signatures/filter_parameters",
        "/waap_signatures/filter_parameters/p",
        "/waap_signatures/filter_parameters/p/0",
        "/waap_signatures/remove_keywords_always",
        "/waap_signatures/remove_keywords_always/0",
        "/waap_signatures/wbxml_data_kw_filter",
    ] {
        let mut data = small.clone();
        *data.pointer_mut(path).unwrap() = json!(1);
        let error = KeywordLists::from_json(&data).err();
        assert!(
            matches!(error, Some(LoadError::Json(_))),
            "{path}: {error:?}"
        );
    }
    let mut data = small;
    data["waap_signatures"]["wbxml_data_kw_filter"] = json!("(a");
    let error = KeywordLists::from_json(&data).err();
    assert!(
        matches!(error, Some(LoadError::Pattern { .. })),
        "{error:?}"
    );
}
