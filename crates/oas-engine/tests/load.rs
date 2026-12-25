//! The model is loaded completely or not at all.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::thread;

use flate2::read::GzDecoder;
use oas_engine::{LoadError, Signatures};
use serde_json::{Value, json};

static MODEL: LazyLock<String> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut text = String::new();
    GzDecoder::new(File::open(path).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text
});

/// The error for the model after a change of `waap_signatures`.
fn error_after(change: impl FnOnce(&mut Value)) -> LoadError {
    let mut model: Value = serde_json::from_str(&MODEL).unwrap();
    change(&mut model["waap_signatures"]);
    let error = Signatures::from_json(&model).err();
    error.expect("the changed model is an error")
}

/// The name and the reason of the error for another pattern at the start of a list.
fn pattern_error(list: &str, pattern: &str) -> (String, String) {
    match error_after(|signatures| signatures[list][0] = json!(pattern)) {
        LoadError::Pattern {
            list: place,
            index: 0,
            name,
            reason,
        } if place == list => (name, reason),
        error => panic!("{error}"),
    }
}

/// The same for a pattern after the last one of the response words.
fn appended_error(pattern: &str) -> (String, String) {
    let list = "resp_body_words_regex_list";
    let error = error_after(|signatures| {
        let patterns = signatures[list].as_array_mut().unwrap();
        patterns.push(json!(pattern));
    });
    match error {
        LoadError::Pattern {
            list: place,
            index: 328,
            name,
            reason,
        } if place == list => (name, reason),
        error => panic!("{error}"),
    }
}

#[test]
fn an_unknown_construct_is_an_error_with_its_name() {
    let (name, reason) = pattern_error("words_regex_list", "(?P<new_one>a(?=b))");
    assert_eq!(name, "new_one");
    assert!(reason.contains("(?="), "{reason}");
}

#[test]
fn a_pattern_without_one_named_group_is_an_error() {
    for pattern in ["a", "(a)", "(?P<x>a)b", "(?P<x>a)(?P<y>b)"] {
        let (_, reason) = pattern_error("resp_body_words_regex_list", pattern);
        assert!(reason.contains("named group"), "{pattern}: {reason}");
    }
}

#[test]
fn a_pattern_that_matches_nothing_is_an_error() {
    for pattern in ["(?P<x>a*)", "(?P<x>^$)", "(?P<x>)"] {
        let (name, reason) = pattern_error("specific_acuracy_keywords_regex_list", pattern);
        assert_eq!(name, "x");
        assert!(reason.contains("empty"), "{pattern}: {reason}");
    }
}

#[test]
fn an_empty_match_inside_of_a_value_is_an_error() {
    for pattern in [
        r"(?P<x>\b)",
        r"(?P<x>\B)",
        r"(?P<x>\b(?!\w))",
        r"(?P<x>a|\b)",
        r"(?P<x>\ba*)",
        r"(?P<x>\b$)",
    ] {
        let (name, reason) = appended_error(pattern);
        assert_eq!(name, "x");
        assert!(reason.contains("empty"), "{pattern}: {reason}");
    }
}

#[test]
fn a_list_pattern_needs_a_byte_in_each_alternative() {
    for pattern in [
        // Only a value with another word character than "a" has an empty match.
        r"(?P<x>[a ]|(?<!\w)\b)",
        r"(?P<x>[a ]|(?<!\w)\bb*)",
        r"(?P<x>b?\B)",
        "(?P<x>a|)",
        "(?P<x>|a)",
        "(?P<x>a|(b|c*)d*)",
        "(?P<x>(a?)+)",
        "(?P<x>(ab?)*?)",
        "(?P<x>a{0}b{0,}c{0,3}d{00})",
        r"(?P<x>[ab]*(?>.|[\r\n])?(?>\b)(?<!\w)^)",
        "(?P<x>^(a*)$)",
    ] {
        let (name, reason) = appended_error(pattern);
        assert_eq!(name, "x");
        assert!(reason.contains("empty"), "{pattern}: {reason}");
    }
}

#[test]
fn a_list_pattern_with_a_byte_in_each_alternative_loads() {
    let mut model: Value = serde_json::from_str(&MODEL).unwrap();
    let list = &mut model["waap_signatures"]["resp_body_words_regex_list"];
    let patterns = list.as_array_mut().unwrap();
    for pattern in [
        "(?P<x>a?b)",
        "(?P<x>ba?)",
        "(?P<x>a+?)",
        "(?P<x>a|b*c|(d|e){2,}|f{1})",
        "(?P<x>(a*b)+)",
        r"(?P<x>\ba(c|)$)",
        "(?P<x>[ab]c*)",
        r"(?P<x>\x00?.)",
    ] {
        patterns.push(json!(pattern));
    }
    if let Err(error) = Signatures::from_json(&model) {
        panic!("{error}");
    }
}

#[test]
fn a_text_written_by_hand_is_no_list_pattern_without_a_name() {
    for pattern in [
        r"^(?>.{1,100}?&){2,}",
        r"(<(?>body|head)\b.*>(?>.|[\r\n]){0,400}){2}|<html",
    ] {
        let (name, reason) = appended_error(pattern);
        assert_eq!(name, "");
        assert!(reason.contains("named group"), "{pattern}: {reason}");
    }
}

#[test]
fn an_empty_entry_is_an_error_with_its_name() {
    for name in [
        "specific_acuracy_keywords_regex_list",
        "words_regex_list",
        "pattern_regex_list",
        "resp_body_words_regex_list",
        "resp_body_pattern_regex_list",
        "precondition_keys",
        "headers_re",
        "format_types_regex_list",
        "attack_types_map",
    ] {
        let error = error_after(|signatures| {
            let is_list = signatures[name].is_array();
            signatures[name] = if is_list { json!([]) } else { json!({}) };
        });
        assert!(
            matches!(&error, LoadError::Json(text) if text.contains(name) && text.contains("empty")),
            "{error}"
        );
    }
}

#[test]
fn a_word_that_nothing_makes_active_is_an_error() {
    let changes: [fn(&mut Value); 4] = [
        // Only the empty word stays active.
        |signatures| signatures["precondition_keys"] = json!([""]),
        |signatures| {
            let keys = signatures["precondition_keys"].as_array_mut().unwrap();
            keys.drain(..100);
        },
        // A set of a word that is never active.
        |signatures| move_first_pattern(signatures, "target", &json!(["set", "target"])),
        // A group with too few words.
        |signatures| move_first_pattern(signatures, "2_a", &json!(["and_condition", "2_a"])),
    ];
    for (number, change) in changes.into_iter().enumerate() {
        let error = error_after(change);
        let LoadError::Precondition { reason, .. } = &error else {
            panic!("{number}: {error}");
        };
        assert!(reason.contains("active"), "{number}: {error}");
    }
}

/// Puts the first request pattern under `word`. Only the action of a new word leads there, and
/// nothing finds that word.
fn move_first_pattern(signatures: &mut Value, word: &str, action: &Value) {
    let pattern = signatures["words_regex_list"][0].clone();
    let words = signatures["preconditions"].as_object_mut().unwrap();
    for actions in words.values_mut() {
        let actions = actions.as_array_mut().unwrap();
        actions.retain(|action| action[1] != pattern);
    }
    words.insert(word.to_owned(), json!([["regex", pattern, ""]]));
    words.insert("no key".to_owned(), json!([action]));
}

#[test]
fn a_pattern_under_two_words_is_an_error() {
    let error = error_after(|signatures| {
        let action = json!(["regex", signatures["words_regex_list"][0], ""]);
        let words = signatures["preconditions"].as_object_mut().unwrap();
        words.insert("another".to_owned(), json!([action]));
    });
    let LoadError::Precondition { reason, .. } = &error else {
        panic!("{error}");
    };
    assert!(reason.contains("two words"), "{error}");
}

#[test]
fn a_request_pattern_without_a_word_is_an_error() {
    let error = error_after(|signatures| {
        let pattern = signatures["pattern_regex_list"][0].clone();
        let words = signatures["preconditions"].as_object_mut().unwrap();
        for actions in words.values_mut() {
            let actions = actions.as_array_mut().unwrap();
            actions.retain(|action| action[1] != pattern);
        }
    });
    let LoadError::Pattern { name, reason, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(name, "regex_postfix_1");
    assert!(reason.contains("word"), "{reason}");
}

#[test]
fn a_wrong_action_is_an_error() {
    let pattern = "(?P<x>unknown)";
    for action in [
        json!("set"),
        json!([]),
        json!(["set"]),
        json!(["set", 1]),
        json!(["other", "a"]),
        json!(["set", "a", "b"]),
        json!(["regex", pattern, ""]),
        json!(["and_condition", "a,b"]),
        json!(["and_condition", "0_a,b"]),
        json!(["and_condition", "_a,b"]),
        json!(["and_condition", "99999999999999999999999_a"]),
    ] {
        let error = error_after(|signatures| signatures["preconditions"]["%"] = json!([action]));
        let LoadError::Precondition { word, .. } = &error else {
            panic!("{action}: {error}");
        };
        assert_eq!(word, "%", "{action}");
    }
}

#[test]
fn an_unknown_flag_is_an_error() {
    let error = error_after(|signatures| {
        let words = signatures["preconditions"].as_object_mut().unwrap();
        let actions = words
            .values_mut()
            .flat_map(|word| word.as_array_mut().unwrap());
        let mut regexes = actions.filter(|action| action[0] == "regex");
        regexes.next().unwrap()[2] = json!("_other");
    });
    assert!(matches!(error, LoadError::Precondition { .. }), "{error}");
}

#[test]
fn an_entry_that_is_missing_is_an_error_with_its_name() {
    for name in [
        "specific_acuracy_keywords_regex_list",
        "words_regex_list",
        "pattern_regex_list",
        "resp_body_words_regex_list",
        "resp_body_pattern_regex_list",
        "preconditions",
        "precondition_keys",
        "un_escape_pattern",
        "quotes_ev_pattern",
        "comment_ev_pattern",
        "quotes_space_ev_fast_reg",
        "longtext_re",
        "ignored_for_nospace_long_value",
        "global_ignored",
        "ignored_for_url",
        "ignored_for_headers",
        "good_header_name_re",
        "headers_re",
        "format_magic_binary_re",
        "format_types_regex_list",
        "attack_types_map",
        "binary_data_kw_filter",
        "user_agent_prefix_re",
    ] {
        let error = error_after(|signatures| {
            signatures.as_object_mut().unwrap().remove(name).unwrap();
        });
        assert_eq!(error, LoadError::Missing(name));
        let error = error_after(|signatures| signatures[name] = json!(1));
        assert!(
            matches!(&error, LoadError::Json(text) if text.contains(name)),
            "{error}"
        );
    }
}

#[test]
fn a_part_of_an_ignored_list_that_is_missing_is_an_error_with_its_name() {
    for path in [
        "global_ignored.keys",
        "global_ignored.patterns",
        "ignored_for_url.keys",
        "ignored_for_url.patterns",
        "ignored_for_url.regex",
        "ignored_for_headers.keys",
        "ignored_for_headers.patterns",
        "ignored_for_headers.regex",
    ] {
        let (entry, part) = path.split_once('.').unwrap();
        let error = error_after(|signatures| {
            let parts = signatures[entry].as_object_mut().unwrap();
            parts.remove(part).unwrap();
        });
        assert_eq!(error, LoadError::Missing(path));
        for other in [json!(1), json!([1]), json!({})] {
            let error = error_after(|signatures| signatures[entry][part] = other);
            assert!(
                matches!(&error, LoadError::Json(text) if text.contains(path)),
                "{error}"
            );
        }
    }
    let error = error_after(|signatures| {
        signatures["ignored_for_nospace_long_value"] = json!(["a", 1]);
    });
    assert!(matches!(&error, LoadError::Json(_)), "{error}");
    let error = error_after(|signatures| signatures["ignored_for_url"]["regex"] = json!("(?=a)"));
    let LoadError::Pattern { name, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(name, "ignored_for_url.regex");
}

#[test]
fn a_type_of_a_sample_that_is_not_known_is_an_error() {
    // The second one is a type, but it has no pattern in the model.
    for name in ["other", "binary_input"] {
        let error = error_after(|signatures| {
            signatures["format_types_regex_list"][name] = json!("a");
        });
        let LoadError::Pattern {
            list, name: found, ..
        } = &error
        else {
            panic!("{error}");
        };
        assert_eq!(
            (list.as_str(), found.as_str()),
            ("format_types_regex_list", name)
        );
    }
}

#[test]
fn a_single_pattern_that_changed_is_an_error() {
    for (entry, key) in [
        ("headers_re", "accept"),
        ("format_types_regex_list", "pipes"),
    ] {
        let error = error_after(|signatures| signatures[entry][key] = json!("(?>a)"));
        let LoadError::Pattern { list, name, .. } = &error else {
            panic!("{error}");
        };
        assert_eq!((list.as_str(), name.as_str()), (entry, key));
    }
}

#[test]
fn cut_data_is_an_error() {
    let last = MODEL.rfind('}').unwrap();
    let mut data = MODEL.as_bytes().to_vec();
    let places: Vec<_> = (0..200).map(|part| last * part / 200).collect();
    for place in places.into_iter().rev() {
        data.truncate(place);
        let loaded = serde_json::from_slice(&data)
            .map_err(|error| LoadError::Json(error.to_string()))
            .and_then(|model| Signatures::from_json(&model));
        assert!(loaded.is_err(), "cut at {place}");
    }
    let whole = serde_json::from_str(&MODEL).unwrap();
    assert!(Signatures::from_json(&whole).is_ok());
}

#[test]
fn one_model_serves_all_threads() {
    let model = serde_json::from_str(&MODEL).unwrap();
    let signatures = Signatures::from_json(&model).unwrap();
    let results = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let rest = signatures.without_agent_prefix(b"pip/21.0.1 x");
                results.lock().unwrap().push(rest);
            });
        }
    });
    assert_eq!(results.into_inner().unwrap(), [b"x"; 4]);
}

#[test]
fn the_name_of_a_client_is_removed_once_at_the_start() {
    let model = serde_json::from_str(&MODEL).unwrap();
    let signatures = Signatures::from_json(&model).unwrap();
    for (value, expected) in [
        ("pip/1.2.3 a", "a"),
        ("pip/1.2.3 pip/1.2.3 a", "pip/1.2.3 a"),
        ("pip/1.2.3", ""),
        (" pip/1.2.3 a", " pip/1.2.3 a"),
        ("a pip/1.2.3 b", "a pip/1.2.3 b"),
        ("pip/1.2 a", "pip/1.2 a"),
        ("", ""),
    ] {
        let rest = signatures.without_agent_prefix(value.as_bytes());
        assert_eq!(rest, expected.as_bytes(), "{value}");
    }
}
