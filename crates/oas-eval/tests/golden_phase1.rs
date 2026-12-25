//! Query strings and JSON from phase 1. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_inputs_of_phase_1_have_only_listed_differences() {
    let result = check_decoder("phase1");
    // 156 of them have more than 40 levels.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3691, 3213, 156),
        "{result}"
    );
    let explained = BTreeMap::from([
        ("json-control-byte", 44),
        ("json-cut-end", 12),
        ("json-one-byte", 2),
        ("json-surrogate", 92),
        ("url-cut-escape", 40),
        ("url-name-space", 20),
        ("url-percent-sign", 31),
        ("url-raw-byte", 81),
    ]);
    assert_eq!(result.explained, explained, "{result}");
}

#[test]
#[should_panic(expected = "missing.cases.jsonl.gz")]
fn a_name_without_files_fails() {
    check_decoder("missing");
}
