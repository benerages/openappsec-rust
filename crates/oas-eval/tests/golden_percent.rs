//! Percent encoding. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn percent_encoding_has_only_listed_differences() {
    let result = check_decoder("percent");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3889, 2225, 0),
        "{result}"
    );
    let explained = BTreeMap::from([("percent-cut-escape", 412), ("percent-raw-byte", 1252)]);
    assert_eq!(result.explained, explained, "{result}");
}
