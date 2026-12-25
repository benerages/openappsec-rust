//! URL-encoded fields with other separators, and without decoding. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_options_have_only_listed_differences() {
    let result = check_decoder("urlencoded_options");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3899, 2484, 0),
        "{result}"
    );
    let explained = BTreeMap::from([
        ("url-cut-escape", 105),
        ("url-name-space", 178),
        ("url-percent-sign", 32),
        ("url-raw-byte", 1142),
    ]);
    assert_eq!(result.explained, explained, "{result}");
}
