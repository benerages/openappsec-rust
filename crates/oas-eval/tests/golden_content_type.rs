//! Content types and their boundaries. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_golden_inputs_have_only_listed_differences() {
    let result = check_decoder("content_type");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3986, 3916, 0),
        "{result}"
    );
    let explained = BTreeMap::from([("header-boundary-plus", 2), ("header-quoted-semicolon", 68)]);
    assert_eq!(result.explained, explained, "{result}");
}
