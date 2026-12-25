//! Delimited lists. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn lists_have_no_differences() {
    let result = check_decoder("delimited");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3774, 3774, 0),
        "{result}"
    );
    let explained = BTreeMap::from([]);
    assert_eq!(result.explained, explained, "{result}");
}
