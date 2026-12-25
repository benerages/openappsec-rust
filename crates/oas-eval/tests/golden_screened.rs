//! JSON inside a JSON string. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn screened_json_has_no_differences_if_it_is_short() {
    let result = check_decoder("screened");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3911, 3911, 0),
        "{result}"
    );
    let explained = BTreeMap::from([]);
    assert_eq!(result.explained, explained, "{result}");
}
