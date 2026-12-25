//! Pairs. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn pairs_have_only_listed_differences() {
    let result = check_decoder("pairs");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3968, 3062, 0),
        "{result}"
    );
    let explained = BTreeMap::from([("pairs-control-byte", 363), ("pairs-name-space", 551)]);
    assert_eq!(result.explained, explained, "{result}");
}
