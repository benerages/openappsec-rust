//! Confluence macros. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn confluence_has_only_listed_differences() {
    let result = check_decoder("confluence");
    // For the others only the decoder reports an error, see `confluence-trailing-byte`.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3968, 3844, 0),
        "{result}"
    );
    let explained = BTreeMap::from([("confluence-trailing-byte", 124)]);
    assert_eq!(result.explained, explained, "{result}");
}
