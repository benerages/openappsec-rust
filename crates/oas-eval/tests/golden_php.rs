//! Serialised PHP values. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn serialised_php_has_only_listed_differences() {
    let result = check_decoder("php");
    assert!(result.inputs >= 2000, "{result}");
    // No input is so long or deep that it hits a limit.
    assert_eq!(
        (
            result.inputs,
            result.equal,
            result.over_a_limit,
            result.unexplained
        ),
        (4065, 3810, 0, 0),
        "{result}"
    );
    // For 91 of them the fields are equal, and only the decoder reports an error.
    let explained = BTreeMap::from([("php-class", 18), ("php-count", 68), ("php-top-level", 169)]);
    assert_eq!(result.explained, explained, "{result}");
}
