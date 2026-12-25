//! GraphQL documents. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn graphql_has_only_listed_differences() {
    let result = check_decoder("graphql");
    assert!(result.inputs >= 2000, "{result}");
    // No input has more than 40 levels.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4092, 4086, 0),
        "{result}"
    );
    let explained = BTreeMap::from([("graphql-nul", 4), ("graphql-unicode", 2)]);
    assert_eq!(result.explained, explained, "{result}");
}
