//! HTML. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_inputs_have_only_listed_differences() {
    let result = check_decoder("html");
    assert!(result.inputs >= 2000, "{result}");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4102, 2750, 0),
        "{result}"
    );
    assert_eq!(result.consent_open, 0, "{result}");
    // For 66 of them the fields are equal, and only the decoder reports an error.
    let explained = BTreeMap::from([("html-structure", 1352)]);
    assert_eq!(result.explained, explained, "{result}");
}
