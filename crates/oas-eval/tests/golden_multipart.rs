//! Multipart bodies. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_golden_inputs_have_only_listed_differences() {
    let result = check_decoder("multipart");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4100, 4076, 0),
        "{result}"
    );
    let explained = BTreeMap::from([
        ("header-invalid-escape", 8),
        ("header-quoted-semicolon", 16),
    ]);
    assert_eq!(result.explained, explained, "{result}");
}
