//! Header values with parameters. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn the_golden_inputs_have_only_listed_differences() {
    let result = check_decoder("header_value");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3984, 2630, 0),
        "{result}"
    );
    let explained = BTreeMap::from([
        ("header-empty-field", 608),
        ("header-invalid-escape", 746),
        ("header-quoted-semicolon", 82),
    ]);
    assert_eq!(result.explained, explained, "{result}");
}
