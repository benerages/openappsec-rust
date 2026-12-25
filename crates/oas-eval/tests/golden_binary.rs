//! Text in binary data. The answers are from the C++ agent.

use oas_eval::golden::check_decoder;

#[test]
fn text_in_binary_data_has_no_difference() {
    let result = check_decoder("binary");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3974, 3974, 0),
        "{result}"
    );
    assert!(result.explained.is_empty(), "{result}");
}
