//! Confluence macros. The answers are from the C++ agent.

use oas_eval::golden::check_decoder;

#[test]
fn confluence_has_only_listed_differences() {
    let result = check_decoder("confluence");
    // For 124 of them only the decoder reports an error, see `confluence-trailing-byte`.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (3968, 3968, 0),
        "{result}"
    );
    assert!(result.explained.is_empty(), "{result}");
}
