//! Gzip and zlib. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn gzip_has_only_listed_differences() {
    let result = check_decoder("gzip");
    assert!(result.inputs >= 2000, "{result}");
    // The two over a limit are 100,000 times `a`, once in pieces. Their ratio is above 32.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4094, 2410, 2),
        "{result}"
    );
    // For 568 of `gzip-members` the fields are equal, and only the decoder reports an error.
    let explained = BTreeMap::from([("gzip-damaged", 872), ("gzip-members", 810)]);
    assert_eq!(result.explained, explained, "{result}");
}
