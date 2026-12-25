//! XML. The answers are from the C++ agent.

use std::collections::BTreeMap;

use oas_eval::golden::check_decoder;

#[test]
fn xml_has_only_listed_differences() {
    let result = check_decoder("xml");
    // No input is over a limit. `xml-long-path` is only in the tests of the rules.
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4102, 3170, 0),
        "{result}"
    );
    // For 144 of `xml-hidden-error` the fields are equal, and only the decoder reports an error.
    let explained = BTreeMap::from([
        ("xml-after-error", 528),
        ("xml-attribute-ampersand", 14),
        ("xml-cdata-end", 6),
        ("xml-encoding", 4),
        ("xml-hidden-error", 188),
        ("xml-reference-kept", 384),
        ("xml-text-300", 10),
    ]);
    assert_eq!(result.explained, explained, "{result}");
}
