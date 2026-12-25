//! The end of PDF files. The answers are from the C++ agent.

use oas_eval::golden::check_decoder;

#[test]
fn the_end_of_a_pdf_has_no_difference() {
    let result = check_decoder("pdf");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4026, 4026, 0),
        "{result}"
    );
    assert!(result.explained.is_empty(), "{result}");
}
