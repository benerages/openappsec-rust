//! Sensor data. The answers are from the C++ agent.

use oas_eval::golden::check_decoder;

#[test]
fn sensor_data_has_no_difference() {
    let result = check_decoder("sensor");
    assert_eq!(
        (result.inputs, result.equal, result.over_a_limit),
        (4071, 4071, 0),
        "{result}"
    );
    assert!(result.explained.is_empty(), "{result}");
}
