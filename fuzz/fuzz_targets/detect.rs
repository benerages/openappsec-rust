#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_decode::{Budget, ContentType, ContentTypeHeader, Endian, Limits, Stats, detect};

fuzz_target!(|data: &[u8]| {
    let mut budget = Budget::new(Limits::default());
    let _ = ContentType::detect(data);
    let _ = ContentTypeHeader::parse(data, &mut budget);

    for is in [
        detect::is_url_encoded,
        detect::looks_like_json,
        detect::is_screened_json,
        detect::is_sensor_data,
        detect::is_php,
        detect::is_confluence,
        detect::has_bare_utf8,
        detect::has_bad_utf8,
        detect::is_nosql_key,
        detect::starts_with_html_tag,
        detect::is_wbxml,
        detect::has_pdf_header,
    ] {
        let _ = is(data);
    }
    let _ = detect::file_type(data);
    let _ = detect::json_param(data);
    for start in [
        detect::prefixed_json(data),
        detect::query_offset(data, &Stats::of(data)),
    ] {
        assert!(start.is_none_or(|at| at <= data.len()));
    }

    let mut out = Vec::new();
    detect::decode_entities(data, &mut out);
    assert!(out.len() <= data.len());
    for plus in [false, true] {
        detect::unquote(data, plus, &mut out);
        assert!(out.len() <= data.len());
    }
    for endian in [Endian::Big, Endian::Little] {
        let _ = detect::utf16_to_utf8(data, endian, &mut budget);
    }
});
