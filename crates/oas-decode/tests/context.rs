use oas_decode::{Location, SampleType, TypeSet};

#[test]
fn a_type_set_knows_its_only_type() {
    let mut types = TypeSet::default();
    assert!(types.is_empty());
    types.insert(SampleType::LocalFilePath);
    assert!(!types.is_empty());
    assert!(types.contains(SampleType::LocalFilePath));
    assert!(!types.contains(SampleType::Urls));
    assert!(types.is_only(SampleType::LocalFilePath));
    assert!(!types.is_only(SampleType::Urls));
    types.insert(SampleType::Urls);
    assert!(!types.is_only(SampleType::LocalFilePath));
}

#[test]
fn every_type_has_its_own_place_and_name() {
    let names = [
        (SampleType::HtmlInput, "html_input"),
        (SampleType::Urls, "urls"),
        (SampleType::FreeText, "free_text"),
        (SampleType::FreeTextFrench, "free_text_french"),
        (SampleType::Pipes, "pipes"),
        (SampleType::LongRandomText, "long_random_text"),
        (SampleType::Base64, "base64"),
        (SampleType::AdministrationConfig, "administration_config"),
        (SampleType::LocalFilePath, "local_file_path"),
        (SampleType::SemicolonDelimiter, "semicolon_delimiter"),
        (SampleType::AsteriskDelimiter, "asterisk_delimiter"),
        (SampleType::CommaDelimiter, "comma_delimiter"),
        (SampleType::AmpersandDelimiter, "ampersand_delimiter"),
        (SampleType::BinaryInput, "binary_input"),
    ];
    let mut all = TypeSet::default();
    for (kind, name) in names {
        assert_eq!(kind.name(), name);
        let mut one = TypeSet::default();
        one.insert(kind);
        assert!(one.is_only(kind), "{name}");
        assert_eq!(one.iter().collect::<Vec<_>>(), [kind]);
        assert!(!all.contains(kind), "{name}");
        all.insert(kind);
        all.insert(kind);
    }
    assert!(all.iter().eq(names.map(|(kind, _)| kind)));
}

#[test]
fn a_location_has_the_name_the_agent_uses() {
    for (location, name) in [
        (Location::Url, "url"),
        (Location::UrlParam, "url_param"),
        (Location::Referer, "referer"),
        (Location::RefererParam, "referer_param"),
        (Location::Header, "header"),
        (Location::Cookie, "cookie"),
        (Location::Body, "body"),
    ] {
        assert_eq!(location.name(), name);
    }
}
