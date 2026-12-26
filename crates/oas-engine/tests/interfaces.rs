//! What the interfaces promise, whatever is behind them.

use std::collections::BTreeMap;

use oas_decode::{FileType, LimitKind, Location, Samples, Skipped, TypeSet};
use oas_engine::{
    CleanHeaders, FieldExceptions, Findings, Gap, HeaderValues, Learned, LoadError, Model,
    NoExceptions, NothingLearned, Reason, Report, ReputationView, Signatures, Stage, Switches,
    ValueWork,
};

fn report(reasons: &[Reason]) -> Report {
    let gap = |reason: &Reason| Gap {
        location: Location::Body,
        name: b"a".to_vec(),
        reason: *reason,
    };
    Report {
        best_after_head: None,
        best: None,
        events: Vec::new(),
        gaps: reasons.iter().map(gap).collect(),
    }
}

#[test]
fn a_report_is_complete_unless_a_limit_was_hit() {
    let skipped = Reason::SkippedContent(Skipped::File(FileType::Png));
    let limit = Reason::Limit(LimitKind::Layers);
    assert!(report(&[]).is_complete());
    assert!(report(&[skipped]).is_complete());
    assert!(!report(&[limit]).is_complete());
    assert!(!report(&[skipped, limit]).is_complete());
}

#[test]
fn only_some_locations_have_a_stage_of_their_own() {
    for (location, stage) in [
        (Location::Url, Stage::Url),
        (Location::UrlParam, Stage::Other),
        (Location::Referer, Stage::Referer),
        (Location::RefererParam, Stage::Other),
        (Location::Header, Stage::Header),
        (Location::Cookie, Stage::Cookie),
        (Location::Body, Stage::Other),
    ] {
        assert_eq!(Stage::from(location), stage);
    }
}

#[test]
fn the_cpp_switches_change_nothing() {
    let cpp = Switches::CPP;
    assert_eq!(cpp.header_values, HeaderValues::Last);
    assert_eq!(cpp.clean_headers, CleanHeaders::Model);
    assert_eq!(cpp.long_values, oas_decode::LongValues::Parts);
    assert_eq!(cpp.part_headers, oas_decode::PartHeaders::Ignored);
    assert_eq!(cpp.value_work, ValueWork::Unbounded);
}

#[test]
fn a_file_that_is_no_model_is_an_error() {
    assert!(matches!(Model::load(b"{"), Err(LoadError::Json(_))));
    assert!(matches!(Model::load(b"{}"), Err(LoadError::Missing(_))));
}

#[test]
fn nothing_learned_and_no_exceptions_filter_nothing() {
    assert_eq!(NothingLearned.types(b"url_param#a"), TypeSet::default());
    assert!(!NothingLearned.is_confident(b"url_param#a", b"select"));
    let findings = Findings {
        patterns: BTreeMap::from([("a".to_owned(), Vec::new())]),
        ..Findings::default()
    };
    assert!(!NoExceptions.skips(Location::Body, b"a", b"b"));
    let rule = NoExceptions.rule(Location::Body, b"a", &findings);
    assert_eq!(rule.ignore, None);
    assert!(rule.ignored_indicators.is_empty());
}

#[test]
fn a_new_state_starts_with_fixed_values() {
    let new = ReputationView::default();
    assert_eq!((new.mean, new.variance), (40.0, 100.0));
    assert_eq!((new.count, new.avg_count), (1000, 20.0));
    assert_eq!((new.source, new.user_agent), (new.both, new.both));
}

/// The decoders ask the signatures through this trait.
#[test]
fn signatures_answer_questions_about_samples() {
    fn takes(_: Option<&dyn Samples>) {}
    takes(None::<&Signatures>.map(|signatures| signatures as &dyn Samples));
}
