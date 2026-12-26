//! Counting what the engine blocks, with verdicts written by hand, and reading a switch.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::Output;

use common::{case_line, oas_eval, scratch};
use flate2::read::GzDecoder;
use oas_decode::{Limits, LongValues, PartHeaders};
use oas_engine::{
    CleanHeaders, Confidence, HeaderValues, Model, Switches, ValueWork, WhenIncomplete,
};
use oas_eval::judge::{
    ClassCount, Judged, Options, Settings, StateMode, count, judge, parse_switch,
};
use oas_learn::CommitMode;

fn judged(class: &str, id: u64, before: bool, after: bool) -> Judged<'_> {
    Judged {
        class,
        id,
        before,
        after,
    }
}

#[test]
fn blocked_requests_are_counted_for_each_class() {
    let counts = count([
        judged("b", 1, true, true),
        judged("a", 2, false, true),
        judged("b", 3, true, false),
        judged("b", 4, false, false),
    ]);
    let classes: Vec<_> = counts.classes.into_iter().collect();
    let class = |requests, before, after| ClassCount {
        requests,
        before,
        after,
    };
    assert_eq!(
        classes,
        [
            ("a".to_owned(), class(1, 0, 1)),
            ("b".to_owned(), class(3, 2, 1))
        ]
    );
    assert_eq!(counts.changed, [2, 3]);
}

#[test]
fn a_switch_changes_only_its_field() {
    let cpp = Switches::CPP;
    for (text, expected) in [
        ("header-values=last", cpp),
        (
            "header-values=every",
            Switches {
                header_values: HeaderValues::Every,
                ..cpp
            },
        ),
        (
            "clean-headers=strict",
            Switches {
                clean_headers: CleanHeaders::Strict,
                ..cpp
            },
        ),
        (
            "clean-headers=none",
            Switches {
                clean_headers: CleanHeaders::None,
                ..cpp
            },
        ),
        ("clean-headers=model", cpp),
        ("long-values=parts", cpp),
        (
            "long-values=overlapping:64",
            Switches {
                long_values: LongValues::Overlapping { bytes: 64 },
                ..cpp
            },
        ),
        (
            "value-work=bounded",
            Switches {
                value_work: ValueWork::Bounded,
                ..cpp
            },
        ),
        ("value-work=unbounded", cpp),
        ("part-headers=ignored", cpp),
        (
            "part-headers=examined",
            Switches {
                part_headers: PartHeaders::Examined,
                ..cpp
            },
        ),
    ] {
        let expected = Settings {
            switches: expected,
            ..Settings::CPP
        };
        assert_eq!(parse_switch(text, Settings::CPP), Ok(expected), "{text}");
    }
}

#[test]
fn a_switch_outside_the_engine_changes_only_its_field() {
    let once = Settings {
        commit: CommitMode::Once,
        ..Settings::CPP
    };
    for settings in [Settings::CPP, once] {
        assert_eq!(parse_switch("commit=twice", settings), Ok(Settings::CPP));
        assert_eq!(parse_switch("commit=once", settings), Ok(once));
    }
    let block = Settings {
        incomplete: WhenIncomplete::Block,
        ..Settings::CPP
    };
    for settings in [Settings::CPP, block] {
        assert_eq!(parse_switch("incomplete=block", settings), Ok(block));
        assert_eq!(
            parse_switch("incomplete=report", settings),
            Ok(Settings::CPP)
        );
    }
}

/// With `twice` the first event of the last request makes its second verdict stricter.
#[test]
fn judge_uses_the_switch_commit() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let mut data = Vec::new();
    let mut file = GzDecoder::new(File::open(path).unwrap());
    file.read_to_end(&mut data).unwrap();
    let model = Model::load(&data).unwrap();
    let mut cases: String = (1..=50).map(|id| case_line(id, "clean", "/")).collect();
    cases += &case_line(51, "attack", "/a?p=a%27--");
    let once = parse_switch("commit=once", Settings::CPP).unwrap();
    for (settings, changed) in [
        ([Settings::CPP, Settings::CPP], &[][..]),
        ([Settings::CPP, once], &[51]),
        ([once, once], &[]),
    ] {
        let options = Options {
            model: &model,
            settings,
            confidence: Confidence::Critical,
            state: StateMode::Sequence,
        };
        let judgement = judge(cases.as_bytes(), &options).unwrap();
        assert_eq!(judgement.counts.changed, changed);
        let blocked = settings.map(|settings| u64::from(settings.commit == CommitMode::Twice));
        let attack = judgement.counts.classes["attack"];
        assert_eq!([attack.before, attack.after], blocked);
        assert_eq!(judgement.counts.classes["clean"].after, 0);
    }
}

#[test]
fn an_unknown_switch_or_value_lists_the_known_ones() {
    for (text, known) in [
        (
            "other=last",
            &[
                "header-values",
                "clean-headers",
                "long-values",
                "value-work",
                "part-headers",
                "commit",
                "incomplete",
            ][..],
        ),
        ("header-values", &["last", "every"]),
        ("header-values=Last", &["last", "every"]),
        ("clean-headers=", &["model", "strict", "none"]),
        ("long-values=overlapping", &["parts", "overlapping:BYTES"]),
        ("long-values=overlapping:x", &["parts", "overlapping:BYTES"]),
        ("long-values=parts:1", &["parts", "overlapping:BYTES"]),
        ("commit=1", &["twice", "once"]),
        ("incomplete=", &["report", "block"]),
        ("value-work=1", &["unbounded", "bounded"]),
        ("part-headers=", &["ignored", "examined"]),
    ] {
        let error = parse_switch(text, Settings::CPP).unwrap_err();
        for name in known {
            assert!(error.contains(name), "{text}: {error}");
        }
    }
}

#[test]
fn the_command_checks_its_options_before_it_reads_the_model() {
    let dir = scratch("judge");
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let (cases, model) = (path("cases"), path("model"));
    std::fs::write(&cases, case_line(1, "a", "/")).unwrap();
    std::fs::write(&model, "{}").unwrap();
    let run = |switch: &str, confidence: &str, state: &str| {
        let output = oas_eval(&[
            "judge",
            "--cases",
            &cases,
            "--model",
            &model,
            "--switch",
            switch,
            "--confidence",
            confidence,
            "--state",
            state,
        ]);
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).unwrap()
    };
    let good = "header-values=every";
    assert!(run("a=b", "high", "fresh").contains("header-values"));
    assert!(run(good, "low", "fresh").contains("medium"));
    assert!(run(good, "high", "old").contains("sequence"));
    let error = run(good, "high", "fresh");
    assert!(error.contains(&model), "{error}");
}

/// Runs `judge` with the model of the repository. The second of the two requests has more
/// parameters than the default limits allow.
fn judge_over_a_limit(name: &str, extra: &[&str]) -> Output {
    let cases = scratch(name).join("cases");
    let over = Limits::default().fields.saturating_add(1);
    let many = format!("/?{}", "a=1&".repeat(usize::try_from(over).unwrap()));
    let lines = case_line(1, "a", "/?a=1") + &case_line(2, "a", &many);
    std::fs::write(&cases, lines).unwrap();
    let model = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/waap.data.gz");
    let cases = cases.to_str().unwrap();
    let mut args = vec!["judge", "--cases", cases, "--model", model];
    args.extend(["--confidence", "critical", "--state", "fresh"]);
    args.extend(extra);
    oas_eval(&args)
}

#[test]
fn the_command_starts_from_cpp_or_from_what_is_accepted() {
    for (name, options, blocked, over_a_limit) in [
        (
            "to-block",
            &["--from", "cpp", "--switch", "incomplete=block"][..],
            (0, 1),
            (1, 1),
        ),
        ("to-accepted", &["--from", "cpp"], (0, 1), (1, 1)),
        (
            "to-report",
            &["--switch", "incomplete=report"],
            (1, 0),
            (1, 1),
        ),
        (
            "same",
            &["--from", "cpp", "--switch", "commit=twice"],
            (0, 0),
            (1, 1),
        ),
    ] {
        let output = judge_over_a_limit(&format!("judge-{name}"), options);
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(0), "{name}: {error}");
        let text = String::from_utf8(output.stdout).unwrap();
        for expected in [
            format!(
                "a: 2 requests, blocked: {}, with the switch: {}\n",
                blocked.0, blocked.1
            ),
            format!(
                "over a limit: {}, with the switch: {}\n",
                over_a_limit.0, over_a_limit.1
            ),
        ] {
            assert!(text.contains(&expected), "{name}: {text}");
        }
        let changed = text.contains("changed by the switch: 1\nid 2\n");
        assert_eq!(changed, blocked.0 != blocked.1, "{name}: {text}");
    }
}

/// The output names both settings, so a result can be read without its command.
#[test]
fn the_output_begins_with_the_settings() {
    let output = judge_over_a_limit("judge-head", &["--from", "cpp", "--switch", "commit=once"]);
    let text = String::from_utf8(output.stdout).unwrap();
    let once = Settings {
        commit: CommitMode::Once,
        ..Settings::CPP
    };
    let expected = format!("before: {:?}\nafter: {once:?}\n", Settings::CPP);
    assert!(text.starts_with(&expected), "{text}");
}

#[test]
fn several_switches_are_set_together() {
    for (switches, code) in [
        ("commit=once,value-work=unbounded", 0),
        ("commit=once,value-work", 1),
        ("commit=once,", 1),
    ] {
        let output = judge_over_a_limit("judge-several", &["--switch", switches]);
        assert_eq!(output.status.code(), Some(code), "{switches}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.contains("after: Settings"), code == 0);
        assert_eq!(text.contains("commit: Once"), code == 0);
    }
}

#[test]
fn the_command_needs_something_to_switch() {
    for (extra, expected) in [
        (&[][..], "--switch or --from cpp is missing"),
        (&["--from", "accepted"], "--switch or --from cpp is missing"),
        (&["--from", "c"], "--from c is not one of: cpp, accepted"),
    ] {
        let output = judge_over_a_limit("judge-nothing", extra);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(expected), "{error}");
    }
}

/// Each of these was measured with recorded requests: no kind of attack is blocked less often, and
/// no normal request more often.
#[test]
fn the_accepted_settings_are_these() {
    let accepted = Settings {
        switches: Switches {
            header_values: HeaderValues::Every,
            clean_headers: CleanHeaders::Strict,
            long_values: LongValues::Overlapping { bytes: 1024 },
            value_work: ValueWork::Bounded,
            ..Switches::CPP
        },
        incomplete: WhenIncomplete::Block,
        ..Settings::CPP
    };
    assert_eq!(Settings::ACCEPTED, accepted);
}
