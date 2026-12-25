//! Counting what the engine blocks, with verdicts written by hand, and reading a switch.
#![allow(clippy::unwrap_used)]

mod common;

use common::{case_line, oas_eval, scratch};
use oas_decode::{LongValues, PartHeaders};
use oas_engine::{CleanHeaders, HeaderValues, Switches, ValueWork};
use oas_eval::judge::{ClassCount, Judged, count, parse_switch};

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
        assert_eq!(parse_switch(text, cpp), Ok(expected), "{text}");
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
            ][..],
        ),
        ("header-values", &["last", "every"]),
        ("header-values=Last", &["last", "every"]),
        ("clean-headers=", &["model", "strict", "none"]),
        ("long-values=overlapping", &["parts", "overlapping:BYTES"]),
        ("long-values=overlapping:x", &["parts", "overlapping:BYTES"]),
        ("long-values=parts:1", &["parts", "overlapping:BYTES"]),
        ("value-work=1", &["unbounded", "bounded"]),
        ("part-headers=", &["ignored", "examined"]),
    ] {
        let error = parse_switch(text, Switches::CPP).unwrap_err();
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
