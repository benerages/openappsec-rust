//! Which steps a scan runs, what they add and what stays after a limit.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oas_decode::{Budget, LimitKind, Limits, Outcome, Split};
use oas_engine::{
    Findings, Sample, Scan, Scratch, Signatures, Stage, ValueWork, scan, scan_response,
};

static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let model = GzDecoder::new(File::open(path).unwrap());
    Signatures::from_json(&serde_json::from_reader(model).unwrap()).unwrap()
});

const OVER_THE_LIMIT: Outcome = Outcome::Incomplete(LimitKind::Work);

fn sample(value: &[u8], stage: Stage, split: Option<Split>) -> Sample<'_> {
    Sample {
        value,
        stage,
        binary: false,
        split,
    }
}

fn budget(work_bytes: u64) -> Budget {
    Budget::new(Limits {
        work_bytes,
        ..Limits::default()
    })
}

/// A scan with new memory, and its steps.
fn run(sample: &Sample<'_>, work_bytes: u64) -> (Scan, Vec<&'static str>) {
    let mut scratch = Scratch::default();
    let work = ValueWork::Unbounded;
    let result = scan(
        sample,
        &SIGNATURES,
        work,
        &mut scratch,
        &mut budget(work_bytes),
    );
    (result, scratch.steps().to_vec())
}

/// A scan that no limit stops.
fn complete(sample: &Sample<'_>) -> (Option<Findings>, Vec<&'static str>) {
    let (result, steps) = run(sample, Limits::default().work_bytes);
    assert_eq!(result.outcome, Outcome::Complete);
    (result.findings, steps)
}

/// The least work that is enough for a value.
fn full_work(sample: &Sample<'_>) -> u64 {
    let mut limits = 0..;
    let is_enough = |limit: &u64| run(sample, *limit).0.outcome == Outcome::Complete;
    limits.find(is_enough).unwrap()
}

/// The keywords, sorted. None if the value is not suspicious.
fn keywords(findings: Option<&Findings>) -> Vec<&[u8]> {
    let words = findings.iter().flat_map(|findings| &findings.keywords);
    let mut words: Vec<_> = words.map(Vec::as_slice).collect();
    words.sort_unstable();
    words
}

fn has_pattern(findings: &Findings, part: &str) -> bool {
    findings.patterns.keys().any(|name| name.contains(part))
}

struct Case {
    step: &'static str,
    value: &'static [u8],
    stage: Stage,
    split: Option<Split>,
    steps: &'static [&'static str],
    /// A keyword that only this step finds. `None`: it finds nothing new.
    adds: Option<&'static [u8]>,
    /// All keywords, sorted.
    keywords: &'static [&'static [u8]],
}

/// For each step a value for which it adds a keyword, and one for which it finds nothing new. If
/// nothing else is said, value and keywords are from `apply` in the golden files.
const CASES: &[Case] = &[
    Case {
        step: "8 split",
        value: b"id",
        stage: Stage::Other,
        split: Some(Split::Semicolon),
        steps: &["8 split"],
        adds: Some(b";id"),
        keywords: &[
            b";",
            b";id",
            b"id",
            b"os_cmd_high_acuracy_fast_reg_9",
            b"os_cmd_high_acuracy_fast_regd6e8",
            b"probing",
        ],
    },
    Case {
        step: "8 split",
        value: b"||",
        stage: Stage::Header,
        split: Some(Split::Pipe),
        steps: &["8 split"],
        adds: None,
        keywords: &[b"probing", b"|", b"||"],
    },
    Case {
        step: "9 os_cmd_ev",
        value: b"se[dd]",
        stage: Stage::Cookie,
        split: None,
        steps: &["9 os_cmd_ev"],
        adds: Some(b"sed"),
        keywords: &[b"os_cmd_ev_fast_reg642a", b"probing", b"sed"],
    },
    Case {
        step: "9 os_cmd_ev",
        value: b"[aa]",
        stage: Stage::Other,
        split: None,
        steps: &["9 os_cmd_ev"],
        adds: None,
        keywords: &[b"probing"],
    },
    Case {
        step: "10 quotes",
        value: b"se*\"d",
        stage: Stage::Referer,
        split: None,
        steps: &["10 quotes"],
        adds: Some(b"sed"),
        keywords: &[b"\"", b"*", b"probing", b"quotes_ev_fast_reg_4", b"sed"],
    },
    Case {
        step: "10 quotes",
        value: b"<>",
        stage: Stage::Url,
        split: None,
        steps: &["10 quotes"],
        adds: None,
        keywords: &[b"<", b">", b"probing"],
    },
    Case {
        step: "11 invalid hex",
        value: b"$(%g1id)",
        stage: Stage::Header,
        split: None,
        steps: &["11 invalid hex", "21 a evasion"],
        adds: Some(b"id"),
        keywords: &[b"$(", b"encoded_\\x01", b"id", b"probing"],
    },
    Case {
        step: "11 invalid hex",
        value: b">%zz",
        stage: Stage::Cookie,
        split: None,
        steps: &["11 invalid hex"],
        adds: None,
        keywords: &[b">", b"probing"],
    },
    Case {
        step: "12 broken UTF-8",
        value: b"0%3%cbdo",
        stage: Stage::Other,
        split: None,
        steps: &["12 broken UTF-8"],
        adds: Some(b"<bdo"),
        keywords: &[b"<", b"<bdo", b"=", b"probing"],
    },
    Case {
        step: "12 broken UTF-8",
        value: b"3%2%0items",
        stage: Stage::Other,
        split: None,
        steps: &["11 invalid hex", "12 broken UTF-8", "21 a evasion"],
        adds: None,
        keywords: &[b"encoded_\\x12", b"probing"],
    },
    Case {
        step: "13 comment",
        value: b"]]//c\n]",
        stage: Stage::Url,
        split: None,
        steps: &["13 comment", "21 a evasion", "21 b shell"],
        adds: Some(b"]]]"),
        keywords: &[b"]]]", b"comment_ev_fast_reg_0", b"encoded_\\n", b"probing"],
    },
    Case {
        step: "13 comment",
        value: b"a//c\n",
        stage: Stage::Other,
        split: None,
        steps: &["13 comment", "21 a evasion", "21 b shell"],
        adds: None,
        keywords: &[b"encoded_\\n", b"probing"],
    },
    Case {
        step: "14 path",
        value: b"etc2fpasswd",
        stage: Stage::Referer,
        split: None,
        steps: &["14 path"],
        adds: Some(b"/passwd"),
        keywords: &[b"/passwd", b"etc2fpasswd", b"passwd", b"probing"],
    },
    Case {
        step: "14 path",
        value: b"\r\nETC2FPASSWD\n",
        stage: Stage::Cookie,
        split: None,
        steps: &["14 path", "21 a evasion", "21 b shell"],
        adds: None,
        keywords: &[
            b"encoded_\\n",
            b"encoded_\\r\\n",
            b"etc2fpasswd",
            b"probing",
        ],
    },
    Case {
        step: "15 tab",
        value: b"md5\t(",
        stage: Stage::Referer,
        split: None,
        steps: &["15 tab", "21 b shell"],
        adds: Some(b"md5("),
        keywords: &[b"md5\t(", b"md5(", b"probing", b"tab_character_evasion"],
    },
    Case {
        step: "15 tab",
        value: b"l|&\t",
        stage: Stage::Header,
        split: None,
        steps: &["15 tab", "21 b shell"],
        adds: None,
        keywords: &[b"&", b"probing", b"|"],
    },
    Case {
        step: "16 quotes and space",
        value: b"$(i\" \"d)",
        stage: Stage::Url,
        split: None,
        steps: &["16 quotes and space"],
        adds: Some(b"id"),
        keywords: &[
            b"\"",
            b"$(",
            b"id",
            b"probing",
            b"quotes_space_ev_fast_reg9d52",
        ],
    },
    Case {
        step: "16 quotes and space",
        value: b"a\" \"",
        stage: Stage::Other,
        split: None,
        steps: &["16 quotes and space"],
        adds: None,
        keywords: &[b"\"", b"probing", b"quotes_space_ev_fast_reg9d52"],
    },
    Case {
        step: "17 %c0",
        value: b";/%c0%ae>",
        stage: Stage::Cookie,
        split: None,
        steps: &["17 %c0", "19 f dot raw"],
        adds: Some(b"%>"),
        keywords: &[b"%>", b"/.", b">", b"probing"],
    },
    Case {
        step: "17 %c0",
        value: b"cat%c0",
        stage: Stage::Referer,
        split: None,
        steps: &["17 %c0"],
        adds: None,
        keywords: &[b"cat", b"probing"],
    },
    Case {
        step: "18 comma",
        value: b"$(i\",\"d)",
        stage: Stage::Other,
        split: None,
        steps: &["18 comma"],
        adds: Some(b"id"),
        keywords: &[b"\"", b"$(", b"id", b"probing"],
    },
    Case {
        step: "18 comma",
        value: b"a\" , \"",
        stage: Stage::Url,
        split: None,
        steps: &["18 comma"],
        adds: None,
        keywords: &[b"\"", b"probing"],
    },
    Case {
        step: "19 a hex",
        value: b"0X2FNETBASIC",
        stage: Stage::Other,
        split: None,
        steps: &["19 a hex"],
        adds: Some(b"/netbasic"),
        keywords: &[b"/netbasic", b"probing"],
    },
    Case {
        step: "19 a hex",
        value: b"\n0x800a0bcd;",
        stage: Stage::Referer,
        split: None,
        steps: &["19 a hex", "19 b hex raw", "21 a evasion", "21 b shell"],
        adds: None,
        keywords: &[b";", b"encoded_\\n", b"probing"],
    },
    Case {
        step: "19 b hex raw",
        value: b"0x2fcommand0x2e\x0C\tcgi\n",
        stage: Stage::Referer,
        split: None,
        steps: &["19 a hex", "19 b hex raw", "21 a evasion", "21 b shell"],
        adds: Some(b"/command.\x0C\tcgi"),
        keywords: &[b"/command.\x0C\tcgi", b"/command.\x0Ccgi", b"probing"],
    },
    Case {
        step: "19 b hex raw",
        value: b"[aa]insert0x2f",
        stage: Stage::Header,
        split: None,
        steps: &["9 os_cmd_ev", "19 a hex", "19 b hex raw"],
        adds: None,
        keywords: &[b"insert", b"probing"],
    },
    Case {
        step: "19 c bad hex",
        value: b"%2525c1%25259cccbill%25252e\x0B\nlog",
        stage: Stage::Cookie,
        split: None,
        steps: &["19 c bad hex", "21 a evasion", "21 b shell"],
        adds: Some(b"/ccbill.\nlog"),
        keywords: &[b"/ccbill.\nlog", b"encoded_\\n", b"probing"],
    },
    // The golden file has no such value: this step runs only 3 times there.
    Case {
        step: "19 c bad hex",
        value: b"a%2525c1%25259c",
        stage: Stage::Other,
        split: None,
        steps: &["19 c bad hex", "22 second decoding"],
        adds: None,
        keywords: &[b"encoded_\\x1C", b"probing"],
    },
    Case {
        step: "19 d bad hex raw",
        value: b"%c1%9csrchadm",
        stage: Stage::Cookie,
        split: None,
        steps: &["19 d bad hex raw", "21 a evasion"],
        adds: Some(b"/srchadm"),
        keywords: &[b"/srchadm", b"encoded_\\x1C", b"probing"],
    },
    Case {
        step: "19 d bad hex raw",
        value: b"%c1%9csimple0idq",
        stage: Stage::Url,
        split: None,
        steps: &["19 d bad hex raw", "21 a evasion"],
        adds: None,
        keywords: &[b"encoded_\\x1C", b"probing"],
    },
    Case {
        step: "19 e dot",
        value: b"%25252f%25252f%2525c0%2525ae%2525c0%2525ae%25252f%25252f",
        stage: Stage::Referer,
        split: None,
        steps: &["19 e dot"],
        adds: Some(b"/.."),
        keywords: &[b"../", b"/.", b"/..", b"probing"],
    },
    // The golden file has no such value: this step runs only once there.
    Case {
        step: "19 e dot",
        value: b"a%2525c0%2525ae",
        stage: Stage::Other,
        split: None,
        steps: &["19 e dot", "22 second decoding"],
        adds: None,
        keywords: &[],
    },
    Case {
        step: "19 f dot raw",
        value: b"2fdsnform%c0%6eexe",
        stage: Stage::Header,
        split: None,
        steps: &["17 %c0", "19 f dot raw"],
        adds: Some(b".exe"),
        keywords: &[b".exe", b"probing"],
    },
    Case {
        step: "19 f dot raw",
        value: b"\"/%c0%ae=",
        stage: Stage::Cookie,
        split: None,
        steps: &["17 %c0", "19 f dot raw"],
        adds: None,
        keywords: &[b"\"", b"/.", b"probing"],
    },
    Case {
        step: "20 caret",
        value: b"$(i^d)",
        stage: Stage::Cookie,
        split: None,
        steps: &["20 caret"],
        adds: Some(b"id"),
        keywords: &[b"$(", b"id", b"probing"],
    },
    Case {
        step: "20 caret",
        value: b"ps^<",
        stage: Stage::Referer,
        split: None,
        steps: &["20 caret"],
        adds: None,
        keywords: &[b"<", b"probing", b"ps"],
    },
    Case {
        step: "21 a evasion",
        value: b"</*A",
        stage: Stage::Other,
        split: None,
        steps: &["10 quotes", "21 a evasion", "21 b shell"],
        adds: Some(b"<a"),
        keywords: &[
            b"*",
            b"/*",
            b"<",
            b"<a",
            b"encoded_/*",
            b"os_cmd_high_acuracy_fast_reg_8",
            b"probing",
        ],
    },
    Case {
        step: "21 a evasion",
        value: b"?/",
        stage: Stage::Other,
        split: None,
        steps: &["21 a evasion"],
        adds: None,
        keywords: &[b"?/", b"os_cmd_high_acuracy_fast_reg0e76", b"probing"],
    },
    Case {
        step: "21 b shell",
        value: b"a\"\n\"",
        stage: Stage::Other,
        split: None,
        steps: &["16 quotes and space", "21 a evasion", "21 b shell"],
        adds: Some(b"quotes_ev_fast_reg_2"),
        keywords: &[
            b"\"",
            b"encoded_\\n",
            b"probing",
            b"quotes_ev_fast_reg_2",
            b"quotes_space_ev_fast_reg9d52",
        ],
    },
    Case {
        step: "21 b shell",
        value: b"\\*",
        stage: Stage::Header,
        split: None,
        steps: &["10 quotes", "21 b shell"],
        adds: None,
        keywords: &[b"*", b"os_cmd_high_acuracy_fast_reg_8", b"probing"],
    },
    Case {
        step: "22 second decoding",
        value: b",%25253d%25253c>>",
        stage: Stage::Other,
        split: None,
        steps: &["22 second decoding"],
        adds: Some(b"<"),
        keywords: &[b"<", b"=", b">", b"probing", b"quotes_ev_fast_regab4e"],
    },
    Case {
        step: "22 second decoding",
        value: b"%25252fdecslog\x0B%2525c0%25256e\x0C\x0Cns)",
        stage: Stage::Other,
        split: None,
        steps: &["21 a evasion", "21 b shell", "22 second decoding"],
        adds: None,
        keywords: &[b"encoded_\\f", b"encoded_\\v", b"probing"],
    },
];

#[test]
fn each_step_runs_if_its_condition_holds() {
    for case in CASES {
        let sample = sample(case.value, case.stage, case.split);
        let context = format!("{} {}", case.step, case.value.escape_ascii());
        let (findings, steps) = complete(&sample);
        assert_eq!(steps, case.steps, "{context}");
        assert!(steps.contains(&case.step), "{context}");
        assert_eq!(keywords(findings.as_ref()), case.keywords, "{context}");

        let Some(added) = case.adds else {
            continue;
        };
        // With the highest limit that leaves the keyword out, the scan stops in this step.
        let without = (0..full_work(&sample)).rev().find_map(|limit| {
            let (result, steps) = run(&sample, limit);
            let is_there = keywords(result.findings.as_ref()).contains(&added);
            (!is_there).then_some(steps)
        });
        let without = without.unwrap();
        assert_eq!(without.last(), Some(&case.step), "{context}");
    }
}

#[test]
fn a_later_part_of_a_split_can_be_suspicious_without_keywords() {
    let (findings, steps) = complete(&sample(b"foo", Stage::Other, Some(Split::Semicolon)));
    let findings = findings.unwrap();
    assert_eq!(steps, ["8 split"]);
    assert!(findings.keywords.is_empty() && findings.regexes.is_empty());
    assert_eq!(findings.unescaped, b"foo");
}

#[test]
fn an_early_exit_pattern_ends_the_scan() {
    // The scan ends before it counts any work.
    let value = b"/static/app.js";
    let ended = Scan {
        findings: None,
        outcome: Outcome::Complete,
    };
    for (value, stage) in [
        (value.as_slice(), Stage::Url),
        (value, Stage::Referer),
        (b"", Stage::Header),
        (b"", Stage::Cookie),
    ] {
        assert_eq!(run(&sample(value, stage, None), 0), (ended.clone(), vec![]));
    }
    let other = sample(value, Stage::Other, None);
    assert_eq!(run(&other, 0).0.outcome, OVER_THE_LIMIT);
    assert_eq!(full_work(&other), 2 * 14);
}

#[test]
fn a_new_scan_forgets_the_steps_of_the_last_one() {
    let mut scratch = Scratch::default();
    let mut steps = |value: &[u8]| {
        let sample = sample(value, Stage::Url, None);
        let work = ValueWork::Unbounded;
        let result = scan(&sample, &SIGNATURES, work, &mut scratch, &mut budget(1000));
        assert_eq!(result.outcome, Outcome::Complete);
        scratch.steps().to_vec()
    };
    assert_eq!(steps(b"a\tb"), ["15 tab", "21 b shell"]);
    assert_eq!(steps(b"/static/app.js"), [""; 0]);
}

#[test]
fn the_stage_chooses_the_ignored_lists() {
    let url = [Stage::Url, Stage::Referer];
    let header = [Stage::Header, Stage::Cookie];
    let other = [Stage::Other];
    // An ignored keyword alone is not suspicious. Any other one is, if there are few words.
    for (value, keyword, ignored, counted) in [
        ("a -- b", "--", &url[..], [&header[..], &other[..]]),
        ("a|b", "|", &header, [&url, &other]),
        ("and", "and", &other, [&[], &[]]),
    ] {
        for stage in ignored {
            let (findings, _) = complete(&sample(value.as_bytes(), *stage, None));
            assert_eq!(findings, None, "{value} {stage:?}");
        }
        for stage in counted.into_iter().flatten() {
            let (findings, _) = complete(&sample(value.as_bytes(), *stage, None));
            let words = keywords(findings.as_ref());
            assert!(words.contains(&keyword.as_bytes()), "{value} {stage:?}");
        }
    }
    // The same number of words with a keyword that no list has.
    let (findings, _) = complete(&sample(b"select", Stage::Other, None));
    assert!(keywords(findings.as_ref()).contains(&b"select".as_slice()));
}

#[test]
fn a_step_uses_the_unescaped_value_not_the_text_of_the_step_before() {
    // Without the quote and the tab there is an `id`, but no step removes both.
    let both = sample(b"$(i*\"\td)", Stage::Other, None);
    let (findings, steps) = complete(&both);
    assert_eq!(steps, ["10 quotes", "15 tab", "21 b shell"]);
    assert!(!keywords(findings.as_ref()).contains(&b"id".as_slice()));
    for value in ["$(i*\"d)", "$(i\td)"] {
        let (findings, _) = complete(&sample(value.as_bytes(), Stage::Other, None));
        let words = keywords(findings.as_ref());
        assert!(words.contains(&b"id".as_slice()), "{value}");
    }
}

#[test]
fn a_dropped_name_removes_keywords_by_prefix_and_patterns_by_part() {
    // Step 9 drops `os_cmd_ev`, the start of a keyword and of a pattern.
    let value = sample(b"[aa]", Stage::Other, None);
    let (findings, _) = complete(&value);
    let findings = findings.unwrap();
    assert_eq!(findings.keywords, [b"probing"]);
    assert!(findings.patterns.is_empty());
    // Before that, both are there.
    let (stopped, steps) = run(&value, full_work(&value) - 1);
    let stopped = stopped.findings.unwrap();
    assert_eq!(steps, ["9 os_cmd_ev"]);
    assert!(
        stopped
            .keywords
            .contains(&b"os_cmd_ev_fast_reg642a".to_vec())
    );
    assert!(has_pattern(&stopped, "os_cmd_ev"));

    // Step 21 a drops `evasion`. It is inside the name of the pattern, so the pattern goes. It is
    // also inside of a keyword, but not at its start, so the keyword stays.
    let value = sample(b")}\t}\n", Stage::Referer, None);
    let (findings, _) = complete(&value);
    let findings = findings.unwrap();
    assert!(
        findings
            .keywords
            .contains(&b"tab_character_evasion".to_vec())
    );
    assert!(!has_pattern(&findings, "evasion"));
    let (stopped, steps) = run(&value, 2 * 5 + 4);
    assert_eq!(steps, ["15 tab", "21 a evasion"]);
    assert!(has_pattern(&stopped.findings.unwrap(), "evasion"));
}

#[test]
fn the_caret_step_discards_its_copy() {
    // The step finds `select` in both. Only the keyword `=` has less than two bytes.
    for (value, counts) in [("-- sele^ct", false), ("= sele^ct", true)] {
        let (findings, steps) = complete(&sample(value.as_bytes(), Stage::Other, None));
        assert_eq!(steps, ["20 caret"], "{value}");
        let findings = findings.unwrap();
        let has_select = findings.keywords.contains(&b"select".to_vec());
        assert_eq!(has_select, counts, "{value}");
        let texts: Vec<_> = findings.patterns.into_values().flatten().collect();
        assert_eq!(texts.contains(&b"select".to_vec()), counts, "{value}");
    }
}

#[test]
fn a_discarded_copy_leaves_nothing_in_a_list() {
    let texts = |list: &[&str]| -> Vec<Vec<u8>> {
        let texts = list.iter().map(|text| text.as_bytes().to_vec());
        texts.collect()
    };
    let find = |value: &str| {
        let (findings, steps) = complete(&sample(value.as_bytes(), Stage::Other, None));
        (findings.unwrap(), steps)
    };
    // What the caret step would add: a keyword, a regex, a pattern, and a text for a pattern that
    // is there.
    let (plain, _) = find("union select a\tfrom bcd all x");
    assert!(plain.keywords.contains(&b"from".to_vec()));
    assert!(plain.regexes.contains(&b"select a\tfrom".to_vec()));
    assert!(plain.patterns.contains_key("sqli_generic_37"));
    assert!(plain.patterns["sqli_generic"].contains(&b"all".to_vec()));

    let (findings, steps) = find("union select a\tfr^om bcd al^l x");
    assert_eq!(steps, ["15 tab", "20 caret", "21 b shell"]);
    let words = texts(&["union", "select", "sqli_fast_reg_1"]);
    assert_eq!(findings.keywords, words);
    assert_eq!(findings.regexes, texts(&["union select"]));
    let patterns = [
        ("regex_sqli_24", texts(&["union select"])),
        ("sqli_fast_reg_1", texts(&["union select"])),
        ("sqli_generic", texts(&["union", "select"])),
    ];
    let patterns = patterns.map(|(name, texts)| (name.to_owned(), texts));
    assert_eq!(findings.patterns, patterns.into());
}

#[test]
fn a_value_without_escapes_is_searched_once_for_hexadecimal_numbers() {
    let both = ["19 a hex", "19 b hex raw"];
    // The same value and text for both steps: `unescape`, the first pass and one of `insert/`.
    let same = sample(b"insert0x2f", Stage::Other, None);
    assert_eq!(complete(&same).1, both);
    assert_eq!(full_work(&same), 10 + 10 + 7);
    // Here the steps have different texts, `insert/` and `%69nsert/`.
    let other = sample(b"%69nsert0x2f", Stage::Other, None);
    assert_eq!(complete(&other).1, both);
    assert_eq!(full_work(&other), 12 + 10 + 7 + 9);
}

#[test]
fn the_flags_stay_when_their_keywords_are_removed() {
    for split in [Split::Semicolon, Split::Pipe] {
        // In a cookie the step does not run, and nothing sets the flag.
        let cookie = sample(b"foo", Stage::Cookie, Some(split));
        assert_eq!(complete(&cookie), (None, vec![]));
        let (findings, _) = complete(&sample(b"foo", Stage::Other, Some(split)));
        assert_eq!(keywords(findings.as_ref()), [b""; 0]);
        assert!(findings.is_some());
        // The keyword does not come back in a later step, because the flag is still set.
        let (findings, steps) = complete(&sample(b"foo\tbar", Stage::Other, Some(split)));
        assert_eq!(steps, ["8 split", "15 tab", "21 b shell"]);
        assert_eq!(keywords(findings.as_ref()), [b""; 0]);
        assert!(findings.is_some());
    }
}

#[test]
fn a_limit_keeps_what_was_found_and_is_incomplete() {
    // `unescape` changes nothing here. The first pass finds something that step 9 drops.
    let value = b"[aa]' or 1=1^";
    let length = u64::try_from(value.len()).unwrap();
    let sample = sample(value, Stage::Other, None);
    let (whole, steps) = complete(&sample);
    let whole = whole.unwrap();
    assert_eq!(steps, ["9 os_cmd_ev", "20 caret"]);
    assert_eq!(whole.unescaped, value);
    assert!(!whole.regexes.is_empty());

    let (stopped, steps) = run(&sample, 2 * length + 1);
    let findings = stopped.findings.unwrap();
    assert_eq!(
        (stopped.outcome, steps),
        (OVER_THE_LIMIT, vec!["9 os_cmd_ev"])
    );
    for word in [b"'".as_slice(), b"=", b"or", b"probing"] {
        assert!(findings.keywords.contains(&word.to_vec()));
    }
    assert_eq!(findings.unescaped, value);
    // The search of the decision finds nothing more.
    assert!(findings.regexes.is_empty());
    // Step 9 is complete and step 20 is not. The names are dropped all the same.
    let (stopped, steps) = run(&sample, 2 * length + length - 3);
    assert_eq!(steps, ["9 os_cmd_ev", "20 caret"]);
    assert_eq!(stopped.outcome, OVER_THE_LIMIT);
    let findings = stopped.findings.unwrap();
    assert!(!has_pattern(&findings, "os_cmd_ev") && has_pattern(&findings, "acuracy"));

    // One run of `unescape` and three passes: without a change, without `[aa]`, without `^`.
    let full = 4 * length - 3 - 1;
    for limit in 0..=full + 2 {
        let (result, _) = run(&sample, limit);
        let is_enough = limit >= full;
        let outcome = if is_enough {
            Outcome::Complete
        } else {
            OVER_THE_LIMIT
        };
        assert_eq!(result.outcome, outcome, "{limit}");
        assert_eq!(result.findings.is_some(), limit >= 2 * length, "{limit}");
        if is_enough {
            assert_eq!(result.findings.as_ref(), Some(&whole), "{limit}");
        }
    }
}

/// Numbers that look random and are the same in each run.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(end).unwrap()).unwrap()
    }
}

#[test]
fn the_same_scratch_gives_the_same_result() {
    let mut random = Random(21);
    let mut scratch = Scratch::default();
    let (mut stopped, mut suspicious) = (0, 0);
    for _ in 0..3_000 {
        // One value, or two together.
        let mut value = CASES[random.below(CASES.len())].value.to_vec();
        if random.below(2) == 0 {
            value.extend(CASES[random.below(CASES.len())].value);
        }
        let stages = [
            Stage::Url,
            Stage::Referer,
            Stage::Header,
            Stage::Cookie,
            Stage::Other,
        ];
        let splits = [None, Some(Split::Semicolon), Some(Split::Pipe)];
        let sample = Sample {
            value: &value,
            stage: stages[random.below(stages.len())],
            binary: random.below(4) == 0,
            split: splits[random.below(splits.len())],
        };
        let limit = if random.below(2) == 0 {
            100_000
        } else {
            random.below(300)
        };
        let limit = u64::try_from(limit).unwrap();
        let work = ValueWork::Unbounded;
        let ours = scan(&sample, &SIGNATURES, work, &mut scratch, &mut budget(limit));
        stopped += usize::from(ours.outcome == OVER_THE_LIMIT);
        suspicious += usize::from(ours.findings.is_some());
        assert_eq!(
            (ours, scratch.steps().to_vec()),
            run(&sample, limit),
            "{sample:?}"
        );
    }
    assert!(
        stopped > 300 && suspicious > 1_000,
        "{stopped} {suspicious}"
    );
}

#[test]
fn both_values_of_the_switch_act_the_same() {
    for case in CASES {
        let sample = sample(case.value, case.stage, case.split);
        let mut scratch = Scratch::default();
        let mut budget = budget(100_000);
        let work = ValueWork::Bounded;
        let bounded = scan(&sample, &SIGNATURES, work, &mut scratch, &mut budget);
        assert_eq!(
            (bounded.findings, scratch.steps().to_vec()),
            complete(&sample)
        );
    }
}

// `ValueWork::Bounded`.

/// The most work and the most texts of one scan of so many bytes.
fn shares(bytes: usize) -> (u64, u64) {
    let limits = ValueWork::Bounded.limits().unwrap();
    (limits.scan_work(bytes), limits.scan_texts(bytes))
}

/// A scan with its steps and the work that it counted.
struct Counted {
    scan: Scan,
    steps: Vec<&'static str>,
    work: u64,
}

fn counted(sample: &Sample<'_>, work: ValueWork) -> Counted {
    let mut scratch = Scratch::default();
    // No other limit is hit first.
    let mut budget = budget(u64::MAX);
    let scan = scan(sample, &SIGNATURES, work, &mut scratch, &mut budget);
    Counted {
        scan,
        steps: scratch.steps().to_vec(),
        work: budget.work_used(),
    }
}

/// The bytes that the findings keep of what the patterns matched.
fn kept(scan: &Scan) -> u64 {
    let texts = scan.findings.iter().flat_map(|findings| {
        let patterns = findings.patterns.values().flatten();
        let lists = findings.keywords.iter().chain(&findings.regexes);
        lists.chain(patterns).map(Vec::len)
    });
    u64::try_from(texts.sum::<usize>()).unwrap()
}

/// The bytes of a Base64 text.
fn base64(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut count) = (Vec::new(), 0_u32, 0);
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        bits = (bits << 6 | u32::from(digit)) & 0xFFFF;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from(bits >> count & 0xFF).unwrap());
        }
    }
    out
}

/// A value with what a sample needs.
#[derive(Clone, Debug)]
struct Owned {
    value: Vec<u8>,
    stage: Stage,
    binary: bool,
    split: Option<Split>,
}

impl Owned {
    fn sample(&self) -> Sample<'_> {
        Sample {
            value: &self.value,
            stage: self.stage,
            binary: self.binary,
            split: self.split,
        }
    }
}

/// All values of the golden file `apply`.
fn golden_values() -> Vec<Owned> {
    let path = "../oas-eval/tests/golden/apply.cases.jsonl.gz";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let lines = BufReader::new(GzDecoder::new(File::open(path).unwrap())).lines();
    let values = lines.filter_map(|line| {
        let case: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let stage = match case.get("stage").unwrap().as_str().unwrap() {
            "url" => Stage::Url,
            "referer" => Stage::Referer,
            "header" => Stage::Header,
            "cookie" => Stage::Cookie,
            "url_param" | "body" => Stage::Other,
            // Responses have no switch.
            _ => return None,
        };
        Some(Owned {
            value: base64(case.get("value").unwrap().as_str().unwrap()),
            stage,
            binary: case.get("binary").unwrap().as_bool().unwrap(),
            split: match case.get("split").unwrap().as_str() {
                Some("sem") => Some(Split::Semicolon),
                Some("pipe") => Some(Split::Pipe),
                _ => None,
            },
        })
    });
    let values: Vec<_> = values.collect();
    assert_eq!(values.len(), 18_100);
    values
}

const STAGES: [Stage; 5] = [
    Stage::Url,
    Stage::Referer,
    Stage::Header,
    Stage::Cookie,
    Stage::Other,
];

/// Values that are joined from the ones of `CASES` and from small pieces, some of them repeated.
fn random_values(count: usize, most_repeats: usize) -> Vec<Owned> {
    const PIECES: [&[u8]; 28] = [
        b"/%c0%ae",
        b"/%c1%9c",
        b"%2f",
        b"%g1",
        b"0x41/",
        b"0x2f",
        b"%0a",
        b"[aa]",
        b"\",\"",
        b"\" \"",
        b"//c\n",
        b"\t",
        b"^",
        b"a^",
        b"sele^ct",
        b"=",
        b"--",
        b";",
        b" ",
        b"abcdefghijklmnopq",
        b"file.jpg",
        b"../",
        b"..2f",
        b"/*",
        b"'*",
        b"\\",
        b"%2525",
        b"{a b}",
    ];
    let mut random = Random(31);
    let values = (0..count).map(|_| {
        let mut value = Vec::new();
        for _ in 0..=random.below(6) {
            let piece = if random.below(3) == 0 {
                CASES[random.below(CASES.len())].value
            } else {
                PIECES[random.below(PIECES.len())]
            };
            value.extend(piece.repeat(1 + random.below(most_repeats)));
        }
        Owned {
            value,
            stage: STAGES[random.below(STAGES.len())],
            binary: random.below(8) == 0,
            split: [None, Some(Split::Semicolon), Some(Split::Pipe)][random.below(3)],
        }
    });
    values.collect()
}

/// Values with one repeated unit behind a start that makes many steps run.
fn expensive_values(bytes: usize) -> Vec<Owned> {
    let start =
        b"[aa]'* id //c\n ../..2f \" \" %g1 %c0%ae \"a\",\"b\" 0x41/ /%c1%9c ^sele^ct \t/*%2525";
    let units: [&[u8]; 14] = [
        b"a",
        b"/*",
        b"\\/",
        b"[aa]'/**/",
        b"0x41/",
        b"0x41/%c0%ae%c1%1c^'\"",
        b"%c0%ae",
        b"%25",
        b" .",
        b"{a",
        b"=a ",
        b"\t\"",
        b"^/",
        b"",
    ];
    let mut values = Vec::new();
    for unit in units {
        for start in [&start[..], b""] {
            for split in [None, Some(Split::Semicolon)] {
                let mut value = start.to_vec();
                while !unit.is_empty() && value.len() < bytes {
                    value.extend(unit);
                }
                values.push(Owned {
                    value,
                    stage: Stage::Other,
                    binary: false,
                    split,
                });
            }
        }
    }
    values
}

#[test]
fn the_limits_for_values_are_the_documented_ones() {
    assert_eq!(ValueWork::Unbounded.limits(), None);
    let limits = ValueWork::Bounded.limits().unwrap();
    assert_eq!(limits.request_work, 16_777_216);
    assert_eq!(limits.names_work, 1_048_576);
    assert_eq!(limits.request_texts, 8_388_608);
    assert_eq!(shares(0), (4096, 65_536));
    assert_eq!(shares(10), (4096 + 120, 65_536 + 40));
}

#[test]
fn skipping_a_repeated_text_changes_nothing() {
    let (mut skipped, mut stopped) = (0, 0);
    let golden = golden_values();
    let random = random_values(20_000, 3);
    for owned in golden.iter().chain(&random) {
        let sample = owned.sample();
        let all = counted(&sample, ValueWork::Unbounded);
        let ours = counted(&sample, ValueWork::Bounded);
        assert_eq!(all.scan.outcome, Outcome::Complete);
        assert!(ours.work <= all.work, "{owned:?}");
        if ours.scan.outcome == Outcome::Complete {
            assert_eq!((ours.scan, ours.steps), (all.scan, all.steps), "{owned:?}");
            skipped += usize::from(ours.work < all.work);
        } else {
            stopped += 1;
        }
    }
    assert!(skipped > 1000, "{skipped}");
    assert_eq!(stopped, 0);
}

#[test]
fn a_text_that_two_steps_make_is_searched_once() {
    // Steps 10 and 16 both make `image`.
    let value = b"i\"\"mage";
    let sample = sample(value, Stage::Other, None);
    let all = counted(&sample, ValueWork::Unbounded);
    let ours = counted(&sample, ValueWork::Bounded);
    assert_eq!(ours.steps, ["10 quotes", "16 quotes and space"]);
    // `unescape`, the first pass, and one pass for each step or for both.
    assert_eq!((all.work, ours.work), (7 + 7 + 5 + 5, 7 + 7 + 5));
    assert_eq!((ours.scan, ours.steps), (all.scan, all.steps));
}

#[test]
fn every_value_of_the_golden_files_is_within_its_share() {
    let mut largest = (0.0, String::new());
    for owned in golden_values() {
        let ours = counted(&owned.sample(), ValueWork::Bounded);
        assert_eq!(ours.scan.outcome, Outcome::Complete, "{owned:?}");
        let bytes = owned.value.len();
        assert!(ours.work <= shares(bytes).0, "{owned:?}");
        assert!(kept(&ours.scan) <= shares(bytes).1, "{owned:?}");
        // Shorter values live on the part that does not depend on the length.
        if bytes >= 64 {
            let work = u32::try_from(ours.work).unwrap();
            let quotient = f64::from(work) / f64::from(u32::try_from(bytes).unwrap());
            if quotient > largest.0 {
                largest = (quotient, owned.value.escape_ascii().to_string());
            }
        }
    }
    println!("the largest quotient of work and length: {largest:?}");
    assert!(largest.0 > 1.0 && largest.0 <= 12.0, "{largest:?}");
}

#[test]
fn no_value_costs_more_than_its_share() {
    let mut stopped = 0;
    let values = [
        random_values(1500, 300),
        expensive_values(2_000),
        expensive_values(70_000),
    ];
    for owned in values.iter().flatten() {
        let ours = counted(&owned.sample(), ValueWork::Bounded);
        let most = shares(owned.value.len()).0;
        let context = || owned.value[..owned.value.len().min(200)].escape_ascii();
        assert!(ours.work <= most, "{} {most} {}", ours.work, context());
        if ours.scan.outcome == OVER_THE_LIMIT {
            stopped += 1;
            // Nothing more fitted, so the scan stopped close to its limit.
            assert!(ours.work + 2 * u64::try_from(owned.value.len()).unwrap() + 100 > most);
            // What was found so far stays, and it is no more than without the limit.
            let all = counted(&owned.sample(), ValueWork::Unbounded);
            assert!(all.work > most, "{}", context());
            assert!(all.steps.starts_with(&ours.steps), "{}", context());
        }
    }
    assert!(stopped > 10, "{stopped}");
}

#[test]
fn the_share_of_a_value_does_not_change_the_other_limit() {
    let value = [
        &b"[aa]'* id //c\n ../..2f \" \" %g1"[..],
        &b"/*".repeat(5_000),
    ]
    .concat();
    let sample = sample(&value, Stage::Other, None);
    let full = counted(&sample, ValueWork::Bounded).work;
    for (limit, is_enough) in [(full, true), (full - 1, false)] {
        let mut scratch = Scratch::default();
        let mut budget = budget(limit);
        let result = scan(
            &sample,
            &SIGNATURES,
            ValueWork::Bounded,
            &mut scratch,
            &mut budget,
        );
        assert_eq!(result.outcome == Outcome::Complete, is_enough);
        // The budget can still be used if only the share was used up.
        assert_eq!(budget.work(0).is_ok(), is_enough);
    }
}

/// Values whose patterns match long texts.
fn long_matches(bytes: usize) -> Vec<Vec<u8>> {
    let units: [&[u8]; 6] = [b"a", b" ", b"{a", b"a{b:c}", b"(select a from b)", b"<a "];
    let starts: [&[u8]; 4] = [
        b"",
        b"{a $b ",
        b"1 union select a /* ",
        b"<script {{ ${ <% #{ http:// ;/bin/sh -c ' \" ( $( ` = file:// url( eval( ",
    ];
    let ends: [&[u8]; 2] = [
        b" $a . b }} } %> ' \" ) ` from a.b where c=d -- \n",
        b"/etc/passwd . php \r\n select from into outfile union all .exe </script>}",
    ];
    let mut values = Vec::new();
    for unit in units {
        for start in starts {
            for end in ends {
                values.push([start, &unit.repeat(bytes / unit.len()), end].concat());
            }
        }
    }
    values
}

#[test]
fn a_short_form_is_long_enough_for_every_word_of_the_model() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
    let model = GzDecoder::new(File::open(path).unwrap());
    let model: serde_json::Value = serde_json::from_reader(model).unwrap();
    let words = model.pointer("/waap_scores/keyword_data").unwrap();
    let words = words.as_array().unwrap().iter();
    // Kind 1 is a keyword, the others are pairs.
    let words = words.filter(|word| word.pointer("/value/type").unwrap() == 1);
    let lengths = words.map(|word| word.get("key").unwrap().as_str().unwrap().len());
    assert_eq!(lengths.max(), Some(30));
}

#[test]
fn kept_texts_are_bounded() {
    let mut stopped = 0;
    for value in long_matches(100_000) {
        for stage in [Stage::Url, Stage::Other] {
            let sample = sample(&value, stage, None);
            let all = counted(&sample, ValueWork::Unbounded);
            let ours = counted(&sample, ValueWork::Bounded);
            let start = value[..60].escape_ascii();
            // Of a long text that does not fit, 64 bytes and a space stay.
            let short = ours.scan.findings.iter().flat_map(|findings| {
                let patterns = findings.patterns.values().flatten();
                let lists = findings.keywords.iter().chain(&findings.regexes);
                lists.chain(patterns).filter(|text| text.len() <= 65)
            });
            let short = u64::try_from(short.map(Vec::len).sum::<usize>()).unwrap();
            let most = shares(value.len()).1;
            assert!(kept(&ours.scan) - short <= most, "{start}");
            if ours.scan.outcome != Outcome::Incomplete(LimitKind::Output) {
                continue;
            }
            stopped += 1;
            if ours.steps != all.steps || ours.work > all.work {
                continue;
            }
            // The matches still count: the same patterns, and as many keywords and regexes.
            let (all, ours) = (all.scan.findings.unwrap(), ours.scan.findings.unwrap());
            assert!(ours.patterns.keys().eq(all.patterns.keys()), "{start}");
            assert_eq!(ours.keywords.len(), all.keywords.len(), "{start}");
            assert_eq!(ours.regexes.len(), all.regexes.len(), "{start}");
        }
    }
    assert!(stopped > 5, "{stopped}");
}

#[test]
fn responses_are_searched_as_they_are() {
    let search = |value: &[u8], work: u64| scan_response(value, &SIGNATURES, &mut budget(work));
    // The first keyword is from the list of words, the second one from the list of patterns.
    let value = b"ora-1060";
    let result = search(value, 2 * 8);
    assert_eq!(result.outcome, Outcome::Complete);
    let findings = result.findings.unwrap();
    assert_eq!(findings.keywords, [b"ora-".as_slice(), b"ora-1060"]);
    assert!(findings.regexes.is_empty() && findings.unescaped.is_empty());
    assert_eq!(findings.patterns.len(), 2);

    let stopped = search(value, 2 * 8 - 1);
    assert_eq!(stopped.outcome, OVER_THE_LIMIT);
    assert_eq!(stopped.findings.unwrap().keywords, [b"ora-"]);
    let nothing = Scan {
        findings: None,
        outcome: OVER_THE_LIMIT,
    };
    assert_eq!(search(value, 7), nothing);

    for value in ["ORA-1060", "ora%2d1060", "ora&#45;1060", "a", ""] {
        let result = search(value.as_bytes(), 1000);
        assert_eq!(result.outcome, Outcome::Complete, "{value}");
        assert_eq!(result.findings, None, "{value}");
    }
}
