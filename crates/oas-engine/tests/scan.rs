//! Which steps a scan runs, what they add and what stays after a limit.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::fs::File;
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
