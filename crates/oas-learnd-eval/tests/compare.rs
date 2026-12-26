//! How `compare` counts, with short answers written by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::AtomicBool;

use oas_learnd::storage::StoreError;
use oas_learnd::sync::{Done, SyncError, SyncId, SyncSettings};
use oas_learnd_eval::compare::{Allowed, FileAnswers, Memory, OurCode, Report, compare};
use oas_learnd_eval::generate::Steps;
use serde_json::{Value, json};

const STATE: &str = "T/A/Indicators/Confidence/remote/confidence.data";
const TRUST: &str = "T/A/Indicators/Trust/remote/data.data";
const WAITING: &str = "T/A/Indicators/Confidence/window_1_2/msrv/carry-on.data";

/// A list with one entry for each id.
fn list(entries: &[(&str, &str, &str)]) -> String {
    let mut text = "# A list\n\nAn introduction.\n".to_owned();
    for (id, places, consent) in entries {
        text += &format!(
            "\n## {id}\n\nWhere: {places}\n\nGo: a\n\nRust: b\n\nReason: c\n\nExample: d\n\nConsent: {consent}\n"
        );
    }
    text
}

const GIVEN: &str = "given, D7";

fn all() -> String {
    list(&[
        ("empty-list", "files", GIVEN),
        ("trim-order", "files", GIVEN),
        ("ending-order", "files", GIVEN),
        ("window-overflow", "files", GIVEN),
        ("asset-path", "files, answers", GIVEN),
        ("limits", "files", GIVEN),
    ])
}

fn put(path: &str, value: &Value) -> Value {
    json!({"put": {"path": path, "text": value.to_string()}})
}

fn sync(kind: &str, window: &str) -> Value {
    json!({"sync": {"tenant": "T", "asset": "A", "type": kind, "window": window}})
}

fn report() -> Value {
    sync("Indicators/Confidence", "window_1_1")
}

/// Numbers the steps of sequence 1.
fn steps(steps: &[Value]) -> String {
    let mut text = String::new();
    for (number, step) in steps.iter().enumerate() {
        let mut line = json!({"id": 1, "step": number});
        for (name, value) in step.as_object().unwrap() {
            line[name] = value.clone();
        }
        text += &format!("{line}\n");
    }
    text
}

fn wrote(files: &[(&str, Value)]) -> Value {
    let files = files
        .iter()
        .map(|(path, value)| json!([path, "plain", value]));
    let files: Vec<_> = files.collect();
    json!({"error": "", "locked": true, "written": files})
}

fn one(step: usize, answer: &Value) -> String {
    format!(
        "{}\n",
        json!({"id": 1, "step": step, "runs": 8, "answers": [answer]})
    )
}

fn check(steps: &str, go: &str, ours: &str, allow: &str) -> Report {
    let allowed = Allowed::read(allow).unwrap();
    let mut ours = FileAnswers::new(ours.as_bytes());
    compare(steps.as_bytes(), go.as_bytes(), &mut ours, &allowed).unwrap()
}

/// One report with these files in the answers.
fn files(go: &[(&str, Value)], ours: &[(&str, Value)]) -> Report {
    check(
        &steps(&[report()]),
        &one(0, &wrote(go)),
        &one(0, &wrote(ours)),
        &all(),
    )
}

fn state(levels: &Value) -> Value {
    json!({"version": 1, "confidence_set": [], "confidence_levels": levels, "last_window": 13})
}

fn level(level: &Value) -> Value {
    state(&json!([{"key": "k", "value": [{"key": "x", "value": level}]}]))
}

// --- values ---

#[test]
fn a_level_that_differs_by_one_bit_is_reported() {
    let same = files(
        &[(STATE, level(&json!(25)))],
        &[(STATE, level(&json!(25.0)))],
    );
    assert_eq!((same.equal.sequences, same.exit_code()), (1, 0));
    for (go, ours) in [
        ("50.000000000000014", "50.00000000000001"),
        ("0", "-0"),
        ("0", "-0.0"),
        ("1e-7", "1.0000000000000001e-7"),
    ] {
        let value = |text: &str| level(&serde_json::from_str(text).unwrap());
        let report = files(&[(STATE, value(go))], &[(STATE, value(ours))]);
        assert_eq!((report.unexplained.sequences, report.exit_code()), (1, 3));
        let place = &report.places[0];
        assert_eq!((place.sequence, place.step), (1, 0));
        assert_eq!(place.file.as_deref(), Some(STATE));
        assert_eq!(place.at, "confidence_levels[0].value[0].value");
        assert!(report.to_string().contains("sequence 1 step 0"));
    }
}

#[test]
fn the_order_of_keys_and_sources_does_not_count() {
    let go = json!({"logger": [
        {"key": "a", "value": [{"key": "x", "value": ["1", "2"]}, {"key": "y", "value": []}]},
        {"key": "b", "value": []}]});
    let ours = json!({"logger": [
        {"value": [], "key": "b"},
        {"key": "a", "value": [{"key": "y", "value": []}, {"key": "x", "value": ["2", "1"]}]}]});
    assert_eq!(
        files(&[(TRUST, go.clone())], &[(TRUST, ours)]).exit_code(),
        0
    );
    // an element that is there twice is not the same as once
    let twice = json!({"logger": [
        {"key": "a", "value": [{"key": "x", "value": ["1", "2", "2"]}, {"key": "y", "value": []}]},
        {"key": "b", "value": []}]});
    assert_eq!(files(&[(TRUST, go)], &[(TRUST, twice)]).exit_code(), 3);

    // the windows of the scanners have an order, and so have the answers for keys and numbers
    let path = "T/A/ScannersDetector/remote/state.data";
    let windows = |first: &str, second: &str| json!({"LastMonitors": [{"Monitor": {first: {}}}, {"Monitor": {second: {}}}]});
    let report = files(&[(path, windows("1", "2"))], &[(path, windows("2", "1"))]);
    assert_eq!(report.exit_code(), 3);
    let never = steps(&[json!({"never": ["a", "b"]})]);
    let go = one(0, &json!({"value": [true, false]}));
    let ours = one(0, &json!({"value": [false, true]}));
    assert_eq!(check(&never, &go, &go, &all()).exit_code(), 0);
    assert_eq!(check(&never, &go, &ours, &all()).exit_code(), 3);
}

#[test]
fn an_error_counts_only_as_empty_or_not() {
    let answer = |error: &str| one(0, &json!({"error": error, "locked": false, "written": []}));
    let steps = steps(&[report()]);
    assert_eq!(
        check(&steps, &answer("a"), &answer("b"), &all()).exit_code(),
        0
    );
    assert_eq!(
        check(&steps, &answer("a"), &answer(""), &all()).exit_code(),
        3
    );
}

#[test]
fn a_file_that_only_one_side_wrote_is_reported() {
    let file = (STATE, level(&json!(25)));
    for (go, ours) in [(vec![file.clone()], vec![]), (vec![], vec![file])] {
        let report = files(&go, &ours);
        assert_eq!(report.exit_code(), 3);
        assert_eq!(report.places[0].file.as_deref(), Some(STATE));
    }
}

// --- several answers of Go ---

fn in_runs(runs: &[u32], level_of_x: u32) -> Value {
    let mut answer = wrote(&[(STATE, level(&json!(level_of_x)))]);
    answer["in"] = json!(runs);
    answer
}

fn line(step: usize, answers: &[Value]) -> String {
    format!(
        "{}\n",
        json!({"id": 1, "step": step, "runs": 8, "answers": answers})
    )
}

#[test]
fn one_of_several_answers_of_go_is_enough() {
    let steps = steps(&[report(), report(), report(), report(), report()]);
    let ours = |second: u32, fourth: u32| {
        let same = |step| one(step, &wrote(&[(STATE, level(&json!(1)))]));
        same(0)
            + &same(1)
            + &one(2, &wrote(&[(STATE, level(&json!(second)))]))
            + &same(3)
            + &one(4, &wrote(&[(STATE, level(&json!(fourth)))]))
    };
    let same = |step| one(step, &wrote(&[(STATE, level(&json!(1)))]));
    let go = same(0)
        + &same(1)
        + &line(2, &[in_runs(&[0, 1, 2, 3], 10), in_runs(&[4, 5, 6, 7], 20)])
        + &same(3)
        + &line(4, &[in_runs(&[0, 1, 2, 3], 30), in_runs(&[4, 5, 6, 7], 40)]);
    for (second, fourth) in [(10, 30), (20, 40)] {
        let report = check(&steps, &go, &ours(second, fourth), &all());
        assert_eq!(report.order_dependent.sequences, 1);
        assert_eq!(report.order_dependent.windows, 5);
        assert_eq!(report.exit_code(), 0);
    }
    // step 2 from one run and step 4 from another one
    for (second, fourth) in [(10, 40), (20, 30), (10, 50)] {
        let report = check(&steps, &go, &ours(second, fourth), &all());
        assert_eq!((report.unexplained.sequences, report.exit_code()), (1, 3));
    }
    // a file with several answers is equal to itself
    assert_eq!(check(&steps, &go, &go, &all()).exit_code(), 0);
}

#[test]
fn a_missing_answer_makes_the_run_incomplete() {
    let steps_text = steps(&[report(), report()]);
    let answer = wrote(&[]);
    let both = one(0, &answer) + &one(1, &answer);
    assert_eq!(check(&steps_text, &both, &both, &all()).exit_code(), 0);
    for missing in ["".to_owned(), one(0, &answer), one(1, &answer)] {
        assert_eq!(check(&steps_text, &missing, &both, &all()).exit_code(), 2);
        assert_eq!(check(&steps_text, &both, &missing, &all()).exit_code(), 2);
    }
    // answers that belong to no step
    let more = both.clone() + &one(2, &answer);
    assert_eq!(check(&steps_text, &more, &both, &all()).exit_code(), 2);
    let other = both.clone() + &one(0, &answer).replace("\"id\":1", "\"id\":2");
    assert_eq!(check(&steps_text, &other, &both, &all()).exit_code(), 2);

    // fewer runs than the sequence asks for, and runs without an answer
    let more_runs = steps(&[json!({"start": {"runs": 64}}), report()]);
    let few = one(1, &answer);
    let enough = few.replace("\"runs\":8", "\"runs\":64");
    assert_eq!(check(&more_runs, &enough, &few, &all()).exit_code(), 0);
    assert_eq!(check(&more_runs, &few, &few, &all()).exit_code(), 2);
    let single = steps(&[report()]);
    let hole = line(0, &[in_runs(&[0, 1, 2], 1), in_runs(&[4, 5, 6, 7], 2)]);
    let report = check(&single, &hole, &one(0, &answer), &all());
    assert_eq!((report.incomplete.sequences, report.exit_code()), (1, 2));
}

#[test]
fn a_line_with_too_many_runs_is_refused() {
    let steps_text = steps(&[report()]);
    let answer = one(0, &wrote(&[]));
    let read = |runs: &str| {
        let go = answer.replace("\"runs\":8", &format!("\"runs\":{runs}"));
        let allowed = Allowed::read(&all()).unwrap();
        let mut ours = FileAnswers::new(answer.as_bytes());
        compare(steps_text.as_bytes(), go.as_bytes(), &mut ours, &allowed)
    };
    assert_eq!(read("10000").unwrap().exit_code(), 0);
    assert!(read("10001").is_err());
    assert!(read("0").is_err());
}

// --- entries ---

#[test]
fn null_and_an_empty_list_differ_unless_listed() {
    let trust = |empty: &Value| {
        json!({"logger": [{"key": "a", "value": empty},
            {"key": "b", "value": [{"key": "x", "value": empty}, {"key": "y", "value": ["1"]}]}]})
    };
    let waiting = |empty: &Value| json!({"window_logger": [{"key": "a", "value": empty}]});
    for (path, go, ours) in [
        (TRUST, trust(&Value::Null), trust(&json!([]))),
        (WAITING, waiting(&Value::Null), waiting(&json!([]))),
    ] {
        let report = files(&[(path, go.clone())], &[(path, ours.clone())]);
        assert_eq!((report.listed.sequences, report.exit_code()), (1, 0));
        assert_eq!(report.entries["empty-list"], 1);
        // the other way round, and with another difference
        assert_eq!(files(&[(path, ours)], &[(path, go.clone())]).exit_code(), 3);
        let other = files(&[(path, go)], &[(path, json!({"logger": []}))]);
        assert_eq!(other.exit_code(), 3);
    }
    // nowhere else: not the whole list, and not in a state of the levels
    let report = files(
        &[(TRUST, json!({"logger": null}))],
        &[(TRUST, json!({"logger": []}))],
    );
    assert_eq!(report.exit_code(), 3);
    let empty = |value: &Value| state(&json!([{"key": "k", "value": value}]));
    let report = files(
        &[(STATE, empty(&Value::Null))],
        &[(STATE, empty(&json!([])))],
    );
    assert_eq!(report.exit_code(), 3);
}

/// A report after a state, with the state that both sides write.
fn after(before: &Value, go: &Value, ours: &Value) -> Report {
    check(
        &steps(&[put(STATE, before), report()]),
        &one(1, &wrote(&[(STATE, go.clone())])),
        &one(1, &wrote(&[(STATE, ours.clone())])),
        &all(),
    )
}

fn levels(key: &str, values: &[(&str, f64)]) -> Value {
    let values: Vec<_> = values
        .iter()
        .map(|(value, level)| json!({"key": value, "value": level}))
        .collect();
    json!([{"key": key, "value": values}])
}

#[test]
fn trim_order_explains_a_higher_level_in_a_group_of_white_space() {
    let with = |spaced: f64, plain: f64, other: f64| {
        state(&levels("k", &[(" a", spaced), ("a", plain), ("x", other)]))
    };
    let before = with(50.0, 20.0, 5.0);
    let report = after(&before, &with(50.0, 20.0, 5.0), &with(50.0, 50.0, 5.0));
    assert_eq!((report.listed.sequences, report.exit_code()), (1, 0));
    assert_eq!(report.entries["trim-order"], 1);
    // ours is the lower one, another level differs too, or the state had no such group
    for (before, go, ours) in [
        (&before, with(50.0, 50.0, 5.0), with(50.0, 20.0, 5.0)),
        (&before, with(50.0, 20.0, 5.0), with(50.0, 50.0, 6.0)),
        (
            &state(&levels("k", &[("a", 20.0)])),
            with(50.0, 20.0, 5.0),
            with(50.0, 50.0, 5.0),
        ),
    ] {
        assert_eq!(after(before, &go, &ours).exit_code(), 3);
    }
    // the learned set differs too
    let mut learned = with(50.0, 100.0, 5.0);
    learned["confidence_set"] = json!([{"key": "k", "value": {"first": ["a"], "second": 0}}]);
    assert_eq!(
        after(&before, &with(50.0, 20.0, 5.0), &learned).exit_code(),
        3
    );
}

#[test]
fn trim_order_uses_the_state_that_was_read() {
    let with = |plain: f64| state(&levels("k", &[(" a", 50.0), ("a", plain)]));
    // the group is in a state that an earlier report has written
    let steps_text = steps(&[report(), report()]);
    let go = one(0, &wrote(&[(STATE, with(20.0))])) + &one(1, &wrote(&[(STATE, with(20.0))]));
    let ours = one(0, &wrote(&[(STATE, with(20.0))])) + &one(1, &wrote(&[(STATE, with(50.0))]));
    assert_eq!(check(&steps_text, &go, &ours, &all()).exit_code(), 0);
    // a state of version 0 gives way to that of the agent
    let own = json!({"confidence_set": [], "confidence_levels": []});
    let agent = "T/A/Indicators/Confidence/processed/confidence.data";
    let steps_text = steps(&[put(STATE, &own), put(agent, &with(20.0)), report()]);
    let go = one(2, &wrote(&[(STATE, with(20.0))]));
    let ours = one(2, &wrote(&[(STATE, with(50.0))]));
    assert_eq!(check(&steps_text, &go, &ours, &all()).exit_code(), 0);
}

#[test]
fn ending_order_explains_a_higher_level_of_a_key_with_two_endings() {
    let with = |key: &str, level: f64| state(&levels(key, &[("x", level)]));
    let key = "url#/a.html.#base64";
    let report = after(&with(key, 0.0), &with(key, 0.0), &with(key, 50.0));
    assert_eq!((report.listed.sequences, report.exit_code()), (1, 0));
    assert_eq!(report.entries["ending-order"], 1);
    let lower = after(&with(key, 0.0), &with(key, 50.0), &with(key, 0.0));
    assert_eq!(lower.exit_code(), 3);
    for one_ending in ["url#/a.html", "url#/a", "url#/a.html.x"] {
        let report = after(
            &with(one_ending, 0.0),
            &with(one_ending, 0.0),
            &with(one_ending, 50.0),
        );
        assert_eq!(report.exit_code(), 3);
    }
}

#[test]
fn window_overflow_explains_one_more_file_with_data_that_waits() {
    let large = "window_9223372036854775807_1";
    let waits = "T/A/Indicators/Confidence/window_0_-10/msrv/carry-on.data";
    let without = json!({"version": 1, "confidence_set": [], "confidence_levels": []});
    let with = state(&json!([]));
    let run = |before: &Value, window: &str, extra: &str, ours: &Value| {
        let go = wrote(&[
            (STATE, without.clone()),
            (extra, json!({"window_logger": []})),
        ]);
        check(
            &steps(&[put(STATE, before), sync("Indicators/Confidence", window)]),
            &one(1, &go),
            &one(1, &wrote(&[(STATE, ours.clone())])),
            &all(),
        )
    };
    let report = run(&without, large, waits, &without);
    assert_eq!((report.listed.sequences, report.exit_code()), (1, 0));
    assert_eq!(report.entries["window-overflow"], 1);
    // a state with its last window, a window with a number, another file, another difference
    assert_eq!(run(&with, large, waits, &without).exit_code(), 3);
    assert_eq!(run(&without, "window_1_1", waits, &without).exit_code(), 3);
    assert_eq!(run(&without, "remote", waits, &without).exit_code(), 3);
    assert_eq!(run(&without, large, "T/A/x", &without).exit_code(), 3);
    assert_eq!(run(&without, large, waits, &with).exit_code(), 3);
}

/// Our code for the asset with a file for each report, in place of the job.
struct Writes(fn(&str) -> &'static str);

impl oas_learnd_eval::compare::Job for Writes {
    fn run(
        &self,
        id: &SyncId,
        storage: &Memory,
        _: &SyncSettings,
        _: &AtomicBool,
    ) -> Result<Done, SyncError> {
        let asset = match id.asset.as_str() {
            "a%252Fb" => "a%2Fb", // decoded once
            "a%2Fb" => "a/b",
            other => other,
        };
        let path = format!("T/{asset}/Indicators/Confidence/remote/confidence.data");
        storage.store(path.as_bytes(), (self.0)(&id.asset).as_bytes())?;
        Ok(Done::Learned)
    }
}

#[test]
fn asset_path_needs_the_same_answers_as_for_a_plain_asset() {
    let run = |asset: &str, ours: fn(&str) -> &'static str| {
        let sync = json!({"sync": {"tenant": "T", "asset": asset, "type": "Indicators/Confidence",
            "window": "window_1_1"}});
        let go = one(0, &wrote(&[("T/a", json!({}))]));
        let mut code = OurCode::with(Writes(ours));
        let allowed = Allowed::read(&all()).unwrap();
        compare(
            steps(&[sync]).as_bytes(),
            go.as_bytes(),
            &mut code,
            &allowed,
        )
        .unwrap()
    };
    for asset in ["a+b", "a&b", "a#b", "a b", "a%252Fb"] {
        let report = run(asset, |_| "{\"version\":1}");
        assert_eq!((report.listed.sequences, report.exit_code()), (1, 0));
        assert_eq!(report.entries["asset-path"], 1);
    }
    // our answer depends on the asset, or its name is an ordinary one
    let depends: fn(&str) -> &'static str = |asset| if asset == "A" { "{}" } else { "[]" };
    assert_eq!(run("a+b", depends).exit_code(), 3);
    assert_eq!(run("a%2Fb", |_| "{\"version\":1}").exit_code(), 3);
    assert_eq!(run("ab", |_| "{\"version\":1}").exit_code(), 3);
}

#[test]
fn asset_path_is_not_tested_with_a_file_of_answers() {
    let sync = json!({"sync": {"tenant": "T", "asset": "a+b", "type": "Indicators/Confidence",
        "window": "window_1_1"}});
    let go = one(0, &wrote(&[]));
    let ours = one(0, &wrote(&[("T/a+b/x", json!({}))]));
    let report = check(&steps(&[sync]), &go, &ours, &all());
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.not_tested["asset-path"], 1);
    assert!(!report.entries.contains_key("asset-path"));
}

#[test]
fn an_entry_without_consent_ends_with_4() {
    let go = one(
        0,
        &wrote(&[(TRUST, json!({"logger": [{"key": "a", "value": null}]}))]),
    );
    let ours = one(
        0,
        &wrote(&[(TRUST, json!({"logger": [{"key": "a", "value": []}]}))]),
    );
    let steps_text = steps(&[report()]);
    let open = list(&[("empty-list", "files", "open")]);
    assert_eq!(check(&steps_text, &go, &ours, &open).exit_code(), 4);
    // an open entry that is not used changes nothing
    assert_eq!(check(&steps_text, &go, &go, &open).exit_code(), 0);
    let given = list(&[("empty-list", "answers, files", "given, name, 2026-12-31")]);
    assert_eq!(check(&steps_text, &go, &ours, &given).exit_code(), 0);
}

#[test]
fn an_entry_that_is_missing_in_the_file_explains_nothing() {
    let go = one(
        0,
        &wrote(&[(TRUST, json!({"logger": [{"key": "a", "value": null}]}))]),
    );
    let ours = one(
        0,
        &wrote(&[(TRUST, json!({"logger": [{"key": "a", "value": []}]}))]),
    );
    let steps_text = steps(&[report()]);
    for text in [
        list(&[]),
        list(&[("trim-order", "files", GIVEN), ("limits", "files", GIVEN)]),
        list(&[("empty-list", "answers", GIVEN)]), // for another place
    ] {
        assert_eq!(check(&steps_text, &go, &ours, &text).exit_code(), 3);
    }
}

// --- the program ---

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn directory(name: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn program(steps: &Path, oracle: &Path, allow: &Path, answers: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oas-learnd-eval"));
    command.arg("compare").arg("--steps").arg(steps);
    command
        .arg("--oracle")
        .arg(oracle)
        .arg("--allow")
        .arg(allow);
    if let Some(answers) = answers {
        command.arg("--answers").arg(answers);
    }
    command.output().unwrap()
}

#[test]
fn a_wrong_level_ends_with_3() {
    let small = root().join("tools/learnd-oracle/small");
    let steps = small.join("01-all-sources.steps.jsonl");
    let answers = small.join("01-all-sources.answers.jsonl");
    let allow = root().join("docs/learnd/differences.md");
    let good = program(&steps, &answers, &allow, Some(&answers));
    assert_eq!(good.status.code(), Some(0));

    let text = fs::read_to_string(&answers).unwrap();
    assert!(text.contains("\"value\":25}"));
    let wrong = directory("wrong-level").join("answers.jsonl");
    fs::write(&wrong, text.replace("\"value\":25}", "\"value\":24}")).unwrap();
    let bad = program(&steps, &answers, &allow, Some(&wrong));
    assert_eq!(bad.status.code(), Some(3));
    let output = String::from_utf8(bad.stdout).unwrap();
    assert!(output.contains("sequence 1 step 2"), "{output}");
}

#[test]
fn a_list_in_another_form_ends_with_1() {
    let good = all();
    assert!(Allowed::read(&good).is_ok());
    let bad = [
        (
            "a word for a place",
            good.replacen("Where: files", "Where: file", 1),
        ),
        (
            "no space after the comma",
            good.replacen("files, answers", "files,answers", 1),
        ),
        (
            "an id twice",
            good.clone() + &list(&[("limits", "files", GIVEN)])[27..],
        ),
        (
            "an id in capitals",
            good.replacen("## limits", "## Limits", 1),
        ),
        ("a line that is missing", good.replacen("Go: a\n\n", "", 1)),
        (
            "another order",
            good.replacen("Go: a\n\nRust: b", "Rust: b\n\nGo: a", 1),
        ),
        ("no empty line", good.replacen("Go: a\n\n", "Go: a\n", 1)),
        (
            "a text on two lines",
            good.replacen("Go: a\n", "Go: a\nb\n", 1),
        ),
        ("an empty text", good.replacen("Go: a\n", "Go: \n", 1)),
        ("another consent", good.replacen("given, D7", "yes", 1)),
        (
            "a consent of nobody",
            good.replacen("given, D7", "given, ", 1),
        ),
        (
            "a consent without a date",
            good.replacen("given, D7", "given, name", 1),
        ),
        ("more at the end", good.clone() + "\nmore\n"),
    ];
    let small = root().join("tools/learnd-oracle/small");
    let steps = small.join("01-all-sources.steps.jsonl");
    let file = directory("list").join("list.md");
    for (name, text) in bad {
        assert!(Allowed::read(&text).is_err(), "{name}");
        fs::write(&file, text).unwrap();
        // the answers are never read: this file does not exist
        let output = program(&steps, Path::new("missing"), &file, None);
        assert_eq!(output.status.code(), Some(1), "{name}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("list.md"), "{name}: {error}");
    }
}

#[test]
#[ignore = "needs task 12"]
fn the_small_sequences_are_equal() {
    let small = root().join("tools/learnd-oracle/small");
    let allow = root().join("docs/learnd/differences.md");
    for name in ["01-all-sources", "02-half-of-the-sources", "03-first-sync"] {
        let steps = small.join(format!("{name}.steps.jsonl"));
        let answers = small.join(format!("{name}.answers.jsonl"));
        let output = program(&steps, &answers, &allow, None);
        assert_eq!(output.status.code(), Some(0), "{name}");
    }
}

// --- our answers ---

/// Reads the state and the files of the window, and fails if there is no file.
struct Reads;

impl oas_learnd_eval::compare::Job for Reads {
    fn run(
        &self,
        id: &SyncId,
        storage: &Memory,
        _: &SyncSettings,
        _: &AtomicBool,
    ) -> Result<Done, SyncError> {
        let base = format!("T/A/{}", "Indicators/Confidence");
        let state = format!("{base}/remote/confidence.data");
        match storage.load(state.as_bytes()) {
            Ok(_) | Err(StoreError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let files = storage.names(format!("{base}/{}/", id.window).as_bytes())?;
        if files.is_empty() {
            return Err(SyncError::NoFiles);
        }
        for file in files {
            storage.load(&file)?;
        }
        storage.store(state.as_bytes(), b"{}")?;
        Ok(Done::Learned)
    }
}

/// `error` is empty, `locked`, and the number of files, for each report.
fn answers(actions: &[Value]) -> Vec<(bool, bool, usize)> {
    let text = steps(actions);
    let sequence = Steps::new(text.as_bytes()).next().unwrap().unwrap();
    let answers = OurCode::with(Reads).run(&sequence);
    let answers = answers.into_iter().map(|(_, answer)| {
        (
            answer.error.unwrap().is_empty(),
            answer.locked.unwrap(),
            answer.written.unwrap().len(),
        )
    });
    answers.collect()
}

#[test]
fn the_error_of_a_first_sync_is_empty_and_keeps_the_lock() {
    let file = put(
        "T/A/Indicators/Confidence/window_1_1/agent/data.data",
        &json!({}),
    );
    let state = put(STATE, &json!({}));
    let fault =
        |path: &str, kind: &str| json!({"fault": {"on": "get", "path": path, "kind": kind}});
    let wait = |seconds: u32| json!({"wait": {"seconds": seconds}});
    // no state: the error is only in the log, and the lock stays until its end
    assert_eq!(
        answers(&[
            report(),
            file.clone(),
            report(),
            wait(299),
            report(),
            wait(1),
            report()
        ]),
        [
            (true, true, 0),
            (true, true, 0),
            (true, true, 0),
            (true, true, 1)
        ]
    );
    // also if the state is gone only for this report
    assert_eq!(
        answers(&[state.clone(), fault(STATE, "missing"), report()]),
        [(true, true, 0)]
    );
    // with a state, or if it cannot be read, the report is an error and can come again
    assert_eq!(
        answers(&[state, report(), file.clone(), report()]),
        [(false, false, 0), (true, true, 1)]
    );
    assert_eq!(
        answers(&[file, fault(STATE, "error"), report(), report()]),
        [(false, false, 0), (true, true, 1)]
    );
}

#[test]
fn a_sync_that_finds_its_lock_uses_up_the_faults() {
    let file = put(
        "T/A/Indicators/Confidence/window_1_1/agent/data.data",
        &json!({}),
    );
    let fault = json!({"fault": {"on": "put", "path": STATE, "kind": "error"}});
    let wait = json!({"wait": {"seconds": 300}});
    assert_eq!(
        answers(&[file, report(), fault, report(), wait, report()]),
        [(true, true, 1), (true, true, 0), (true, true, 1)]
    );
}

#[test]
fn the_storage_in_memory_lists_like_the_real_one() {
    let storage = Memory::default();
    for name in [
        "T/A/remote2/x",
        "T/A/remote/x",
        "T/a.b",
        "T/a/x.1",
        "T/a/x/y",
        "file",
    ] {
        storage.store(name.as_bytes(), b"").unwrap();
    }
    let list = |prefix: &str| -> Vec<String> {
        let names = storage.names(prefix.as_bytes()).unwrap();
        names
            .into_iter()
            .map(|n| String::from_utf8(n).unwrap())
            .collect()
    };
    let all = [
        "T/A/remote/x",
        "T/A/remote2/x",
        "T/a/x/y",
        "T/a/x.1",
        "T/a.b",
        "file",
    ];
    for root in ["", ".", "./", "T/..", "T/../"] {
        assert_eq!(list(root), all, "{root}");
    }
    assert_eq!(list("T/A/remote"), ["T/A/remote/x", "T/A/remote2/x"]);
    assert_eq!(list("T/A/remote/"), ["T/A/remote/x"]);
    assert_eq!(list("T//a"), ["T/a/x/y", "T/a/x.1", "T/a.b"]);
    assert_eq!(list("./T/./a/"), ["T/a/x/y", "T/a/x.1"]);
    assert_eq!(list("T/x"), [""; 0]);
    assert_eq!(list("file/"), [""; 0]);
    for outside in ["../", "T/../../x", ".unfinished/x"] {
        assert!(storage.names(outside.as_bytes()).is_err(), "{outside}");
    }
    // a directory is no file, and nothing is below a file
    assert_eq!(storage.load(b"T/x"), Err(StoreError::NotFound));
    assert!(matches!(storage.load(b"T/A"), Err(StoreError::Io(_))));
    assert!(storage.store(b"T/A", b"").is_err());
    assert!(storage.store(b"file/x", b"").is_err());
}

// --- records of `play` ---

#[test]
fn records_of_play_are_compared_by_their_texts() {
    let steps_text = steps(&[put("T/A/x", &json!({})), report()]);
    let record = |body: &str, tree: &Value| {
        let request = |step: u32, request: &str, body: &str| {
            json!({"id": 1, "step": step, "request": request, "status": 200,
                "content_type": "application/json; charset=UTF-8", "body": body})
        };
        format!(
            "{}\n{}\n{}\n{}\n",
            request(0, "PUT /api/T/A/x", ""),
            request(1, "POST /api/sync", ""),
            json!({"id": 1, "step": 1, "tree": [["T/A/x", "plain", tree]]}),
            request(1, "GET /api/?list-type=2&prefix=T/A/remote", body),
        )
    };
    let entry = |time: &str, key: &str| {
        format!("<Contents><Key>{key}</Key><LastModified>{time}</LastModified></Contents>")
    };
    let go = record(&entry("2026-01-02T03:04:05Z", "T/A/x"), &json!([1, 2]));
    let later = record(&entry("2027-01-02T03:04:05Z", "T/A/x"), &json!([2, 1]));
    assert_eq!(check(&steps_text, &go, &later, &all()).exit_code(), 0);
    let other = record(&entry("2026-01-02T03:04:05Z", "T/A/y"), &json!([1, 2]));
    let report = check(&steps_text, &go, &other, &all());
    assert_eq!((report.unexplained.sequences, report.exit_code()), (1, 3));
    assert_eq!(report.places[0].step, 1);
    let tree = record(&entry("2026-01-02T03:04:05Z", "T/A/x"), &json!([1, 3]));
    assert_eq!(check(&steps_text, &go, &tree, &all()).exit_code(), 3);
    let short: String = go.lines().take(3).map(|line| format!("{line}\n")).collect();
    assert_eq!(check(&steps_text, &go, &short, &all()).exit_code(), 2);

    for (a, b, code) in [
        (
            "{\"Timestamp\":\"1\",\"Code\":\"500\"}",
            "{\"Timestamp\":\"23\",\"Code\":\"500\"}",
            0,
        ),
        ("{\"referenceId\":\"\"}", "{\"referenceId\":\"x\"}", 0),
        ("{\"uptime\":\"1s\"}", "{\"uptime\":\"2s\"}", 0),
        ("{\"Code\":\"400\"}", "{\"Code\":\"500\"}", 3),
        ("{\"a\":1,\"b\":2}", "{\"b\":2,\"a\":1}", 3),
    ] {
        let (a, b) = (record(a, &json!({})), record(b, &json!({})));
        assert_eq!(check(&steps_text, &a, &b, &all()).exit_code(), code);
    }
}
