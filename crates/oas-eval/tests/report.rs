mod common;

use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

use common::{case_line, oas_eval, read_request, replay, scratch, serve, status};
use oas_eval::report::{Outcome, Report, Tally};
use serde_json::json;

fn micros(value: u64) -> Duration {
    Duration::from_micros(value)
}

fn five_cases() -> String {
    (1..=5).map(|id| case_line(id, "sqli", "/")).collect()
}

#[test]
fn errors_are_not_counted_as_passed() {
    let mut tally = Tally::default();
    tally.record("sqli", Outcome::Passed(micros(10)));
    tally.record("sqli", Outcome::Error);
    tally.record("sqli", Outcome::Blocked(micros(20)));
    let report = tally.finish(true);
    let count = &report.classes["sqli"];
    assert_eq!((count.sent, count.blocked, count.errors), (3, 1, 1));
    assert_eq!(count.blocked_percent(), Some(50.0));
}

#[test]
fn a_class_without_answers_has_no_rate() {
    let mut tally = Tally::default();
    tally.record("xss", Outcome::Error);
    assert_eq!(tally.finish(true).classes["xss"].blocked_percent(), None);
}

#[test]
fn only_a_run_with_all_answers_is_complete() {
    let run = |outcomes: &[Outcome], all_read| {
        let mut tally = Tally::default();
        for outcome in outcomes {
            tally.record("a", *outcome);
        }
        tally.finish(all_read).complete
    };
    let passed = Outcome::Passed(micros(1));
    assert!(run(&[passed], true));
    assert!(!run(&[passed], false));
    assert!(!run(&[passed, Outcome::Error], true));
    assert!(!run(&[], true), "nothing was measured");
}

#[test]
fn latency_covers_every_answer_of_every_class() {
    let mut tally = Tally::default();
    for value in (1..=100).rev() {
        let class = if value % 2 == 0 { "a" } else { "b" };
        tally.record(class, Outcome::Passed(micros(value)));
    }
    let report = tally.finish(true);
    assert_eq!((report.p50_us, report.p99_us), (50, 99));

    let mut one = Tally::default();
    one.record("a", Outcome::Blocked(micros(7)));
    let report = one.finish(true);
    assert_eq!((report.p50_us, report.p99_us), (7, 7));
}

#[test]
fn the_text_says_when_a_run_is_incomplete() {
    let mut tally = Tally::default();
    tally.record("sqli", Outcome::Blocked(micros(7)));
    assert!(!tally.finish(true).to_string().contains("incomplete"));
    assert!(Report::default().to_string().contains("incomplete"));
}

#[test]
fn an_interrupted_run_is_incomplete() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut reader = BufReader::new(listener.accept().unwrap().0);
        for _ in 0..2 {
            read_request(&mut reader, 0).unwrap();
            reader.get_mut().write_all(&status(403)).unwrap();
        }
    });
    let run = replay(
        "an_interrupted_run_is_incomplete",
        &url,
        five_cases().as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(2), "{}", run.stderr);
    assert_eq!(run.report["complete"], json!(false));
    assert_eq!(
        run.report["classes"]["sqli"],
        json!({"sent": 5, "blocked": 2, "errors": 3})
    );
    assert!(run.stdout.contains("incomplete"), "{}", run.stdout);
}

#[test]
fn a_whole_run_is_complete() {
    let (url, _requests) = serve(|number, _| Some(status(if number == 1 { 403 } else { 200 })));
    let cases =
        case_line(1, "sqli", "/") + &case_line(2, "sqli", "/") + &case_line(3, "legit", "/");
    let run = replay("a_whole_run_is_complete", &url, cases.as_bytes(), &[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["complete"], json!(true));
    assert_eq!(
        run.report["classes"],
        json!({
            "legit": {"sent": 1, "blocked": 0, "errors": 0},
            "sqli": {"sent": 2, "blocked": 1, "errors": 0}
        })
    );
    assert!(run.report["p50_us"].as_u64().unwrap() > 0);
    assert!(run.report["p99_us"].as_u64() >= run.report["p50_us"].as_u64());
}

#[test]
fn a_broken_case_file_makes_the_run_incomplete() {
    let (url, _requests) = serve(|_, _| Some(status(200)));
    let cases = case_line(1, "a", "/") + "{\n" + &case_line(3, "a", "/");
    let run = replay(
        "a_broken_case_file_makes_the_run_incomplete",
        &url,
        cases.as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(2));
    assert_eq!(run.report["complete"], json!(false));
    assert_eq!(run.report["classes"]["a"]["sent"], json!(1));
    assert!(run.stderr.contains("line 2: "), "{}", run.stderr);
}

#[test]
fn a_server_error_is_no_verdict() {
    let (url, _requests) = serve(|_, _| Some(status(502)));
    let run = replay(
        "a_server_error_is_no_verdict",
        &url,
        case_line(1, "a", "/").as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(2));
    assert_eq!(
        run.report["classes"]["a"],
        json!({"sent": 1, "blocked": 0, "errors": 1})
    );
    assert!(run.stderr.contains("502"), "{}", run.stderr);
}

#[test]
fn a_dead_target_ends_the_run_early() {
    let url = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let cases: String = (1..=100).map(|id| case_line(id, "a", "/")).collect();
    let run = replay(
        "a_dead_target_ends_the_run_early",
        &url,
        cases.as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(2));
    assert_eq!(run.report["classes"]["a"]["sent"], json!(20));
    assert!(run.stderr.contains("20 errors in a row"), "{}", run.stderr);
}

/// A killed run must not leave the report of an earlier run behind.
#[test]
fn the_report_is_incomplete_while_the_run_goes_on() {
    let dir = scratch("the_report_is_incomplete_while_the_run_goes_on");
    let (input, out) = (dir.join("cases.jsonl"), dir.join("report.json"));
    std::fs::write(&input, case_line(1, "a", "/")).unwrap();
    std::fs::write(&out, r#"{"complete":true}"#).unwrap();
    let during = out.clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    let (url, _requests) = serve(move |_, _| {
        sender
            .send(std::fs::read_to_string(&during).unwrap())
            .unwrap();
        Some(status(200))
    });
    let output = oas_eval(&[
        "replay",
        "--target",
        &url,
        "--cases",
        input.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_str(&receiver.try_recv().unwrap()).unwrap();
    assert_eq!(report["complete"], json!(false));
}

#[test]
fn wrong_arguments_end_with_exit_code_1() {
    for args in [
        &[][..],
        &["what"],
        &["replay"],
        &[
            "replay",
            "--target",
            "https://x",
            "--cases",
            "/dev/null",
            "--out",
            "/dev/null",
        ],
        &[
            "replay",
            "--target",
            "http://127.0.0.1:1",
            "--cases",
            "/no/file",
            "--out",
            "/dev/null",
        ],
        &[
            "replay",
            "--target",
            "http://127.0.0.1:1",
            "--cases",
            "/dev/null",
            "--out",
            "/dev/null",
            "--connections",
            "0",
        ],
        &[
            "replay",
            "--target",
            "http://127.0.0.1:1",
            "--cases",
            "/dev/null",
            "--out",
            "/dev/null",
            "--more",
            "0",
        ],
        &["import", "--set", "a", "--class"],
        &["import", "--set", "a", "--class", "b", "/dev/null"],
    ] {
        let output = oas_eval(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}
