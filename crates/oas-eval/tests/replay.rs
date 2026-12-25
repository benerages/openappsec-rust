#![allow(clippy::unwrap_used)] // clippy.toml covers only the test functions

mod common;

use std::collections::HashSet;
use std::io::Write;
use std::net::Ipv4Addr;
use std::time::Duration;

use common::{case_line, next, replay, serve, status};
use oas_eval::corpus::{Case, write_case};
use oas_eval::replay::source_address;
use serde_json::json;

fn text(cases: &[Case]) -> Vec<u8> {
    let mut out = Vec::new();
    for case in cases {
        write_case(&mut out, case).unwrap();
    }
    out
}

fn case(headers: &[(&[u8], &[u8])], method: &str, body: &[u8]) -> Case {
    Case {
        id: 1,
        class: "a".into(),
        site: "shop".into(),
        method: method.into(),
        uri: b"/a%2e/../b?x=\xff|".to_vec(),
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_vec(), value.to_vec()))
            .collect(),
        body: body.to_vec(),
    }
}

#[test]
fn the_request_arrives_byte_for_byte() {
    let (url, requests) = serve(|_, _| Some(status(200)));
    let case = case(
        &[
            (b"X-A", b"1"),
            (b"host", b"example.com"),
            (b"x-a", b"\xff  2 "),
            (b"X-A", b"1"),
        ],
        "PATCH",
        b"\0\xff\r\n",
    );
    let run = replay(
        "the_request_arrives_byte_for_byte",
        &url,
        &text(&[case]),
        &[],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let request = next(&requests);
    assert_eq!(
        request.head,
        b"PATCH /a%2e/../b?x=\xff| HTTP/1.1\r\nX-A: 1\r\nhost: example.com\r\nx-a: \xff  2 \r\nX-A: 1\r\nContent-Length: 4\r\n"
    );
    assert_eq!(request.body, b"\0\xff\r\n");
}

#[test]
fn the_tool_sets_the_framing_and_a_missing_host() {
    let (url, requests) = serve(|_, _| Some(status(200)));
    let headers: &[(&[u8], &[u8])] = &[
        (b"content-length", b"99"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Connection", b"close"),
        (b"A", b"b"),
    ];
    let cases = [
        case(headers, "POST", b"abc"),
        case(headers, "GET", b""),
        case(&[], "POST", b""),
        case(&[], "GET", b""),
    ];
    let run = replay(
        "the_tool_sets_the_framing_and_a_missing_host",
        &url,
        &text(&cases),
        &[],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let host = format!("Host: {}", url.trim_start_matches("http://"));
    let expected = [
        vec![&host, "A: b", "Content-Length: 3"],
        vec![&host, "A: b", "Content-Length: 0"],
        vec![&host, "Content-Length: 0"],
        vec![&host],
    ];
    for expected in expected {
        assert_eq!(next(&requests).lines()[1..], expected);
    }
}

#[test]
fn a_site_always_comes_from_the_same_address() {
    let (url, requests) = serve(|_, _| Some(status(200)));
    let with_header = case(&[(b"x-lab-ip", b"1.2.3.4")], "GET", b"");
    let mut no_site = case(&[], "GET", b"");
    no_site.site.clear();
    let run = replay(
        "a_site_always_comes_from_the_same_address",
        &url,
        &text(&[with_header, no_site]),
        &["--source-header", "X-Lab-Ip"],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let sent = format!("X-Lab-Ip: {}", source_address("shop"));
    assert_eq!(next(&requests).lines()[2..], [sent]);
    assert_eq!(next(&requests).lines().len(), 2);
}

#[test]
fn addresses_are_fixed_and_in_the_shared_range() {
    // The value must never change, old reports depend on it.
    assert_eq!(source_address("shop"), Ipv4Addr::new(100, 80, 162, 54));
    let mut seen = HashSet::new();
    for number in 0..100_000 {
        let address = source_address(&format!("site-{number}"));
        let [a, b, c, d] = address.octets();
        assert!(a == 100 && (64..128).contains(&b), "{address}");
        assert!((b, c, d) != (64, 0, 0) && (b, c, d) != (127, 255, 255));
        seen.insert(address);
    }
    assert!(seen.len() > 98_000, "{}", seen.len());
}

#[test]
fn every_kind_of_answer_is_read_to_its_end() {
    let answers: [&[u8]; 8] = [
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 x\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 403 x\r\ntransfer-encoding: chunked\r\n\r\n3;a=b\r\nabc\r\nA\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
        b"HTTP/1.1 204 x\r\n\r\n",
        b"HTTP/1.1 304 x\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 403\r\ncontent-length:  3 \r\n\r\nabc",
        b"HTTP/1.1 403 x\r\nConnection: Close\r\nContent-Length: 1\r\n\r\na",
        b"HTTP/1.0 200 x\r\nContent-Length: 1\r\n\r\na",
        b"HTTP/1.1 200 x\r\nContent-Length: 0\r\n\r\n",
    ];
    let (url, requests) = serve(move |number, _| Some(answers[number - 1].to_vec()));
    let cases: String = (1..=8).map(|id| case_line(id, "a", "/")).collect();
    let run = replay(
        "every_kind_of_answer_is_read_to_its_end",
        &url,
        cases.as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["classes"]["a"]["blocked"], json!(4));
    let connections: Vec<_> = requests.try_iter().map(|r| r.connection).collect();
    assert_eq!(connections, [0, 0, 0, 0, 0, 0, 1, 2]);
}

#[test]
fn an_answer_to_head_has_no_body() {
    let (url, _requests) =
        serve(|_, _| Some(b"HTTP/1.1 200 x\r\nContent-Length: 9\r\n\r\n".to_vec()));
    let cases = [case(&[], "HEAD", b""), case(&[], "HEAD", b"")];
    let run = replay("an_answer_to_head_has_no_body", &url, &text(&cases), &[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["classes"]["a"]["sent"], json!(2));
}

#[test]
fn a_broken_answer_is_an_error() {
    let answers: [&[u8]; 7] = [
        b"SSH-2.0-x\r\n\r\n",
        b"HTTP/1.1 2000 x\r\n\r\n",
        b"HTTP/1.1 200 x\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        b"HTTP/1.1 200 x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n",
        b"\r\n",
    ];
    let count = answers.len();
    let (url, _requests) = serve(move |number, _| Some(answers[number - 1].to_vec()));
    let cases: String = (1..=7).map(|id| case_line(id, "a", "/")).collect();
    let run = replay("a_broken_answer_is_an_error", &url, cases.as_bytes(), &[]);
    assert_eq!(run.code, Some(2));
    assert_eq!(run.report["classes"]["a"]["errors"], json!(count));
}

/// The server closes an idle connection; the request then goes out on a new one.
#[test]
fn a_closed_idle_connection_is_replaced() {
    let (url, requests) = serve(|number, _| (number != 2).then(|| status(200)));
    let cases: String = (1..=3).map(|id| case_line(id, "a", "/")).collect();
    let run = replay(
        "a_closed_idle_connection_is_replaced",
        &url,
        cases.as_bytes(),
        &[],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["classes"]["a"]["sent"], json!(3));
    assert_eq!(requests.try_iter().count(), 4);
}

#[test]
fn a_case_that_cannot_be_one_request_is_an_error() {
    let (url, requests) = serve(|_, _| Some(status(200)));
    let mut cases = vec![
        case(&[(b"A", b"b\r\nC: d")], "GET", b""),
        case(&[(b"A\n", b"b")], "GET", b""),
        case(&[(b"A:b", b"c")], "GET", b""),
        case(&[(b"", b"c")], "GET", b""),
        case(&[], "GET\r\n", b""),
        case(&[], "", b""),
        case(&[], "GET", b""),
    ];
    let mut uri = case(&[], "GET", b"");
    uri.uri = b"/ HTTP/1.1\nA: b".to_vec();
    cases.push(uri);
    let run = replay(
        "a_case_that_cannot_be_one_request_is_an_error",
        &url,
        &text(&cases),
        &[],
    );
    assert_eq!(run.code, Some(2));
    assert_eq!(
        run.report["classes"]["a"],
        json!({"sent": 8, "blocked": 0, "rejected": 0, "errors": 7})
    );
    assert_eq!(requests.try_iter().count(), 1);
}

/// Some servers answer before they have read the whole body.
#[test]
fn an_early_answer_to_a_large_body_counts() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        stream
            .write_all(b"HTTP/1.1 403 x\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
    });
    let body = vec![b'a'; 8 << 20];
    let run = replay(
        "an_early_answer_to_a_large_body_counts",
        &url,
        &text(&[case(&[], "POST", &body)]),
        &[],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["classes"]["a"]["blocked"], json!(1));
}

#[test]
fn connections_work_at_the_same_time() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // Answers only when three requests are open.
    std::thread::spawn(move || {
        let mut open: Vec<_> = (0..3).map(|_| listener.accept().unwrap().0).collect();
        for stream in &mut open {
            stream.write_all(&status(200)).unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
    });
    let cases: String = (1..=3).map(|id| case_line(id, "a", "/")).collect();
    let run = replay(
        "connections_work_at_the_same_time",
        &url,
        cases.as_bytes(),
        &["--connections", "3"],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.report["classes"]["a"]["sent"], json!(3));
}

#[test]
fn a_run_without_cases_says_so() {
    let run = replay(
        "a_run_without_cases_says_so",
        "http://127.0.0.1:1",
        b"",
        &[],
    );
    assert_eq!(run.code, Some(2));
    assert_eq!(run.stderr, "There were no inputs.\n");
}
