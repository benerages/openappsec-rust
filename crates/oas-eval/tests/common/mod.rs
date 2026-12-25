#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use serde_json::Value;

/// A directory of its own for each test.
pub fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn oas_eval(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oas-eval"))
        .args(args)
        .output()
        .unwrap()
}

/// One request exactly as it arrived.
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub connection: usize,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

impl Received {
    pub fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.head)
            .split_terminator("\r\n")
            .map(str::to_owned)
            .collect()
    }
}

pub fn read_request(reader: &mut BufReader<TcpStream>, connection: usize) -> Option<Received> {
    let mut head = Vec::new();
    let mut length = 0;
    loop {
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).ok()?;
        if line.is_empty() {
            return None;
        }
        if line == b"\r\n" {
            break;
        }
        let text = String::from_utf8_lossy(&line).to_ascii_lowercase();
        if let Some(value) = text.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        head.extend(line);
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Received {
        connection,
        head,
        body,
    })
}

/// Serves one connection after the other. `answer` gets the number of the request, from 1;
/// the connection closes after an answer of `None`.
pub fn serve(
    mut answer: impl FnMut(usize, &Received) -> Option<Vec<u8>> + Send + 'static,
) -> (String, Receiver<Received>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = channel();
    thread::spawn(move || {
        let mut number = 0;
        for (connection, stream) in listener.incoming().enumerate() {
            let mut reader = BufReader::new(stream.unwrap());
            while let Some(request) = read_request(&mut reader, connection) {
                number += 1;
                let bytes = answer(number, &request);
                let _ = sender.send(request);
                match bytes {
                    Some(bytes) => reader.get_mut().write_all(&bytes).unwrap(),
                    None => break,
                }
            }
        }
    });
    (url, receiver)
}

pub fn next(requests: &Receiver<Received>) -> Received {
    requests.recv_timeout(Duration::from_secs(5)).unwrap()
}

pub fn status(code: u16) -> Vec<u8> {
    format!("HTTP/1.1 {code} x\r\nContent-Length: 2\r\n\r\nok").into_bytes()
}

pub fn case_line(id: u64, class: &str, uri: &str) -> String {
    format!(
        r#"{{"id":{id},"class":"{class}","site":"","method":"GET","uri":"{uri}","headers":[],"body":""}}"#
    ) + "\n"
}

pub struct Replayed {
    pub code: Option<i32>,
    pub report: Value,
    pub stdout: String,
    pub stderr: String,
}

pub fn replay(name: &str, target: &str, cases: &[u8], extra: &[&str]) -> Replayed {
    let dir = scratch(name);
    let (input, out) = (dir.join("cases.jsonl"), dir.join("report.json"));
    std::fs::write(&input, cases).unwrap();
    let mut args = vec![
        "replay",
        "--target",
        target,
        "--cases",
        input.to_str().unwrap(),
        "--block-status",
        "403",
        "--out",
        out.to_str().unwrap(),
    ];
    args.extend(extra);
    let output = oas_eval(&args);
    Replayed {
        code: output.status.code(),
        report: std::fs::read(&out)
            .ok()
            .and_then(|text| serde_json::from_slice(&text).ok())
            .unwrap_or(Value::Null),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}
