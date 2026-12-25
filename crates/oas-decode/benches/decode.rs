//! Measures the CPU time of the decoders on Linux: `cargo bench -p oas-decode`.
//!
//! `cargo bench -p oas-decode -- --write DIR` writes the inputs to files instead, to give them to
//! other parsers.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::time::Duration;

use oas_decode::{Budget, Decoder, Json, Limits, Outcome, Sink, Skipped, UrlEncoded, ValueKind};

const ROUNDS: usize = 9;
/// Long enough that the steps in which the kernel counts, a few milliseconds, do not matter.
const ROUND: Duration = Duration::from_millis(300);

struct Input {
    name: &'static str,
    data: Vec<u8>,
    fields: usize,
    decode: fn(&[u8]) -> Fields,
}

/// Reads what a field needs and keeps nothing, so that only the decoder is measured.
#[derive(Default)]
struct Fields {
    count: usize,
    bytes: usize,
}

impl Sink for Fields {
    fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
        self.count += 1;
        self.bytes += path.len() + value.len();
    }

    fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

    fn external_entity(&mut self, _path: &[u8]) {}
}

fn main() {
    let inputs = [
        Input {
            name: "query",
            data: b"page=42&sort=name&q=winter+schuhe".to_vec(),
            fields: 3,
            decode: urlencoded,
        },
        records("json-9k", 142),
        records("json-36k", 558),
    ];
    let args: Vec<String> = env::args().collect();
    if let Some(at) = args.iter().position(|arg| arg == "--write") {
        let dir = Path::new(args.get(at + 1).unwrap());
        for input in inputs {
            fs::write(dir.join(input.name), input.data).unwrap();
        }
        return;
    }
    println!("{:<10} {:>7} {:>12} {:>8}", "input", "bytes", "ns", "MB/s");
    for input in inputs {
        assert_eq!((input.decode)(&input.data).count, input.fields);
        let ns = measure(|| {
            black_box((input.decode)(black_box(&input.data)));
        });
        let bytes = input.data.len();
        let speed = bytes as f64 * 1000.0 / ns;
        println!("{:<10} {bytes:>7} {ns:>12.1} {speed:>8.0}", input.name);
    }
}

/// An array of small objects, the usual shape of data for a list.
fn records(name: &'static str, count: usize) -> Input {
    let records: Vec<String> = (1..=count)
        .map(|i| format!(r#"{{"id":{i},"name":"Entry {i}","text":"ordinary content and text"}}"#))
        .collect();
    Input {
        name,
        data: format!("[{}]", records.join(",")).into_bytes(),
        fields: count * 3,
        decode: json,
    }
}

fn urlencoded(data: &[u8]) -> Fields {
    let mut budget = Budget::new(Limits::default());
    let mut fields = Fields::default();
    let mut decoder = UrlEncoded::new(b'&');
    decoder.push(data, &mut budget, &mut fields).unwrap();
    let outcome = decoder.finish(&mut budget, &mut fields);
    assert_eq!(outcome, Outcome::Complete);
    fields
}

fn json(data: &[u8]) -> Fields {
    let mut budget = Budget::new(Limits::default());
    let mut fields = Fields::default();
    let mut decoder = Json::new(b"");
    decoder.push(data, &mut budget, &mut fields).unwrap();
    let outcome = decoder.finish(&mut budget, &mut fields);
    assert_eq!(outcome, Outcome::Complete);
    fields
}

/// The CPU time of one call in nanoseconds, the median of all rounds.
fn measure(mut call: impl FnMut()) -> f64 {
    let mut round = |calls: u64| {
        let start = cpu_time();
        for _ in 0..calls {
            call();
        }
        cpu_time() - start
    };
    let mut calls = 1;
    while round(calls) < ROUND {
        calls *= 2;
    }
    let mut times: Vec<Duration> = (0..ROUNDS).map(|_| round(calls)).collect();
    times.sort();
    times[ROUNDS / 2].as_nanos() as f64 / calls as f64
}

/// The CPU time of this thread so far.
fn cpu_time() -> Duration {
    let stat = fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    Duration::from_nanos(stat.split(' ').next().unwrap().parse().unwrap())
}
