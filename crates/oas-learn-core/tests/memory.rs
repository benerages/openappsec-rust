//! What is counted in the budget covers the memory of the process.
//!
//! The only test of this program, so nothing else takes memory at the same time. An allocator that
//! counts would need unsafe code.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::BufReader;
use std::path::Path;
use std::process::Command;

use oas_learn_core::{
    Budget, CarryOn, Central, FromFile, Limits, Log, ScannerState, StateFile, read,
};

/// What the process may take beyond the budget, for buffers and for the allocator.
const SLACK: u64 = 8 << 20;

/// A value of `/proc/self/status` in bytes.
fn status(name: &str) -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name));
    let kib: u64 = line
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    kib << 10
}

/// Joins `count` parts with commas.
fn list(count: u32, mut part: impl FnMut(&mut String, u32)) -> String {
    let mut out = String::new();
    for n in 0..count {
        if n > 0 {
            out.push(',');
        }
        part(&mut out, n);
    }
    out
}

fn log(entries: &str) -> String {
    format!(r#"{{"window_logger":[{entries}]}}"#)
}

/// Its name, its file, and how it is measured.
type Shape = (&'static str, fn() -> String, fn(&Path) -> (u64, u64));

/// So many files are written for each shape. Their sources differ, their keys and values do not.
const FILES: u32 = 4;

fn open(file: &Path, number: u32) -> BufReader<File> {
    BufReader::new(File::open(file.with_extension(number.to_string())).unwrap())
}

/// The memory that was counted, and the highest resident memory while the file was read.
fn measure<T: FromFile>(file: &Path) -> (u64, u64) {
    let limits = Limits {
        memory_bytes: 4 << 30,
        ..Limits::DEFAULT
    };
    let mut file = open(file, 0);
    // The peak starts again from here.
    fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = status("VmRSS:");
    let mut budget = Budget::new(limits);
    let value = read::<T>(&mut file, &mut budget).unwrap();
    let peak = status("VmHWM:").saturating_sub(before);
    black_box(&value);
    (budget.used(), peak)
}

/// Four files that are joined. What is left has to fit into what all of them have counted.
fn measure_merge(file: &Path) -> (u64, u64) {
    let limits = Limits {
        memory_bytes: 4 << 30,
        ..Limits::DEFAULT
    };
    let mut budget = Budget::new(limits);
    let before = status("VmRSS:");
    let mut all = Log::default();
    for n in 0..FILES {
        let (log, _) = read::<Log>(&mut open(file, n), &mut budget).unwrap();
        all.groups.merge(log.groups);
    }
    let resident = status("VmRSS:").saturating_sub(before);
    black_box(&all);
    (budget.used(), resident)
}

const SHAPES: [Shape; 14] = [
    (
        "many very short texts",
        || {
            let sources = list(1_000_000, |out, n| write!(out, "\"{n:x}\"").unwrap());
            log(&format!(
                r#"{{"key":"k","value":[{{"value":[{sources}]}}]}}"#
            ))
        },
        measure::<Log>,
    ),
    (
        "one text many times",
        || {
            let sources = list(5_000_000, |out, _| out.push_str("\"a\""));
            log(&format!(
                r#"{{"key":"k","value":[{{"value":[{sources}]}}]}}"#
            ))
        },
        measure::<Log>,
    ),
    (
        "few long texts",
        || {
            let sources = list(1_000, |out, n| write!(out, "\"a{n:065535}\"").unwrap());
            log(&format!(
                r#"{{"key":"k","value":[{{"value":[{sources}]}}]}}"#
            ))
        },
        measure::<Log>,
    ),
    (
        "texts of half a block",
        || {
            let sources = list(2_000, |out, n| {
                write!(out, "\"{n:0width$}\"", width = 20_000 + n as usize % 20_000).unwrap();
            });
            log(&format!(
                r#"{{"key":"k","value":[{{"value":[{sources}]}}]}}"#
            ))
        },
        measure::<Log>,
    ),
    (
        "many keys without values",
        || {
            log(&list(800_000, |out, n| {
                write!(out, r#"{{"key":"{n}"}}"#).unwrap()
            }))
        },
        measure::<Log>,
    ),
    (
        "many keys with one value",
        || {
            let key = |out: &mut String, n| {
                write!(out, r#"{{"key":"{n}","value":[{{"value":["1"]}}]}}"#).unwrap();
            };
            log(&list(300_000, key))
        },
        measure::<Log>,
    ),
    (
        "many values with one source each",
        || {
            let value = |out: &mut String, n| {
                write!(out, r#"{{"key":"{n}","value":["1"]}}"#).unwrap();
            };
            log(&format!(
                r#"{{"key":"k","value":[{}]}}"#,
                list(500_000, value)
            ))
        },
        measure::<Log>,
    ),
    (
        "long lists of repeated fields",
        || {
            // Each place keeps its long list, and only the last, short one counts.
            let long = list(1_000, |out, n| write!(out, "\"{n}\"").unwrap());
            let value = |out: &mut String, _| {
                write!(out, r#"{{"value":[{long}],"value":["1"]}}"#).unwrap();
            };
            log(&format!(
                r#"{{"value":[{}],"value":[{{}}]}}"#,
                list(3_000, value)
            ))
        },
        measure::<Log>,
    ),
    (
        "numbers of windows",
        || {
            let source = |out: &mut String, n| write!(out, r#""{n}":{{"x":{{"1":{n}}}}}"#).unwrap();
            format!(r#"{{"older":{{{}}}}}"#, list(200_000, source))
        },
        measure::<CarryOn>,
    ),
    (
        "a state with many levels",
        || {
            let value = |out: &mut String, n| {
                write!(
                    out,
                    r#"{{"key":"{n}","value":[{{"key":"x","value":{n}.5}}]}}"#
                )
                .unwrap();
            };
            let levels = list(300_000, value);
            format!(r#"{{"confidence_levels":[{levels}],"confidence_set":[{levels}]}}"#)
                .replace(r#""confidence_set":[{"#, r#""other":[{"#)
        },
        measure::<StateFile>,
    ),
    (
        "many windows of scanners",
        || {
            let window = |out: &mut String, _| {
                out.push_str(r#"{"Monitor":{"1":{"k":{"x":true}}}}"#);
            };
            format!(r#"{{"LastMonitors":[{}]}}"#, list(100_000, window))
        },
        measure::<ScannerState>,
    ),
    (
        "centralised data",
        || {
            let entry = |out: &mut String, n| {
                write!(out, r#""{n}":{{"totalSources":["1"],"indicators":{{"x":["1"]}},"types":{{"y":["1"]}}}}"#)
                    .unwrap();
            };
            format!(
                r#"{{"unifiedIndicators":{{"logger":{{{}}}}}}}"#,
                list(200_000, entry)
            )
        },
        measure::<Central>,
    ),
    (
        "joining many sources",
        || {
            let sources = list(300_000, |out, n| write!(out, "\"s{n}\"").unwrap());
            log(&format!(
                r#"{{"key":"k","value":[{{"value":[{sources}]}}]}}"#
            ))
        },
        measure_merge,
    ),
    (
        "joining many values",
        || {
            let value = |out: &mut String, n| {
                write!(out, r#"{{"key":"{n}","value":["s1","s{n}"]}}"#).unwrap();
            };
            log(&format!(
                r#"{{"key":"k","value":[{}]}}"#,
                list(100_000, value)
            ))
        },
        measure_merge,
    ),
];

/// Each shape is measured in a process of its own: the test starts its own program again. That process
/// only reads the files. Memory that was used to make them would hide what the reading takes.
#[test]
fn the_counted_memory_is_never_below_the_real_one() {
    const SHAPE: &str = "OAS_LEARN_MEMORY_SHAPE";
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = |shape: usize| directory.join(format!("memory-{shape}"));
    if let Ok(shape) = std::env::var(SHAPE) {
        let shape: usize = shape.parse().unwrap();
        let (name, _, measure) = SHAPES[shape];
        let (counted, real) = measure(&path(shape));
        println!(
            "{name}: counted {} KiB, real {} KiB",
            counted >> 10,
            real >> 10
        );
        assert!(
            real <= counted + SLACK,
            "{name}: {real} bytes, but counted {counted}"
        );
        return;
    }
    for (shape, (name, file, _)) in SHAPES.iter().enumerate() {
        let file = file();
        for n in 0..FILES {
            let file = file.replace("\"s", &format!("\"{n}s"));
            fs::write(path(shape).with_extension(n.to_string()), file).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--nocapture", "--test-threads=1"])
            .env(SHAPE, shape.to_string())
            .output()
            .unwrap();
        for n in 0..FILES {
            fs::remove_file(path(shape).with_extension(n.to_string())).unwrap();
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text.lines().find(|line| line.contains("counted"));
        println!("{}", line.unwrap_or("nothing was measured"));
        assert!(output.status.success() && line.is_some(), "{name}\n{text}");
    }
}
