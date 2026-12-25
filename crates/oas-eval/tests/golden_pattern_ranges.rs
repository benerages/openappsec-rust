//! The translated patterns find what PCRE2 finds.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::File;
use std::io::Read;
use std::ops::Range;
use std::path::Path;
use std::thread;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use oas_engine::signatures::translate::Pattern;
use oas_eval::golden::read_lines;
use serde_json::Value;

const VALUES: usize = 9872;
const PATTERNS: usize = 2005;
/// The answers have no more ranges than this for one pattern.
const MOST: usize = 5;

/// Single patterns that remove or find a place in the text. The others only say yes or no.
const RANGES: [&str; 4] = [
    "un_escape_pattern",
    "quotes_ev_pattern",
    "comment_ev_pattern",
    "quotes_space_ev_fast_reg",
];

struct Row {
    list: String,
    /// Whether the pattern belongs to one of the five lists.
    listed: bool,
    name: String,
    pcre2: String,
}

fn rows() -> Vec<Row> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/patterns.tsv.gz");
    let mut table = String::new();
    GzDecoder::new(File::open(path).unwrap())
        .read_to_string(&mut table)
        .unwrap();
    let rows = table.lines().skip(1).map(|row| {
        let row: Vec<_> = row.split('\t').collect();
        Row {
            list: row[0].to_owned(),
            listed: !row[1].is_empty(),
            name: row[2].to_owned(),
            pcre2: row[5].to_owned(),
        }
    });
    rows.collect()
}

/// The ranges in each value, for each pattern.
type Answers = Vec<Vec<Vec<Range<usize>>>>;

fn read() -> (Vec<Vec<u8>>, Answers) {
    let cases: Vec<Value> = read_lines("pattern_ranges.cases");
    let answers: Vec<Value> = read_lines("pattern_ranges.oracle");
    assert_eq!(cases.len(), VALUES);
    assert_eq!(answers.len(), VALUES);
    let mut values = Vec::new();
    let mut expected = vec![vec![Vec::new(); VALUES]; PATTERNS];
    for (number, (case, answer)) in cases.iter().zip(&answers).enumerate() {
        assert_eq!(case["id"], answer["id"]);
        values.push(STANDARD.decode(case["value"].as_str().unwrap()).unwrap());
        for found in answer["matches"].as_array().unwrap() {
            let (pattern, ranges): (usize, Vec<[usize; 2]>) =
                serde_json::from_value(found.clone()).unwrap();
            assert!((1..=MOST).contains(&ranges.len()), "{found}");
            expected[pattern][number] = ranges.iter().map(|[start, end]| *start..*end).collect();
        }
    }
    (values, expected)
}

/// The differences of one pattern.
fn compare(row: &Row, values: &[Vec<u8>], expected: &[Vec<Range<usize>>]) -> Vec<String> {
    let pattern = Pattern::new(&row.list, &row.name, &row.pcre2).unwrap();
    let with_ranges = row.listed || RANGES.contains(&row.list.as_str());
    let mut different = Vec::new();
    for (value, expected) in values.iter().zip(expected) {
        let found = pattern.is_match(value);
        if found == expected.is_empty() {
            different.push(format!("{} {}: {found}", row.list, row.name));
        }
        if with_ranges {
            let ranges = pattern.ranges(value, MOST).unwrap();
            if ranges != *expected {
                let name = &row.name;
                different.push(format!("{} {name}: {ranges:?}, {expected:?}", row.list));
            }
        }
    }
    different
}

#[test]
fn every_pattern_finds_what_pcre2_finds() {
    let rows = rows();
    assert_eq!(rows.len(), PATTERNS);
    assert_eq!(rows.iter().filter(|row| row.listed).count(), 1940);
    let (values, expected) = read();
    for (row, expected) in rows.iter().zip(&expected) {
        let matching = expected.iter().filter(|ranges| !ranges.is_empty());
        assert!(matching.count() > 0, "{} {}: no match", row.list, row.name);
    }

    let work: Vec<_> = rows.iter().zip(&expected).collect();
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let part = work.len().div_ceil(threads);
    let different: Vec<String> = thread::scope(|scope| {
        let parts: Vec<_> = work
            .chunks(part)
            .map(|part| {
                let values = &values;
                scope.spawn(move || {
                    let compared = part.iter();
                    compared
                        .flat_map(|(row, expected)| compare(row, values, expected))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts
            .into_iter()
            .flat_map(|part| part.join().unwrap())
            .collect()
    });
    let first = &different[..different.len().min(20)];
    assert!(different.is_empty(), "{}: {first:#?}", different.len());
}
