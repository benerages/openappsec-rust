//! The rules of `tuning` against 500 recorded cases of the service in Go.
#![allow(clippy::unwrap_used, clippy::panic)]

mod cases;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use cases::Counts;
use flate2::read::GzDecoder;

fn text(name: &str) -> String {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../oas-learnd-eval/tests/golden");
    let file = File::open(golden.join(name)).unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut text = String::new();
    GzDecoder::new(file).read_to_string(&mut text).unwrap();
    text
}

#[test]
fn the_golden_cases_are_equal() {
    let (cases, answers) = (
        text("04-tuning.cases.jsonl.gz"),
        text("04-tuning.answers.jsonl.gz"),
    );
    let counts = Counts::of(cases.lines(), answers.lines());
    assert_eq!(counts.unexplained, Vec::<String>::new());
    let compared = [
        ("collapse", 100),
        ("decide", 50),
        ("enough", 50),
        ("level", 100),
        ("recommendation", 40),
        ("tooltip", 40),
        ("trusted", 30),
    ];
    assert_eq!(counts.compared, compared.into());
    assert_eq!(counts.order_dependent, 14);
    // These need the files and the queries of the service, so they are part of task 15.
    let left = [("decide", 10), ("run", 55), ("show", 25)];
    assert_eq!(counts.left, left.into());
}
