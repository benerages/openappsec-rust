//! Writes the files of recorded steps again, so that the Go code can read what we write.
//!
//! `rewrite STEPS ANSWERS OUT` takes each `read` step that Go has answered without an error, reads its
//! bytes and writes them as plain text and as gzip. `OUT.steps.jsonl` gets a `read` step for each of
//! the two files, and `OUT.answers.jsonl` what Go has to answer: the recorded value, in the form of our
//! types where they keep less. .github/scripts/learnd/05-go-reads.sh asks the Go code.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_learn_core::{Budget, Encoding, Limits};
use serde_json::json;

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [steps, answers, out] = arguments.as_slice() else {
        panic!("rewrite STEPS ANSWERS OUT");
    };
    let create = |end: &str| BufWriter::new(File::create(format!("{out}.{end}.jsonl")).unwrap());
    let (mut new_steps, mut new_answers) = (create("steps"), create("answers"));
    let mut places = common::Places::new();
    let mut read = 0_u64;
    for sequence in common::sequences(Path::new(steps), Path::new(answers)) {
        let mut number = 0_u64;
        for line in &sequence.steps {
            let Some(file) = line.get("read") else {
                continue;
            };
            let step = line["step"].as_u64().unwrap();
            let name = format!("sequence {} step {step}", sequence.id);
            let Some([answer]) = sequence.answers.get(&step).map(Vec::as_slice) else {
                panic!("{name}: a file has one answer");
            };
            if answer["error"] != "" {
                continue;
            }
            read = read.saturating_add(1);
            let kind = file["kind"].as_str().unwrap();
            let (value, found) = common::kept(kind, &answer["value"]);
            for (place, count) in found {
                let all = places.entry(place).or_default();
                *all = all.saturating_add(count);
            }
            let bytes = common::bytes(file);
            for (encoding, encoding_name) in [(Encoding::Plain, "plain"), (Encoding::Gzip, "gzip")]
            {
                let mut budget = Budget::new(Limits::DEFAULT);
                let written = common::again(kind, &mut &*bytes, &mut budget, encoding);
                let (written, _) = written.unwrap_or_else(|error| panic!("{name}: {error}"));
                let file = match encoding {
                    Encoding::Plain => {
                        json!({"kind": kind, "text": String::from_utf8(written).unwrap()})
                    }
                    Encoding::Gzip => json!({"kind": kind, "base64": STANDARD.encode(written)}),
                };
                let step = json!({"id": sequence.id, "step": number, "read": file});
                writeln!(new_steps, "{step}").unwrap();
                let answer = json!({"error": "", "encoding": encoding_name, "value": value});
                let answers =
                    json!({"id": sequence.id, "step": number, "runs": 8, "answers": [answer]});
                writeln!(new_answers, "{answers}").unwrap();
                number = number.saturating_add(1);
            }
        }
    }
    new_steps.flush().unwrap();
    new_answers.flush().unwrap();
    println!("{read} files, each written twice; where our types keep less: {places:?}");
}
