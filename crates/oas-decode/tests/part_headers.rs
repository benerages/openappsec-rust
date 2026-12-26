//! File names and headers of the parts, as `docs/behaviour/multipart.md` describes them.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

mod common;

use common::{Collect, Fields, kv};
use oas_decode::{
    Budget, Decoder, HeaderValue, LimitKind, Limits, Multipart, Outcome, PartHeaders,
};
use regex::bytes::Regex;

/// Fields, outcome, and the counters of the budget.
type Run = (Fields, Outcome, String);

fn run_with<'a>(
    part_headers: PartHeaders,
    limits: Limits,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> Run {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Multipart::with_part_headers(b"B", part_headers);
    let mut hit = None;
    for piece in pieces {
        let pushed = decoder.push(piece, &mut budget, &mut sink).err();
        assert!(hit.is_none() || pushed == hit, "{hit:?}, then {pushed:?}");
        hit = pushed;
    }
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Some(kind) = hit {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome, format!("{budget:?}"))
}

fn examined(input: &str) -> (Fields, Outcome) {
    let input = [input.as_bytes()];
    let (fields, outcome, _) = run_with(PartHeaders::Examined, Limits::default(), input);
    (fields, outcome)
}

/// A body with one part, whose data is `x`.
fn part(headers: &[&str]) -> String {
    let headers: String = headers.iter().map(|line| format!("{line}\r\n")).collect();
    format!("--B\r\n{headers}\r\nx\r\n--B--\r\n")
}

#[track_caller]
fn check(headers: &[&str], fields: &[(&str, &str)]) {
    let input = part(headers);
    assert_eq!(
        examined(&input),
        (kv(fields), Outcome::Complete),
        "{headers:?}"
    );
}

/// The parameters of a header `Content-Disposition` and the file names in it.
#[track_caller]
fn check_names(parameters: &str, names: &[&str]) {
    let header = format!("Content-Disposition: form-data; name=a; {parameters}");
    let names = names.iter().map(|name| ("a.filename", *name));
    check(&[&header], &names.chain([("a", "x")]).collect::<Vec<_>>());
}

#[test]
fn a_file_name_is_a_field() {
    check_names("filename=\"b.txt\"", &["b.txt"]);
    check_names("FileName=b.txt", &["b.txt"]);
    check_names("filename=\"b;c.txt\"", &["b;c.txt"]);
    check_names("filename=\"b%41+c\"", &["bA c"]);
    check_names("filename=\"\"", &[""]);
    check_names("filename", &[""]);
    check_names("filename=\"b", &["b"]);
    // The name can come later, and it can be missing.
    check(
        &["Content-Disposition: form-data; filename=b; name=a"],
        &[("a.filename", "b"), ("a", "x")],
    );
    check(
        &["Content-Disposition: form-data; filename=b"],
        &[("part-1.filename", "b"), ("part-1", "x")],
    );
}

#[test]
fn an_encoded_file_name_is_decoded() {
    check_names("filename*=UTF-8''b%20c%C3%BC.txt", &["b c\u{fc}.txt"]);
    check_names("FILENAME*=utf-8'en-GB'b+c%zz", &["b c%zz"]);
    check_names("filename*=\"UTF-8''b%3Bc;d\"", &["b;c;d"]);
    check_names("filename*=''b", &["b"]);
    // An escape cannot take the place of a quote, and more quotes belong to the name.
    check_names("filename*=UTF-8''b'c%27d", &["b'c'd"]);
    check_names("filename*=UTF-8%27%27b%41", &["UTF-8%27%27b%41"]);
    // Without charset and language the value stays as it is.
    check_names("filename*=b%41+c", &["b%41+c"]);
    check_names("filename*=UTF-8'b%41", &["UTF-8'b%41"]);
    check_names("filename*=a<b''c%41", &["a<b''c%41"]);
    check_names("filename*=UTF-8'a b'c%41", &["UTF-8'a b'c%41"]);
    check_names("filename*", &[""]);
}

#[test]
fn every_file_name_of_a_part_counts() {
    check_names(
        "filename=b; filename*=UTF-8''c%41; filename=d; filename*=e",
        &["b", "cA", "d", "e"],
    );
    let (first, second) = (
        "Content-Disposition: form-data; name=a; filename=b",
        "content-disposition: form-data; name=c; filename=d",
    );
    // The last header gives the name. With a second one, neither is usual.
    check(
        &[first, "Content-Type: text/plain", second],
        &[
            ("c.filename", "b"),
            ("c.header", first),
            ("c.filename", "d"),
            ("c.header", second),
            ("c", "x"),
        ],
    );
}

const DISPOSITION: &str = "Content-Disposition: form-data; name=\"a\"";

#[test]
fn an_unusual_part_header_is_a_field() {
    for header in [
        "X-A: b",
        "x-a: b; c=%41",
        "X: ",
        ": b",
        "Content-Dispositio: form-data",
        "Content-Transfer-Encoding: binary",
        "Content-Type: ",
        "Content-Type: text",
        "Content-Type: text/",
        "Content-Type: /plain",
        "Content-Type: text/plain;",
        "Content-Type: text/plain; charset=",
        "Content-Type: text/plain; charset=utf-8; a=b",
        "Content-Type: text/plain;  charset=utf-8",
        "Content-Type: text/plain; Charset=utf-8",
        "Content-Type: text/plain\n",
        "Content-Type: multipart/mixed; boundary=b",
    ] {
        check(&[DISPOSITION, header], &[("a.header", header), ("a", "x")]);
        // Without the usual header the part has no name.
        check(&[header], &[(".header", header), ("", "x")]);
    }
    // Spaces after the colon do not belong to the value.
    check(
        &[DISPOSITION, "X-A:  b"],
        &[("a.header", "X-A: b"), ("a", "x")],
    );
    for (header, names) in [
        ("Content-Disposition: attachment; name=a", &[][..]),
        ("Content-Disposition: form-data=b; name=a", &[]),
        ("Content-Disposition: name=a; form-data", &[]),
        ("Content-Disposition: form-data; name=a; b=c", &[]),
        (
            "Content-Disposition: form-data; name=a; =c; filename=d",
            &["d"],
        ),
        (
            "Content-Disposition: form-data; name=a; filename*0=b; filename =c",
            &[],
        ),
        // What follows a closing quote is in no parameter.
        (
            "Content-Disposition: form-data; name=a; filename=\"b\\\"c\"",
            &["b\\"],
        ),
        ("Content-Disposition: form-data; name=\"a\"b", &[]),
    ] {
        let names = names.iter().map(|name| ("a.filename", *name));
        let fields = names.chain([("a.header", header), ("a", "x")]);
        check(&[header], &fields.collect::<Vec<_>>());
    }
    let header = "Content-Disposition: ";
    check(&[header], &[("part-1.header", header), ("part-1", "x")]);
}

#[test]
fn a_plain_upload_has_only_its_file_name_more() {
    for kind in [
        "text/plain",
        "image/svg+xml",
        "application/vnd.a-b.c",
        "text/plain; charset=UTF-8",
        "text/plain;charset=\"utf-8\"",
    ] {
        let of_file = format!("{DISPOSITION}; filename=\"b.txt\"");
        let kind = format!("Content-type: {kind}");
        check(&[&of_file, &kind], &[("a.filename", "b.txt"), ("a", "x")]);
        check(&[DISPOSITION, &kind], &[("a", "x")]);
    }
    for disposition in [
        "content-disposition:form-data;NAME=a",
        "Content-Disposition: Form-Data ; name=\"a\" ;",
        "Content-Disposition: form-data; name=b;; name=a",
    ] {
        check(&[disposition], &[("a", "x")]);
    }
}

/// The examples of `docs/behaviour/multipart.md` for this value of the switch.
#[test]
fn the_examples_have_their_fields() {
    let text = include_str!("../../../docs/behaviour/multipart.md");
    let (_, section) = text.split_once("Examples with `Examined`").unwrap();
    let (_, block) = section.split_once("```text\n").unwrap();
    let (block, _) = block.split_once("```").unwrap();
    let strings = Regex::new(r#""((?:[^"\\]|\\.)*)""#).unwrap();
    for line in block.lines() {
        let texts = strings.captures_iter(line.as_bytes()).map(|found| {
            let text = String::from_utf8(found[1].to_vec()).unwrap();
            text.replace("\\r", "\r")
                .replace("\\n", "\n")
                .replace("\\\"", "\"")
        });
        let texts: Vec<_> = texts.collect();
        let (input, fields) = texts.split_first().unwrap();
        let fields: Vec<_> = fields
            .chunks(2)
            .map(|field| (&*field[0], &*field[1]))
            .collect();
        let (found, outcome) = examined(input);
        assert_eq!(found, kv(&fields), "{line}");
        let is_malformed = matches!(outcome, Outcome::Malformed { .. });
        assert_eq!(is_malformed, line.ends_with("; Malformed"), "{line}");
    }
    assert_eq!(block.lines().count(), 7);
}

/// Numbers with a fixed start.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from(self.0 >> 33).unwrap() % n
    }

    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        *all.get(self.below(all.len())).unwrap()
    }

    /// Up to `n` of the fragments, one after the other.
    fn text(&mut self, fragments: &[&str], n: usize) -> String {
        (0..self.below(n + 1)).map(|_| self.of(fragments)).collect()
    }

    /// The text in pieces, some of them empty.
    fn pieces<'a>(&mut self, mut text: &'a [u8]) -> Vec<&'a [u8]> {
        let longest = if text.len() < 10_000 { 8 } else { 5_000 };
        let mut pieces = Vec::new();
        while !text.is_empty() {
            let at = self.below(longest + 1).min(text.len());
            let (piece, rest) = text.split_at(at);
            pieces.push(piece);
            text = rest;
        }
        pieces.push(b"");
        pieces
    }
}

const LINES: &[&str] = &[
    "Content-Disposition: form-data; name=a; filename=b",
    "Content-Disposition: form-data; name=\"c\"; filename*=UTF-8''d%41",
    "Content-Disposition: form-data; filename=\"\"; e=f",
    "Content-Disposition: g",
    "Content-Type: text/plain",
    "Content-Type: h",
    "X-I:   j",
    ":",
    "K:",
];

/// Whole parts in most cases, and otherwise fragments that need not fit.
fn random_body(random: &mut Random) -> String {
    let mut body = "--B".to_owned();
    for _ in 0..random.below(4) {
        body += "\r\n";
        for _ in 0..random.below(5) {
            body += random.of(LINES);
            body += "\r\n";
        }
        if random.below(12) == 0 {
            body += random.of(&["L", "M_N: o", "\r", "\r\n--B", "\n"]);
        }
        body += "\r\n";
        body += &random.text(&["p", "\r\n", "--B", "-", "\r", "=", "%41"], 6);
        body += "\r\n--B";
    }
    if random.below(8) > 0 {
        body += "--";
    }
    body
}

/// A part before the others whose header gives its file name twice. Up to 64 KiB of output, `ratio`
/// does not apply.
fn long_body(random: &mut Random) -> String {
    let file_name = "b".repeat(random.below(80_000));
    let data = "x".repeat(random.below(80_000));
    let end = random.of(&["", "; z=1"]);
    let rest = random_body(random);
    format!(
        "--B\r\nContent-Disposition: form-data; name=a; filename={file_name}{end}\r\n\r\n\
         {data}\r\n{rest}"
    )
}

fn is_new(path: &[u8]) -> bool {
    path.ends_with(b".filename") || path.ends_with(b".header")
}

#[test]
fn ignored_gives_the_same_as_before() {
    let mut random = Random(34);
    let (mut new, mut complete) = (0, 0);
    for _ in 0..20_000 {
        let body = random_body(&mut random);
        let all = Limits::default();
        let (before, outcome, _) = run_with(PartHeaders::Ignored, all, [body.as_bytes()]);
        assert!(!before.iter().any(|(path, _)| is_new(path)), "{body:?}");
        let (mut after, same_outcome, _) = run_with(PartHeaders::Examined, all, [body.as_bytes()]);
        let count = after.len();
        after.retain(|(path, _)| !is_new(path));
        assert_eq!((after, same_outcome), (before, outcome), "{body:?}");
        new += count;
        complete += usize::from(outcome == Outcome::Complete);
    }
    assert!(new > 20_000 && complete > 10_000, "{new}, {complete}");
}

/// Reads whole headers with patterns, and compares the fields of one part.
#[test]
fn the_fields_are_what_a_simple_search_finds() {
    let field = Regex::new(
        r#"(?s-u)\A[ \t\n\x0b\x0c]*([^=;]*)(?:=(?:"([^"]*)(?:"([^;]*)|\z)|([^;]*)))?(;|\z)"#,
    )
    .unwrap();
    let encoded = Regex::new(r"(?s-u)\A[\w.:-]*'[A-Za-z0-9-]*'(.*)\z").unwrap();
    let plain = Regex::new(r#"(?-u)\A[\w.+-]+/[\w.+-]+(?:; ?charset="?[\w-]+"?)?\z"#).unwrap();
    // The decoder for header values knows the escapes. A name comes back as it was given.
    let decode = |text: &[u8], is_name: bool| {
        let (mut budget, mut sink) = (Budget::new(Limits::default()), Collect::default());
        let mut decoder = HeaderValue::new();
        // As an escape, nothing in the text ends the field.
        let text = String::from_utf8(text.to_vec()).unwrap();
        let safe = text.replace(';', "%3B").replace('"', "%22");
        let safe = if is_name { safe } else { format!("={safe}") };
        decoder
            .push(safe.as_bytes(), &mut budget, &mut sink)
            .unwrap();
        let _ = decoder.finish(&mut budget, &mut sink);
        let (name, value) = sink.fields.remove(0);
        if is_name { name } else { value }
    };
    let mut random = Random(35);
    let (mut files, mut headers) = (0, 0);
    for _ in 0..30_000 {
        let count = 1 + random.below(3);
        let lines: Vec<(&str, String)> = (0..count)
            .map(|_| {
                let is_type = random.below(4) == 0;
                if is_type {
                    let value = random.text(
                        &[
                            "a",
                            "/",
                            "+b",
                            "; ",
                            ";",
                            "charset=",
                            "\"",
                            "_",
                            "text/plain",
                            "\n",
                        ],
                        7,
                    );
                    return ("content-type", value.trim_start_matches(' ').to_owned());
                }
                let start = random.of(&["form-data", "form-data; ", "form-data;name=n;", ""]);
                let rest = random.text(
                    &[
                        "filename",
                        "filename=",
                        "; filename*=",
                        "UTF-8''",
                        "'",
                        "\"",
                        ";",
                        " ",
                        "=",
                        "%41",
                        "%",
                        "+",
                        "c",
                        "name=",
                        "\t",
                        "\n",
                        "file%6Eame=",
                        "; ",
                    ],
                    10,
                );
                let value = format!("{start}{rest}");
                (
                    "Content-Disposition",
                    value.trim_start_matches(' ').to_owned(),
                )
            })
            .collect();
        let dispositions = lines.iter().filter(|line| line.0 != "content-type").count();
        let mut expected = Vec::new();
        for (name, value) in &lines {
            let mut is_usual;
            if *name == "content-type" {
                is_usual = plain.is_match(value.as_bytes());
            } else {
                is_usual = dispositions == 1;
                let mut rest = Some(value.as_bytes());
                let mut is_first = true;
                while let Some(text) = rest {
                    let found = field.captures(text).unwrap();
                    let group = |n| found.get(n).map(|group| group.as_bytes());
                    let name = group(1).unwrap();
                    let value = group(2).or(group(4));
                    let ignored = group(3).unwrap_or_default();
                    is_usual &= ignored.trim_ascii().is_empty();
                    if is_first {
                        let name = name.trim_ascii().to_ascii_lowercase();
                        is_usual &= name == b"form-data" && value.is_none();
                    }
                    let raw = value.unwrap_or_default();
                    match &*decode(name, true).to_ascii_lowercase() {
                        b"filename" => expected.push(("filename", decode(raw, false))),
                        b"filename*" => expected.push((
                            "filename",
                            match encoded.captures(raw) {
                                Some(found) => decode(&found[1], false),
                                None => raw.to_vec(),
                            },
                        )),
                        b"name" => {}
                        name => is_usual &= is_first || name.is_empty() && raw.is_empty(),
                    }
                    is_first = false;
                    let is_last = group(5) == Some(b"");
                    rest = text.get(found[0].len()..).filter(|_| !is_last);
                }
            }
            if !is_usual {
                expected.push(("header", format!("{name}: {value}").into_bytes()));
            }
        }
        let texts: Vec<_> = lines.iter().map(|(n, v)| format!("{n}: {v}")).collect();
        let input = part(&texts.iter().map(|line| &**line).collect::<Vec<_>>());
        let (found, outcome) = examined(&input);
        assert_eq!(outcome, Outcome::Complete);
        let (data, found) = found.split_last().unwrap();
        let found: Vec<_> = found
            .iter()
            .map(|(path, value)| {
                let (name, kind) = path.split_at(data.0.len());
                assert_eq!(name, data.0);
                (std::str::from_utf8(kind).unwrap(), value.clone())
            })
            .collect();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(kind, value)| {
                (
                    if kind == "header" {
                        ".header"
                    } else {
                        ".filename"
                    },
                    value,
                )
            })
            .collect();
        files += expected
            .iter()
            .filter(|field| field.0 == ".filename")
            .count();
        headers += expected.iter().filter(|field| field.0 == ".header").count();
        assert_eq!(found, expected, "{input:?}");
    }
    assert!(files > 5_000 && headers > 5_000, "{files}, {headers}");
}

fn random_limits(random: &mut Random) -> Limits {
    let mut limits = Limits::default();
    if random.below(4) > 0 {
        match random.below(6) {
            0 => limits.body_bytes = random.below(400) as u64,
            1 => limits.work_bytes = random.below(400) as u64,
            2 => limits.output_bytes = random.below(200) as u64,
            3 => limits.fields = random.below(12) as u32,
            4 => limits.ratio = random.below(4) as u32,
            _ => {
                limits.body_bytes = random.below(400) as u64;
                limits.work_bytes = random.below(400) as u64;
                limits.output_bytes = random.below(200) as u64;
                limits.fields = random.below(12) as u32;
                limits.ratio = random.below(4) as u32;
            }
        }
    }
    limits
}

#[test]
fn every_split_gives_the_same_fields() {
    let mut random = Random(36);
    let (mut incomplete, mut complete) = (0, 0);
    for n in 0..20_000 {
        let body = if n % 20 == 0 {
            long_body(&mut random)
        } else {
            random_body(&mut random)
        };
        let limits = random_limits(&mut random);
        let whole = run_with(PartHeaders::Examined, limits, [body.as_bytes()]);
        let pieces = random.pieces(body.as_bytes());
        let cut = run_with(PartHeaders::Examined, limits, pieces);
        assert!(whole.0 == cut.0, "{body:.200} with {limits:?}");
        assert!(whole.1 == cut.1, "{body:.200} with {limits:?}");
        if let Outcome::Incomplete(_) = whole.1 {
            // Of the whole input more was counted at once.
            incomplete += 1;
        } else {
            assert!(whole.2 == cut.2, "{body:.200} with {limits:?}");
            complete += 1;
        }
    }
    assert!(incomplete > 5_000 && complete > 5_000);
    // The header repeats the file name, so there is more output than input before the data.
    let header = format!("{DISPOSITION}; filename={}; z=1", "b".repeat(40_000));
    let body = part(&[&header]) + &"x".repeat(100_000);
    let limits = Limits {
        ratio: 1,
        ..Limits::default()
    };
    let (fields, outcome, _) = run_with(PartHeaders::Examined, limits, [body.as_bytes()]);
    let (cut, cut_outcome, _) =
        run_with(PartHeaders::Examined, limits, body.as_bytes().chunks(1_000));
    assert_eq!((fields.len(), outcome), (3, Outcome::Complete));
    assert_eq!((cut.len(), cut_outcome), (3, Outcome::Complete));
    let body = part(&[LINES[1], "X-A: b", "Content-Type: text/plain"]);
    let whole = run_with(PartHeaders::Examined, Limits::default(), [body.as_bytes()]);
    for at in 0..=body.len() {
        let (left, right) = body.as_bytes().split_at(at);
        let cut = run_with(PartHeaders::Examined, Limits::default(), [left, b"", right]);
        assert_eq!(cut, whole, "split at {at}");
    }
}

/// `depth` and `layers` are never charged, as in `multipart.rs`.
#[test]
fn every_limit_ends_with_incomplete() {
    let all = Limits::default();
    let body = part(&[
        "Content-Disposition: form-data; name=a; filename=bcd",
        "X: e",
    ]);
    let fields = [("a.filename", "bcd"), ("a.header", "X: e"), ("a", "x")];
    // The text of a header does not count for `ratio`, but the file name does.
    let long = format!("{DISPOSITION}; filename={}", "b".repeat(70_000));
    let long = part(&[&long]);
    let headers = body.len() - "x\r\n--B--\r\n".len();
    let limits = |change: fn(&mut Limits, u64), n: usize| {
        let mut limits = all;
        change(&mut limits, n as u64);
        limits
    };
    let input = |limits: &mut Limits, n| limits.body_bytes = n;
    let work = |limits: &mut Limits, n| limits.work_bytes = n;
    let output = |limits: &mut Limits, n| limits.output_bytes = n;
    let count = |limits: &mut Limits, n| limits.fields = n as u32;
    let ratio = |limits: &mut Limits, n| limits.ratio = n as u32;
    for (limits, body, found, kind) in [
        // The fields are there as soon as the headers are complete.
        (limits(input, headers - 1), &body, 0, LimitKind::Body),
        (limits(work, headers - 1), &body, 0, LimitKind::Work),
        (limits(count, 0), &body, 0, LimitKind::Fields),
        (limits(count, 1), &body, 1, LimitKind::Fields),
        (limits(count, 2), &body, 2, LimitKind::Fields),
        // The path counts too.
        (limits(output, 12), &body, 0, LimitKind::Output),
        (limits(output, 13), &body, 1, LimitKind::Output),
        (limits(output, 25), &body, 2, LimitKind::Output),
        (limits(ratio, 0), &long, 0, LimitKind::Ratio),
    ] {
        let (fields_found, outcome, _) = run_with(PartHeaders::Examined, limits, [body.as_bytes()]);
        assert_eq!(fields_found, kv(&fields[..found]), "{limits:?}");
        assert_eq!(outcome, Outcome::Incomplete(kind), "{limits:?}");
    }
    let (found, outcome, _) =
        run_with(PartHeaders::Examined, limits(output, 27), [body.as_bytes()]);
    assert_eq!((found, outcome), (kv(&fields), Outcome::Complete));
}

#[test]
fn the_path_of_each_header_counts_as_output() {
    // Few bytes of input, but each field repeats the long name.
    let name = "n".repeat(500_000);
    let disposition = format!("Content-Disposition: form-data; name={name}");
    let mut headers = vec!["X:"; 100];
    headers.push(&disposition);
    let (fields, outcome) = examined(&part(&headers));
    assert_eq!(outcome, Outcome::Incomplete(LimitKind::Output));
    assert_eq!(fields.len(), 2);
}

#[test]
fn all_paths_of_a_body_have_their_own_limit() {
    // Each path has 1,024 bytes, so 1,024 of them are 1 MiB.
    let name = "n".repeat(1_024 - ".header".len());
    let disposition = format!("Content-Disposition: form-data; name={name}");
    let body = |counts: &[usize]| {
        let parts = counts.iter().map(|count| {
            let headers = "X:\r\n".repeat(*count);
            format!("--B\r\n{disposition}\r\n{headers}\r\nx\r\n")
        });
        parts.collect::<String>() + "--B--"
    };
    let (fields, outcome) = examined(&body(&[24, 1_000]));
    assert_eq!((fields.len(), outcome), (1_026, Outcome::Complete));
    let too_many = body(&[24, 1_001]);
    let limits = Limits::default();
    let whole = run_with(PartHeaders::Examined, limits, [too_many.as_bytes()]);
    assert_eq!(whole.1, Outcome::Incomplete(LimitKind::Output));
    assert_eq!(whole.0.len(), 1_025);
    let cut = run_with(PartHeaders::Examined, limits, too_many.as_bytes().chunks(7));
    assert!((whole.0, whole.1) == (cut.0, cut.1));
}

#[test]
fn an_enter_has_a_leave() {
    let mut random = Random(37);
    for _ in 0..5_000 {
        let body = random_body(&mut random);
        let limits = random_limits(&mut random);
        let mut budget = Budget::new(Limits { depth: 2, ..limits });
        budget.enter().unwrap();
        let mut sink = Collect::default();
        let mut decoder = Multipart::with_part_headers(b"B", PartHeaders::Examined);
        let _ = decoder.push(body.as_bytes(), &mut budget, &mut sink);
        let _ = decoder.finish(&mut budget, &mut sink);
        let state = format!("{budget:?}");
        assert!(state.contains(" depth: 1, depth_hit: false"), "{state}");
    }
}
