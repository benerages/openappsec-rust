//! The table, the terms and the examples of `docs/behaviour/select.md`.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::cell::Cell;

use oas_decode::{
    Budget, Choice, Context, Decoder, FileType, Format, Json, LearnedTypes, LimitKind, Limits,
    Location, LongValues, PartHeaders, Place, SampleType, Samples, Sink, Skipped, Stats, TypeSet,
    ValueKind, detect, select,
};
use oas_decode::{ContentType, Location::*};
use regex::bytes::Regex;

const BOUNDARY: &[u8] = b"B";
const NAME: &[u8] = b"outer.full.name";

/// A value and all that `select` asks about it.
#[derive(Clone, Copy, Debug)]
struct Given<'a> {
    value: &'a [u8],
    location: Location,
    content_type: ContentType,
    boundary: bool,
    depth: u8,
    key_depth: u16,
    key: &'a [u8],
    whole: bool,
    below_multipart: bool,
    in_binary: bool,
    file: Option<FileType>,
    learned: TypeSet,
    /// What the samples say about the value.
    types: TypeSet,
    binary: bool,
}

/// A value of depth 1.
fn at(location: Location, value: &[u8]) -> Given<'_> {
    Given {
        value,
        location,
        content_type: ContentType::Unknown,
        boundary: false,
        depth: 1,
        key_depth: 2,
        key: b"q",
        whole: true,
        below_multipart: false,
        in_binary: false,
        file: None,
        learned: TypeSet::default(),
        types: TypeSet::default(),
        binary: false,
    }
}

fn body(value: &[u8]) -> Given<'_> {
    at(Body, value)
}

fn param(value: &[u8]) -> Given<'_> {
    at(UrlParam, value)
}

fn set(kinds: &[SampleType]) -> TypeSet {
    let mut types = TypeSet::default();
    kinds.iter().for_each(|kind| types.insert(*kind));
    types
}

impl Given<'_> {
    /// The type was learned, and the value is of this type.
    fn with(self, kind: SampleType) -> Self {
        Self {
            learned: set(&[kind]),
            types: set(&[kind]),
            ..self
        }
    }

    /// The statistics of the text with decoded entities.
    fn stats(&self) -> Stats {
        let mut text = Vec::new();
        detect::decode_entities(self.value, &mut text);
        Stats::of(&text)
    }

    fn select_with(&self, budget: &mut Budget) -> Result<Option<Choice>, LimitKind> {
        self.select_counted(budget).0
    }

    /// Also how often `types`, `is_binary` and `learned` were called.
    fn select_counted(
        &self,
        budget: &mut Budget,
    ) -> (Result<Option<Choice>, LimitKind>, [usize; 3]) {
        let calls = Calls {
            given: self,
            types: Cell::new(0),
            binary: Cell::new(0),
            learned: Cell::new(0),
        };
        let place = Place {
            depth: self.depth,
            key_depth: self.key_depth,
            key: self.key,
            name: NAME,
            whole: self.whole,
            below_multipart: self.below_multipart,
            in_binary: self.in_binary,
            file: self.file,
        };
        let context = Context {
            location: self.location,
            content_type: self.content_type,
            boundary: self.boundary.then_some(BOUNDARY),
            samples: &calls,
            learned: &calls,
            long_values: LongValues::Parts,
            part_headers: PartHeaders::Ignored,
        };
        let result = select(self.value, &self.stats(), &place, &context, budget);
        let counts = [&calls.types, &calls.binary, &calls.learned].map(Cell::get);
        (result, counts)
    }

    fn select(&self) -> Option<Choice> {
        self.select_with(&mut Budget::new(Limits::default()))
            .unwrap()
    }
}

/// Answers for one value and counts the questions.
struct Calls<'a> {
    given: &'a Given<'a>,
    types: Cell<usize>,
    binary: Cell<usize>,
    learned: Cell<usize>,
}

impl Samples for Calls<'_> {
    fn types(&self, value: &[u8]) -> TypeSet {
        assert_eq!(value, self.given.value);
        self.types.set(self.types.get() + 1);
        self.given.types
    }

    fn is_binary(&self, value: &[u8]) -> bool {
        assert_eq!(value, self.given.value);
        self.binary.set(self.binary.get() + 1);
        self.given.binary
    }
}

impl LearnedTypes for Calls<'_> {
    fn learned(&self, location: Location, name: &[u8]) -> TypeSet {
        assert_eq!((location, name), (self.given.location, NAME));
        self.learned.set(self.learned.get() + 1);
        self.given.learned
    }
}

struct Nothing;

impl Sink for Nothing {
    fn field(&mut self, _path: &[u8], _value: &[u8], _kind: ValueKind) {}
    fn skipped(&mut self, _what: Skipped, _bytes: u64) {}
    fn external_entity(&mut self, _path: &[u8]) {}
}

fn json_has_an_error(value: &[u8]) -> bool {
    let mut json = Json::new(b"");
    let mut budget = Budget::new(Limits::default());
    json.push(value, &mut budget, &mut Nothing).unwrap();
    json.is_malformed()
}

const DELIMITERS: [(u8, SampleType, u8, &[u8]); 5] = [
    (22, SampleType::AmpersandDelimiter, b'&', b"amp"),
    (17, SampleType::Pipes, b'|', b"pipe"),
    (19, SampleType::SemicolonDelimiter, b';', b"sem"),
    (20, SampleType::AsteriskDelimiter, b'*', b"asterisk"),
    (21, SampleType::CommaDelimiter, b',', b"comma"),
];

/// The table, written down a second time. It computes every row.
struct Plain {
    pair_text: [Regex; 5],
}

impl Plain {
    fn new() -> Self {
        let pattern = |byte: u8| {
            let d = format!("\\x{byte:02x}");
            format!("(?s-u)\\A(?:[^{d}=]*=[^{d}]*{d})*(?:[^{d}=]*=[^{d}]*)?\\z")
        };
        Self {
            pair_text: DELIMITERS.map(|(_, _, byte, _)| Regex::new(&pattern(byte)).unwrap()),
        }
    }

    /// Every row that fits, in the order of the table.
    fn rows(&self, given: &Given<'_>) -> Vec<(u8, Choice)> {
        let v = given.value;
        let has = given.stats();
        let has_part = |part: &[u8]| v.windows(part.len()).any(|window| window == part);
        let (depth, location) = (given.depth, given.location);
        let is_body = location == Body;
        let first_body = depth == 1 && is_body;
        let is_query = given.key == b"query";

        let of_type = |kind| given.learned.contains(kind) && given.types.contains(kind);
        let html = of_type(SampleType::HtmlInput) && location != Referer && location != Url;
        let graphql_place = given.whole
            && (is_query && depth == 1 && [UrlParam, RefererParam].contains(&location)
                || first_body && given.content_type == ContentType::GraphQl
                || is_query && depth == 2 && is_body && given.content_type == ContentType::Json);
        let bracket = v.starts_with(b"[") || v.starts_with(b"{");
        let json = bracket && detect::looks_like_json(v);
        let xml = v.len() > 4
            && v[0] == b'<'
            && ![Referer, RefererParam, Url, UrlParam].contains(&location)
            && !detect::starts_with_html_tag(&v[1..]);
        let binary = (depth == 1 || depth == 2 && given.below_multipart)
            && (of_type(SampleType::BinaryInput) || given.binary);
        let pdf = detect::has_pdf_header(v);
        let file = detect::file_type(v);
        let bare = has_part(b"%c0") || has_part(b"%C0");
        let bad = has_part(b"%c1") || has_part(b"%C1");
        let group_a = has.slash && (has.colon || has.equal) && !has.less;
        let pairs = has.amp
            && has.two_equal
            && !given.in_binary
            && (!has.space || location == Cookie && given.key_depth == 2);
        let query = detect::query_offset(v, &has).filter(|_| group_a);
        let encoded = has.url_encoded && !bad;
        let form = |percent| Format::UrlEncoded {
            separator: b'&',
            percent,
            plus: true,
        };

        let mut rows = vec![
            (1, detect::is_screened_json(v), Format::ScreenedJson),
            (
                2,
                first_body && detect::is_sensor_data(v),
                Format::SensorData,
            ),
            (
                3,
                depth == 2 && location == Cookie && detect::prefixed_json(v).is_some(),
                Format::Json,
            ),
            (4, html, Format::Html),
            (5, is_body && v.starts_with(b"\x1f\x8b"), Format::Gzip),
            (6, detect::is_php(v), Format::Php),
            (
                7,
                graphql_place && !v.is_empty() && json_has_an_error(v),
                Format::GraphQl,
            ),
            (8, bracket && detect::is_confluence(v), Format::Confluence),
            (9, json && has_part(b"%22") && !has.quote, Format::Percent),
            (10, json, Format::Json),
            (11, xml, Format::Xml),
            (12, first_body && given.boundary, Format::Multipart),
            (13, binary && pdf, Format::Pdf),
            (
                14,
                binary && !pdf && file.is_some(),
                Format::File(file.unwrap_or(FileType::Pdf)),
            ),
            (15, binary && !pdf && file.is_none(), Format::Binary),
            (
                16,
                given.file.is_some(),
                Format::File(given.file.unwrap_or(FileType::Pdf)),
            ),
        ];
        let learned = DELIMITERS
            .iter()
            .position(|(_, kind, ..)| given.learned.contains(*kind));
        for (index, (row, kind, separator, name)) in DELIMITERS.into_iter().enumerate() {
            let fits = learned == Some(index) && given.types.contains(kind);
            let pair_text = self.pair_text[index].is_match(v);
            let as_pairs = Format::UrlEncoded {
                separator,
                percent: true,
                plus: true,
            };
            let as_list = Format::Delimited { separator, name };
            rows.push((row, fits && pair_text, as_pairs));
            // Pipes have two rows, the others have two halves of one row.
            let is_pipe = separator == b'|';
            rows.push((
                if is_pipe { 18 } else { row },
                fits && (is_pipe || !pair_text),
                as_list,
            ));
        }
        rows.extend([
            (23, query.is_some(), form(encoded)),
            (24, group_a && !bare && pairs, form(encoded)),
            (25, group_a && !bare && encoded, Format::Percent),
            (26, !group_a && !bare && pairs, form(has.url_encoded)),
            (27, !group_a && !bare && encoded, Format::Percent),
            (28, detect::json_param(v).is_some(), Format::Pairs),
        ]);
        rows.sort_by_key(|(row, ..)| *row);
        let fitting = rows.into_iter().filter(|(_, fits, _)| *fits);
        fitting
            .map(|(row, _, format)| {
                let offset = match row {
                    3 => detect::prefixed_json(v).unwrap(),
                    23 => query.unwrap(),
                    _ => 0,
                };
                (row, Choice { format, offset })
            })
            .collect()
    }
}

fn plain_choice(format: Format) -> Option<Choice> {
    Some(Choice { format, offset: 0 })
}

fn form(separator: u8, percent: bool) -> Format {
    Format::UrlEncoded {
        separator,
        percent,
        plus: true,
    }
}

fn list(separator: u8, name: &'static [u8]) -> Format {
    Format::Delimited { separator, name }
}

const SCREENED: &[u8] = br#""{\"a\":\"b\"}""#;
const SENSOR: &[u8] = br#"{"sensor_data":"x"}"#;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n00000000";
const PDF: &[u8] = b"%PDF-1.7 0123456789";

/// A row, a value that fits it, its choice, and values in which one condition is missing.
type Row<'a> = (u8, Given<'a>, Choice, Vec<(Given<'a>, Option<Choice>)>);

fn table() -> Vec<Row<'static>> {
    let first = |format| Choice { format, offset: 0 };
    let mut rows: Vec<Row<'static>> = Vec::new();
    let mut row = |number, fits, choice, misses| rows.push((number, fits, choice, misses));

    row(
        1,
        param(SCREENED),
        first(Format::ScreenedJson),
        vec![(param(br#""{\"a\":1}""#), None)],
    );

    let fits = body(SENSOR);
    let misses = vec![
        (Given { depth: 2, ..fits }, plain_choice(Format::Json)),
        (param(SENSOR), plain_choice(Format::Json)),
        (body(br#"{"sensor_dat":"x"}"#), plain_choice(Format::Json)),
    ];
    row(2, fits, first(Format::SensorData), misses);

    let fits = Given {
        depth: 2,
        ..at(Cookie, br#"5-{"a":1}"#)
    };
    let misses = vec![
        (Given { depth: 1, ..fits }, None),
        (Given { depth: 3, ..fits }, None),
        (
            Given {
                location: Header,
                ..fits
            },
            None,
        ),
        (
            Given {
                value: br#"5+{"a":1}"#,
                ..fits
            },
            None,
        ),
    ];
    let choice = Choice {
        format: Format::Json,
        offset: 2,
    };
    row(3, fits, choice, misses);

    let fits = param(b"plain").with(SampleType::HtmlInput);
    let nothing = TypeSet::default();
    let misses = vec![
        (
            Given {
                learned: nothing,
                ..fits
            },
            None,
        ),
        (
            Given {
                types: nothing,
                ..fits
            },
            None,
        ),
        (
            Given {
                location: Referer,
                ..fits
            },
            None,
        ),
        (
            Given {
                location: Url,
                ..fits
            },
            None,
        ),
    ];
    row(4, fits, first(Format::Html), misses);

    let misses = vec![(param(b"\x1f\x8bx"), None), (body(b"\x1f\x8cx"), None)];
    row(5, body(b"\x1f\x8bx"), first(Format::Gzip), misses);

    row(
        6,
        param(b"i:1;"),
        first(Format::Php),
        vec![(param(b"i:x;"), None)],
    );

    let fits = Given {
        key: b"query",
        ..param(b"{a}")
    };
    let misses = vec![
        (Given { key: b"q", ..fits }, None),
        (Given { value: b"", ..fits }, None),
        (
            Given {
                value: br#"{"a":1}"#,
                ..fits
            },
            plain_choice(Format::Json),
        ),
    ];
    row(7, fits, first(Format::GraphQl), misses);

    let misses = vec![(param(b"{a:b|c|}"), None), (param(b"a:b|c}"), None)];
    row(8, param(b"{a:b|c}"), first(Format::Confluence), misses);

    let misses = vec![
        // `looks_like_json` does not fit.
        (param(b"{%22a%22 1}"), None),
        // No `%22`.
        (param(b"[%2"), plain_choice(Format::Json)),
        // A quote after the bytes that `looks_like_json` reads.
        (
            param(b"{%22a%22:[1,2,3,4,5]}\""),
            plain_choice(Format::Json),
        ),
    ];
    row(9, param(b"{%22a%22:1}"), first(Format::Percent), misses);

    let misses = vec![(param(br#"{"a" 1}"#), None), (param(br#" {"a":1}"#), None)];
    row(10, param(br#"{"a":1}"#), first(Format::Json), misses);

    let fits = body(b"<abcd>x</abcd>");
    let mut misses = vec![
        (body(b"<abc"), None),
        (body(b"abcd>x</abcd>"), None),
        (body(b"<b>x</b>"), None),
    ];
    for location in [Referer, RefererParam, Url, UrlParam] {
        misses.push((Given { location, ..fits }, None));
    }
    row(11, fits, first(Format::Xml), misses);

    let fits = Given {
        boundary: true,
        ..body(b"plain")
    };
    let misses = vec![
        (Given { depth: 2, ..fits }, None),
        (
            Given {
                location: Header,
                ..fits
            },
            None,
        ),
        (
            Given {
                boundary: false,
                ..fits
            },
            None,
        ),
    ];
    row(12, fits, first(Format::Multipart), misses);

    for (number, value, format) in [
        (13, PDF, Format::Pdf),
        (14, PNG, Format::File(FileType::Png)),
        (15, &b"plain"[..], Format::Binary),
    ] {
        let binary = Given {
            binary: true,
            ..param(value)
        };
        let mut misses = vec![
            (
                Given {
                    binary: false,
                    ..binary
                },
                None,
            ),
            (Given { depth: 2, ..binary }, None),
        ];
        // The last condition of rows 13 to 15 is the header.
        misses.push(match number {
            13 | 14 => (
                Given {
                    value: b"plain",
                    ..binary
                },
                plain_choice(Format::Binary),
            ),
            _ => (
                Given {
                    value: PNG,
                    ..binary
                },
                plain_choice(Format::File(FileType::Png)),
            ),
        });
        if number == 14 {
            misses.push((
                Given {
                    value: PDF,
                    ..binary
                },
                plain_choice(Format::Pdf),
            ));
        }
        row(number, binary, first(format), misses);
        let learned = param(value).with(SampleType::BinaryInput);
        let misses = vec![
            (
                Given {
                    learned: nothing,
                    ..learned
                },
                None,
            ),
            (
                Given {
                    types: nothing,
                    ..learned
                },
                None,
            ),
        ];
        row(number, learned, first(format), misses);
    }

    let fits = Given {
        file: Some(FileType::Jpeg),
        ..param(b"plain")
    };
    let misses = vec![(Given { file: None, ..fits }, None)];
    row(16, fits, first(Format::File(FileType::Jpeg)), misses);

    // The value is pair text, and then it is not.
    let values: [(&[u8], &[u8]); 5] = [
        (b"a=1&b=", b"a&b=2"),
        (b"a=1|b=2", b"a=1|b"),
        (b"a=1;b=2", b"a=1;b"),
        (b"a=1*b=2", b"a=1*b"),
        (b"a=1,b=2", b"a=1,b"),
    ];
    for ((number, kind, separator, name), (pairs, other)) in DELIMITERS.into_iter().zip(values) {
        let not_learned = |given: Given<'static>, choice| {
            vec![
                (
                    Given {
                        learned: nothing,
                        ..given
                    },
                    choice,
                ),
                (
                    Given {
                        types: nothing,
                        ..given
                    },
                    choice,
                ),
            ]
        };
        let as_pairs = param(pairs).with(kind);
        let as_list = param(other).with(kind);
        // Without the learned type, `a=1&b=` fits row 26.
        let without = (separator == b'&').then_some(first(form(b'&', false)));
        row(
            number,
            as_pairs,
            first(form(separator, true)),
            not_learned(as_pairs, without),
        );
        let second = if separator == b'|' { 18 } else { number };
        row(
            second,
            as_list,
            first(list(separator, name)),
            not_learned(as_list, None),
        );
    }

    let query = |offset, percent| Choice {
        format: form(b'&', percent),
        offset,
    };
    let misses = vec![
        // No `?`.
        (param(b"/p,a=1&b=2"), Some(query(0, false))),
        // Not in group A.
        (param(b"/p?a=1&b=2<"), Some(query(0, false))),
        (param(b"/p?a"), None),
    ];
    row(23, param(b"/p?a=1&b=2"), query(3, false), misses);

    let fits = param(b"a/b=1&c=2");
    let misses = vec![
        (param(b"a/b=1&c=2%c0"), None),
        (param(b"a/b=1,c=2"), None),
        (param(b"a/b=1&c"), None),
        (param(b"a/b=1&c= 2"), None),
        (
            Given {
                in_binary: true,
                ..fits
            },
            None,
        ),
    ];
    row(24, fits, first(form(b'&', false)), misses);

    let misses = vec![
        (param(b"/a%20=b%c0"), None),
        (param(b"/a%20=b%c1"), None),
        (param(b"/a%20=b "), None),
    ];
    row(25, param(b"/a%20=b"), first(Format::Percent), misses);

    let fits = param(b"a=1&b=2");
    let misses = vec![
        (param(b"a=1&b=2%c0"), None),
        (param(b"a=1,b=2"), None),
        (param(b"a=1&b"), None),
        (param(b"a=1&b= 2"), None),
        (
            Given {
                in_binary: true,
                ..fits
            },
            None,
        ),
    ];
    row(26, fits, first(form(b'&', false)), misses);

    let misses = vec![
        (param(b"a%20b%c0"), None),
        (param(b"a%20b%C1"), None),
        (param(b"a%20b "), None),
    ];
    row(27, param(b"a%20b"), first(Format::Percent), misses);

    row(
        28,
        param(br#"a={"b":1}x"#),
        first(Format::Pairs),
        vec![(param(br#"a={"b":1}"#), None)],
    );
    rows
}

#[test]
fn each_row_has_a_value_that_fits_and_one_that_does_not() {
    let plain = Plain::new();
    let rows = table();
    let mut numbers = Vec::new();
    for (row, fits, choice, misses) in &rows {
        // The value belongs to this row and to no earlier one.
        assert_eq!(plain.rows(fits)[0], (*row, *choice), "{row} {fits:?}");
        assert_eq!(fits.select(), Some(*choice), "{row} {fits:?}");
        assert!(!misses.is_empty(), "{row}");
        for (given, choice) in misses {
            let found = given.select();
            assert_eq!(found, *choice, "{row} {given:?}");
            assert_ne!(
                plain.rows(given).first().map(|(row, _)| *row),
                Some(*row),
                "{given:?}"
            );
        }
        numbers.push(*row);
    }
    numbers.sort_unstable();
    numbers.dedup();
    assert!(numbers.into_iter().eq(1..=28));
    // Both halves.
    for row in 19..=22 {
        assert_eq!(rows.iter().filter(|(number, ..)| *number == row).count(), 2);
    }
    // Row 29.
    assert_eq!(param(b"plain").select(), None);
}

#[test]
fn the_first_row_decides() {
    let plain = Plain::new();
    let graphql = |value| Given {
        content_type: ContentType::GraphQl,
        ..body(value)
    };
    let binary = |given| Given {
        binary: true,
        ..given
    };
    let file = |given| Given {
        file: Some(FileType::Jpeg),
        ..given
    };
    let pairs: Vec<(u8, u8, Given<'_>, Choice)> = vec![
        // 1 and 2: they begin with other bytes.
        // 2 and 3: depth 1 and depth 2.
        (
            3,
            4,
            Given {
                depth: 2,
                ..at(Cookie, b"5-{}")
            }
            .with(SampleType::HtmlInput),
            Choice {
                format: Format::Json,
                offset: 2,
            },
        ),
        (
            4,
            5,
            body(b"\x1f\x8bx").with(SampleType::HtmlInput),
            plain_choice(Format::Html).unwrap(),
        ),
        // 5 and 6: they begin with other bytes.
        (6, 7, graphql(b"N;"), plain_choice(Format::Php).unwrap()),
        (
            7,
            8,
            graphql(b"{a:b|c}"),
            plain_choice(Format::GraphQl).unwrap(),
        ),
        (
            8,
            9,
            param(b"{%22abcdefghijkl%22:x|y}"),
            plain_choice(Format::Confluence).unwrap(),
        ),
        (
            9,
            10,
            param(b"{%22a%22:1}"),
            plain_choice(Format::Percent).unwrap(),
        ),
        // 10 and 11: they begin with other bytes.
        (
            11,
            12,
            Given {
                boundary: true,
                ..body(b"<abcd>x</abcd>")
            },
            plain_choice(Format::Xml).unwrap(),
        ),
        (
            12,
            13,
            binary(Given {
                boundary: true,
                ..body(PDF)
            }),
            plain_choice(Format::Multipart).unwrap(),
        ),
        // 13 and 14, 14 and 15: the later row asks that the earlier one does not fit.
        (
            15,
            16,
            file(binary(param(b"plain"))),
            plain_choice(Format::Binary).unwrap(),
        ),
        (
            16,
            17,
            file(param(b"a=1|b=2").with(SampleType::Pipes)),
            plain_choice(Format::File(FileType::Jpeg)).unwrap(),
        ),
        (
            17,
            18,
            param(b"a=1|b=2").with(SampleType::Pipes),
            plain_choice(form(b'|', true)).unwrap(),
        ),
        // 18 to 22: at most one delimiter is picked. The halves of a row exclude each other.
        (
            22,
            23,
            param(b"/p?a=1&b=2").with(SampleType::AmpersandDelimiter),
            plain_choice(form(b'&', true)).unwrap(),
        ),
        (
            23,
            24,
            param(b"/p?a=1&b=2"),
            Choice {
                format: form(b'&', false),
                offset: 3,
            },
        ),
        (
            24,
            25,
            param(b"/a%20b=1&c=2"),
            plain_choice(form(b'&', true)).unwrap(),
        ),
        // 25 and 26: group A and group B.
        (
            26,
            27,
            param(b"a%20b=1&c=2"),
            plain_choice(form(b'&', true)).unwrap(),
        ),
        (
            27,
            28,
            param(b"a%20=[b:12"),
            plain_choice(Format::Percent).unwrap(),
        ),
    ];
    for (first, second, given, choice) in pairs {
        let rows = plain.rows(&given);
        let numbers: Vec<_> = rows.iter().map(|(row, _)| *row).collect();
        assert!(
            numbers.starts_with(&[first, second]),
            "{numbers:?} {given:?}"
        );
        assert_eq!(given.select(), Some(choice), "{given:?}");
    }
}

#[test]
fn the_examples() {
    let json = plain_choice(Format::Json);
    assert_eq!(body(br#"{"a":1}"#).select(), json);
    let with_boundary = Given {
        boundary: true,
        ..body(br#"{"a":1}"#)
    };
    assert_eq!(with_boundary.select(), json);
    let cookie = Given {
        depth: 2,
        ..at(Cookie, br#"5-{"a":1}"#)
    };
    assert_eq!(
        cookie.select(),
        Some(Choice {
            format: Format::Json,
            offset: 2
        })
    );
    assert_eq!(
        param(b"/p?a=1&b=2").select(),
        Some(Choice {
            format: Format::UrlEncoded {
                separator: b'&',
                percent: false,
                plus: true
            },
            offset: 3
        })
    );
    assert_eq!(body(b"a=1&b=2").select(), plain_choice(form(b'&', false)));
    assert_eq!(param(b"a%20b").select(), plain_choice(Format::Percent));
    assert_eq!(body(b"<abcd>x</abcd>").select(), plain_choice(Format::Xml));
    assert_eq!(param(b"<abcd>x</abcd>").select(), None);
    assert_eq!(
        param(br#"a={"b":1}x"#).select(),
        plain_choice(Format::Pairs)
    );
    for location in [Url, UrlParam, Referer, RefererParam, Header, Cookie, Body] {
        for depth in 1..4 {
            let given = Given {
                depth,
                ..at(location, b"plain")
            };
            assert_eq!(given.select(), None, "{given:?}");
        }
    }
}

#[test]
fn escapes_in_ampersand_pairs() {
    for (value, percent, offset) in [
        // Row 23.
        (&b"/p?a=%201&b=2"[..], true, 3),
        (b"/p?a=%201&b=%c1", false, 3),
        (b"/p?a=%201&b=%C1", false, 3),
        (b"/p?a=%201&b={", false, 3),
        // Row 24.
        (b"/p,a=%201&b=2", true, 0),
        (b"/p,a=%201&b=%c1", false, 0),
        // Row 26.
        (b"a=%201&b=2", true, 0),
        (b"a=%201&b=%c1", true, 0),
        (b"a=%201&b={", false, 0),
    ] {
        let given = param(value);
        let format = form(b'&', percent);
        assert_eq!(given.select(), Some(Choice { format, offset }), "{given:?}");
    }
}

#[test]
fn a_match_without_name_and_value_gives_pairs_too() {
    assert_eq!(detect::json_param(b"a=[1,2,3]"), Some(None));
    assert_eq!(param(b"a=[1,2,3]").select(), plain_choice(Format::Pairs));
}

#[test]
fn the_learned_delimiter_is_picked_in_a_fixed_order() {
    // One piece without a `=`, so that the name says which delimiter was picked.
    let value = param(b"a&b|c;d*e,f");
    let all: Vec<_> = DELIMITERS.iter().map(|(_, kind, ..)| *kind).collect();
    for (index, (_, kind, separator, name)) in DELIMITERS.into_iter().enumerate() {
        let given = Given {
            learned: set(&all[index..]),
            types: set(&all),
            ..value
        };
        let choice = plain_choice(list(separator, name));
        assert_eq!(given.select(), choice, "{given:?}");
        // The value is of all types but the picked one.
        let others: Vec<_> = all.iter().copied().filter(|other| *other != kind).collect();
        let given = Given {
            types: set(&others),
            ..given
        };
        assert_eq!(given.select(), None, "{given:?}");
    }
}

#[test]
fn pair_text_may_end_with_an_empty_piece() {
    for (_, kind, separator, name) in DELIMITERS {
        let text = |text: &[u8]| -> Vec<u8> {
            let byte = |byte: &u8| if *byte == b'|' { separator } else { *byte };
            text.iter().map(byte).collect()
        };
        for value in [
            &b"a=1|b=2|"[..],
            b"a=1|b=2",
            b"a=1",
            b"=|=",
            b"a==1|b=",
            b"",
        ] {
            let value = text(value);
            let given = param(&value).with(kind);
            let choice = plain_choice(form(separator, true));
            assert_eq!(given.select(), choice, "{given:?}");
        }
        for value in [&b"a=1||b=2"[..], b"|a=1", b"a=1|b", b"a", b"a=1||", b"|"] {
            let value = text(value);
            let given = param(&value).with(kind);
            let choice = plain_choice(list(separator, name));
            assert_eq!(given.select(), choice, "{given:?}");
        }
    }
}

#[test]
fn the_statistics_decide_not_the_value() {
    let given = param(b"/p?a&#61;1");
    let choice = Some(Choice {
        format: form(b'&', false),
        offset: 3,
    });
    assert_eq!(given.select(), choice);
    // The quote is only in the decoded text.
    let given = param(b"{%22a%22:[1,2,3,4]}");
    assert_eq!(given.select(), plain_choice(Format::Percent));
    let given = param(b"{%22a%22:[1,2,3,4]}&quot;");
    assert_eq!(given.select(), plain_choice(Format::Json));
    // Statistics that have nothing to do with the value.
    let place = Place {
        depth: 1,
        key_depth: 2,
        key: b"q",
        name: NAME,
        whole: true,
        below_multipart: false,
        in_binary: false,
        file: None,
    };
    let given = param(b"plain");
    let calls = Calls {
        given: &given,
        types: Cell::new(0),
        binary: Cell::new(0),
        learned: Cell::new(0),
    };
    let context = Context {
        location: UrlParam,
        content_type: ContentType::Unknown,
        boundary: None,
        samples: &calls,
        learned: &calls,
        long_values: LongValues::Parts,
        part_headers: PartHeaders::Ignored,
    };
    let stats = Stats::of(b"a=1&b=2");
    let mut budget = Budget::new(Limits::default());
    let found = select(b"plain", &stats, &place, &context, &mut budget);
    assert_eq!(found, Ok(plain_choice(form(b'&', false))));
}

/// The three cases.
fn graphql_places(value: &[u8]) -> [Given<'_>; 4] {
    let query = |location| Given {
        key: b"query",
        ..at(location, value)
    };
    [
        query(UrlParam),
        query(RefererParam),
        Given {
            content_type: ContentType::GraphQl,
            ..body(value)
        },
        Given {
            depth: 2,
            content_type: ContentType::Json,
            ..query(Body)
        },
    ]
}

#[test]
fn the_graphql_place() {
    let graphql = plain_choice(Format::GraphQl);
    for given in graphql_places(b"{a}") {
        assert_eq!(given.select(), graphql, "{given:?}");
        let part = Given {
            whole: false,
            ..given
        };
        assert_eq!(part.select(), None, "{part:?}");
        let deeper = Given {
            depth: given.depth + 1,
            ..given
        };
        assert_eq!(deeper.select(), None, "{deeper:?}");
        let elsewhere = Given {
            location: Header,
            ..given
        };
        assert_eq!(elsewhere.select(), None, "{elsewhere:?}");
        // JSON, also if it stops early or if a second value follows.
        for value in [&br#"{"a":1}"#[..], br#"{"a":"#, br#"{"a":1} {}"#] {
            let given = Given { value, ..given };
            assert!(!json_has_an_error(value));
            assert_ne!(given.select(), graphql, "{given:?}");
        }
        // A control character is an error, although the decoder goes on after it.
        let given = Given {
            value: b"{\"a\":\"\x01\"}",
            ..given
        };
        assert_eq!(given.select(), graphql, "{given:?}");
    }
    let [url_param, _, body, json] = graphql_places(b"{a}");
    for given in [url_param, json] {
        for key in [&b""[..], b"Query", b"query.a", b"a.query"] {
            let given = Given { key, ..given };
            assert_eq!(given.select(), None, "{given:?}");
        }
    }
    // The content type decides for a body, and the name does not matter at depth 1.
    for given in [body, json] {
        let content_type = ContentType::Unknown;
        let given = Given {
            content_type,
            ..given
        };
        assert_eq!(given.select(), None, "{given:?}");
    }
    let given = Given { key: b"", ..body };
    assert_eq!(given.select(), graphql);
}

#[test]
fn top_data() {
    let binary = Given {
        binary: true,
        ..body(b"plain")
    };
    for (depth, below_multipart, fits) in [
        (1, false, true),
        (1, true, true),
        (2, false, false),
        (2, true, true),
        (3, true, false),
    ] {
        let given = Given {
            depth,
            below_multipart,
            ..binary
        };
        let choice = plain_choice(Format::Binary).filter(|_| fits);
        assert_eq!(given.select(), choice, "{given:?}");
    }
}

#[test]
fn whole_matters_only_for_graphql() {
    for (row, fits, choice, _) in table() {
        let part = Given {
            whole: false,
            ..fits
        };
        let expected = (row != 7).then_some(choice);
        assert_eq!(part.select(), expected, "{row} {part:?}");
    }
}

#[test]
fn learned_types_and_the_types_of_the_value_are_both_needed() {
    let every_type = set(&[
        SampleType::HtmlInput,
        SampleType::BinaryInput,
        SampleType::Pipes,
        SampleType::SemicolonDelimiter,
        SampleType::AsteriskDelimiter,
        SampleType::CommaDelimiter,
        SampleType::AmpersandDelimiter,
    ]);
    let nothing = TypeSet::default();
    for (learned, types, choice) in [
        (nothing, every_type, None),
        (every_type, nothing, None),
        (every_type, every_type, plain_choice(Format::Html)),
    ] {
        let given = Given {
            learned,
            types,
            ..param(b"plain")
        };
        assert_eq!(given.select(), choice, "{given:?}");
    }
}

#[test]
fn ampersand_pairs() {
    let pairs = plain_choice(form(b'&', false));
    let cookie = at(Cookie, b"a=1&b= 2");
    let other_depth = Given {
        key_depth: 3,
        ..cookie
    };
    let header = Given {
        location: Header,
        ..cookie
    };
    for (given, choice) in [
        (param(b"a=1&b=2"), pairs),
        (param(b"&=="), pairs),
        (cookie, pairs),
        (other_depth, None),
        (header, None),
        (
            Given {
                in_binary: true,
                ..cookie
            },
            None,
        ),
    ] {
        assert_eq!(given.select(), choice, "{given:?}");
    }
}

#[test]
fn binary() {
    // Either the samples say it, or the type was learned and fits.
    let plain = param(b"plain");
    let choice = plain_choice(Format::Binary);
    let is_binary = Given {
        binary: true,
        ..plain
    };
    assert_eq!(is_binary.select(), choice);
    assert_eq!(plain.with(SampleType::BinaryInput).select(), choice);
    let not_of_the_type = Given {
        learned: set(&[SampleType::BinaryInput]),
        ..plain
    };
    assert_eq!(not_of_the_type.select(), None);
}

/// Only in group B, `%c1` does not turn off the escapes of the pairs.
#[test]
fn group_a_and_group_b() {
    for (value, group_a) in [
        (&b"a/b=1&c=%c1"[..], true),
        (b"a/b:=1&c=%c1", true),
        (b"a:b=1&c=%c1", false),
        (b"ab=1&c=%c1", false),
    ] {
        let given = param(value);
        let choice = plain_choice(form(b'&', !group_a));
        assert_eq!(given.select(), choice, "{given:?}");
    }
    // With a `:` and no `=`, and with a `<`: the query is read only in group A.
    let query = |value| param(value).select().map(|choice| choice.offset);
    assert_eq!(query(b"http://h/p?a=1&b=2"), Some(11));
    assert_eq!(query(b"http://h/p?a=1&b=2<"), Some(0));
    assert_eq!(query(b"http://h/p?a"), Some(11));
}

fn work(work_bytes: u64) -> Budget {
    Budget::new(Limits {
        work_bytes,
        ..Limits::default()
    })
}

#[test]
fn a_limit_ends_the_choice() {
    for (row, fits, choice, misses) in table() {
        let once = u64::try_from(fits.value.len()).unwrap();
        let all = if row == 7 { 2 * once } else { once };
        assert_eq!(fits.select_with(&mut work(all)), Ok(Some(choice)), "{row}");
        let less = fits.select_with(&mut work(all - 1));
        assert_eq!(less, Err(LimitKind::Work), "{row}");
        if row == 7 {
            // In another place, row 7 does not run.
            let (elsewhere, choice) = misses[0];
            assert_eq!(elsewhere.select_with(&mut work(once)), Ok(choice));
            // It runs also if it does not fit.
            let json = br#"{"a":1}"#;
            let given = Given {
                value: json,
                ..fits
            };
            let all = 2 * u64::try_from(json.len()).unwrap();
            let choice = plain_choice(Format::Json);
            assert_eq!(given.select_with(&mut work(all)), Ok(choice));
            let less = given.select_with(&mut work(all - 1));
            assert_eq!(less, Err(LimitKind::Work));
        }
    }
    // An earlier row fits, so row 7 does not run.
    let [given, ..] = graphql_places(b"N;");
    let choice = plain_choice(Format::Php);
    assert_eq!(given.select_with(&mut work(2)), Ok(choice));
}

#[test]
fn row_7_leaves_the_budget_alone() {
    let limits = Limits {
        body_bytes: 3,
        depth: 2,
        fields: 4,
        layers: 5,
        output_bytes: 6,
        ..Limits::default()
    };
    let value = br#"[[[[1,2,3,4,5,"long text",{"a":{"b":"c"}}]]]] ]"#;
    let malformed = [&value[..], b"]"].concat();
    for value in [&value[..value.len() - 2], &malformed] {
        for given in graphql_places(value) {
            let mut budget = Budget::new(limits);
            let choice = if json_has_an_error(value) {
                Format::GraphQl
            } else {
                Format::Json
            };
            assert_eq!(given.select_with(&mut budget), Ok(plain_choice(choice)));
            assert_eq!(budget.input(3), Ok(()));
            assert_eq!(budget.input(1), Err(LimitKind::Body));
            assert_eq!(budget.output(6), Ok(()));
            assert_eq!(budget.output(1), Err(LimitKind::Output));
            for _ in 0..4 {
                assert_eq!(budget.field(), Ok(()));
            }
            assert_eq!(budget.field(), Err(LimitKind::Fields));
            for _ in 0..2 {
                assert_eq!(budget.enter(), Ok(()));
            }
            assert_eq!(budget.enter(), Err(LimitKind::Depth));
            for _ in 0..5 {
                assert_eq!(budget.enter_layer(), Ok(()));
            }
            assert_eq!(budget.enter_layer(), Err(LimitKind::Layers));
        }
    }
}

/// The limits for row 7 are as high as their types allow. Only the depth can be reached.
#[test]
fn a_limit_in_row_7_is_no_answer() {
    let most = usize::from(u16::MAX);
    let deep = vec![b'['; most];
    for given in graphql_places(&deep) {
        assert_eq!(given.select(), plain_choice(Format::Json));
    }
    let deeper = vec![b'['; most + 1];
    for given in graphql_places(&deeper) {
        let mut budget = Budget::new(Limits::default());
        assert_eq!(given.select_with(&mut budget), Err(LimitKind::Depth));
    }
    // The same value where row 7 does not run.
    assert_eq!(body(&deeper).select(), plain_choice(Format::Json));
}

#[test]
fn the_samples_are_asked_at_most_once() {
    let calls = |given: Given<'_>| {
        let mut budget = Budget::new(Limits::default());
        let (result, calls) = given.select_counted(&mut budget);
        result.unwrap();
        calls
    };
    let learned = set(&[
        SampleType::HtmlInput,
        SampleType::BinaryInput,
        SampleType::Pipes,
        SampleType::CommaDelimiter,
    ]);
    let asks_for_all = Given {
        learned,
        ..param(b"plain")
    };
    assert_eq!(calls(asks_for_all), [1, 1, 1]);
    // Nothing was learned.
    assert_eq!(calls(param(b"plain")), [0, 1, 1]);
    for (row, fits, _, misses) in table() {
        for given in misses.into_iter().map(|(given, _)| given).chain([fits]) {
            let [types, binary, learned] = calls(given);
            assert!(types <= 1 && binary <= 1 && learned <= 1, "{row} {given:?}");
            assert!(types == 0 || !given.learned.is_empty(), "{row} {given:?}");
        }
    }
}

/// SplitMix64 with a fixed start.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }

    fn types(&mut self, one_in: usize) -> TypeSet {
        let mut types = TypeSet::default();
        for kind in [SampleType::HtmlInput, SampleType::BinaryInput]
            .into_iter()
            .chain(DELIMITERS.map(|(_, kind, ..)| kind))
        {
            if self.one_in(one_in) {
                types.insert(kind);
            }
        }
        types
    }

    fn given<'a>(&mut self, value: &'a [u8]) -> Given<'a> {
        let locations = [
            Url,
            UrlParam,
            Referer,
            RefererParam,
            Header,
            Cookie,
            Body,
            Body,
        ];
        let content_types = [
            ContentType::Unknown,
            ContentType::Json,
            ContentType::GraphQl,
        ];
        Given {
            value,
            location: self.of(&locations),
            content_type: self.of(&content_types),
            boundary: self.one_in(4),
            depth: self.of(&[1, 1, 2, 3]),
            key_depth: self.of(&[1, 2, 3]),
            key: self.of(&[b"query", b"", b"q"]),
            whole: !self.one_in(4),
            below_multipart: self.one_in(2),
            in_binary: self.one_in(8),
            file: self.one_in(8).then_some(FileType::Jpeg),
            learned: if self.one_in(2) {
                self.types(4)
            } else {
                TypeSet::default()
            },
            types: self.types(2),
            binary: self.one_in(8),
        }
    }
}

const STARTS: &[&[u8]] = &[
    b"",
    b"",
    b"a",
    b"\"{\\\"a\\\":\\\"",
    b"{\"sensor_data\":\"",
    b"5-{",
    b"\x1f\x8b",
    b"i:1",
    b"{",
    b"[",
    b"{%22a%22:",
    b"{%22abcdefghijkl",
    b"{a:b|c}",
    b"{\"a\":1",
    b"<abcd",
    b"<b",
    b"a={",
    b"a=[1,",
    PDF,
    PNG,
    b"/p?",
    b"/p",
    b"http://h/",
    b"a%20",
    b"a=1&b=",
];

const PARTS: &[&[u8]] = &[
    b"a", b"a", b"1", b"=", b"=", b"=1", b"&", b"/", b":", b"?", b"{", b"}", b"[", b"]", b"\"",
    b"|", b";", b"*", b",", b"<", b">", b" ", b"-", b"\0", b"%20", b"%22", b"%c0", b"%C1",
    b"&#61;", b"\xe9",
];

#[test]
fn a_plain_version_of_the_table_agrees() {
    let plain = Plain::new();
    let mut random = Random(20);
    let mut value = Vec::new();
    // So often a row decided. The last one is row 29.
    let mut counts = [0_usize; 30];
    for _ in 0..1_000_000 {
        value.clear();
        value.extend_from_slice(random.of(STARTS));
        for _ in 0..random.below(10) {
            value.extend_from_slice(random.of(PARTS));
        }
        let given = random.given(&value);
        let expected = plain.rows(&given).first().copied();
        let mut budget = Budget::new(Limits::default());
        let (found, [types, binary, learned]) = given.select_counted(&mut budget);
        assert_eq!(found, Ok(expected.map(|(_, choice)| choice)), "{given:?}");
        assert!(types <= 1 && binary <= 1 && learned <= 1, "{given:?}");
        assert!(types == 0 || !given.learned.is_empty(), "{given:?}");
        counts[usize::from(expected.map_or(29, |(row, _)| row))] += 1;
    }
    assert_eq!(counts[0], 0);
    assert!(counts[1..].iter().all(|count| *count > 500), "{counts:?}");
}
