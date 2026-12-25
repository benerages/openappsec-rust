#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use std::time::{Duration, Instant};

use common::{Collect, Fields, kv};
use oas_decode::{Budget, Decoder, LimitKind, Limits, Outcome, Xml};

const COMPLETE: Outcome = Outcome::Complete;

fn malformed(offset: u64) -> Outcome {
    Outcome::Malformed { offset }
}

fn run_pieces(limits: Limits, pieces: &[&[u8]]) -> (Collect, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Xml::new();
    let mut pushed = Ok(());
    for piece in pieces {
        pushed = pushed.and(decoder.push(piece, &mut budget, &mut sink));
        assert_eq!(decoder.stopped_at(), None);
    }
    assert!(sink.fields.is_empty() && sink.entities.is_empty());
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    assert!(sink.skipped.is_empty());
    (sink, outcome)
}

fn run_with(limits: Limits, input: &[u8]) -> (Fields, Outcome) {
    let (sink, outcome) = run_pieces(limits, &[input]);
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(Limits::default(), input)
}

/// Checks fields and outcome.
fn check(input: &str, fields: &[(&str, &str)], outcome: Outcome) {
    assert_eq!(run(input.as_bytes()), (kv(fields), outcome), "{input:?}");
}

#[test]
fn the_text_of_an_element_comes_after_its_children() {
    check(
        "<a>sta<b>zzz</b>rt</a>",
        &[("a.b", "zzz"), ("a", "start")],
        COMPLETE,
    );
    check("<a><b/></a>", &[("a.b", "")], COMPLETE);
}

#[test]
fn attributes_come_before_the_text() {
    check(
        "<a k=\"v\" l='w'>t</a>",
        &[("a.k", "v"), ("a.l", "w"), ("a", "t")],
        COMPLETE,
    );
}

#[test]
fn a_prefix_is_not_part_of_the_path() {
    check("<p:a xmlns:p=\"u\">x</p:a>", &[("a", "x")], COMPLETE);
}

#[test]
fn every_piece_of_text_is_trimmed() {
    check("<a>a\r\n\r\n b</a>", &[("a", "ab")], COMPLETE);
    check("<a>foo äbar</a>", &[("a", "fooäbar")], COMPLETE);
    // From a lone CR on, and from a CR LF with a CR after it, the text is one piece.
    check("<a>a \r b\r\n c</a>", &[("a", "ab\n c")], COMPLETE);
    check("<a>a\r\n\r\n b\r\n c</a>", &[("a", "ab\n c")], COMPLETE);
}

#[test]
fn references_stay_or_become_their_character() {
    check(
        "<a>x &foo; &lt;b&gt; y</a>",
        &[("a", "x&foo;<b>y")],
        COMPLETE,
    );
    check(
        "<a k=\"x&amp;y&lt;\"/>",
        &[("a.k", "x&y<"), ("a", "")],
        COMPLETE,
    );
}

#[test]
fn the_end_of_a_cdata_section_stays_in_text() {
    check("<a>]]>&foo;</a>", &[("a", "]]>&foo;")], malformed(3));
    check("<a>x ]]> y</a>", &[("a", "x ]]> y")], malformed(5));
}

#[test]
fn a_script_element_makes_the_input_malformed_from_its_start() {
    check("<script>x</script>", &[("script", "x")], malformed(0));
    check("<a><n:SCRIPT/></a>", &[("a.SCRIPT", "")], malformed(3));
}

#[test]
fn an_external_entity_is_one_event_with_an_empty_path() {
    let input = b"<!DOCTYPE a [<!ENTITY e SYSTEM \"f\">]><a>x</a>";
    let (sink, outcome) = run_pieces(Limits::default(), &[input]);
    assert_eq!(sink.entities, [b""]);
    assert_eq!((sink.fields, outcome), (kv(&[("a", "x")]), COMPLETE));
}

#[test]
fn elements_count_for_the_depth() {
    let nested = |n: usize| ["<a>".repeat(n), "x".into(), "</a>".repeat(n)].concat();
    let (fields, outcome) = run(nested(40).as_bytes());
    assert_eq!((fields.len(), outcome), (1, COMPLETE));
    let too_deep = (vec![], Outcome::Incomplete(LimitKind::Depth));
    assert_eq!(run(nested(41).as_bytes()), too_deep);
    assert_eq!(run("<a>".repeat(41).as_bytes()), too_deep);
}

#[test]
fn a_dot_in_a_name_keeps_the_path_right() {
    let (a, b) = ("A".repeat(500), "B".repeat(600));
    let input = format!("<r><p.q><{a}><{b}><m>1</m></{b}><n>2</n></{a}><o>3</o></p.q><s>4</s></r>");
    let expected = [
        (&*format!("r.p.q.{a}.{b}.m"), "1"),
        (&*format!("r.p.q.{a}.n"), "2"),
        ("r.p.q.o", "3"),
        ("r.s", "4"),
    ];
    check(&input, &expected, COMPLETE);
}

#[test]
fn an_entity_that_contains_itself_ends() {
    check(
        "<!DOCTYPE a [<!ENTITY e \"x&e;y\">]><a k=\"&e;\">&e;</a>",
        &[("a.k", "x&e;y"), ("a", "x&e;y")],
        COMPLETE,
    );
    check(
        "<!DOCTYPE a [<!ENTITY e \"1&f;\"><!ENTITY f \"2&e;\">]><a>&e;&f;</a>",
        &[("a", "12&e;21&f;")],
        COMPLETE,
    );
}

/// `levels` entities, each with ten references to the one before.
fn nested_entities(levels: usize, text: &str) -> String {
    let mut input = format!("<!DOCTYPE a [<!ENTITY e0 \"{text}\">");
    for level in 1..levels {
        let inner = format!("&e{};", level - 1).repeat(10);
        input += &format!("<!ENTITY e{level} \"{inner}\">");
    }
    input + &format!("]><a>&e{};</a>", levels - 1)
}

#[test]
fn nested_entities_hit_the_output_limit() {
    let input = nested_entities(12, "0123456789");
    let any_ratio = Limits {
        ratio: u32::MAX,
        ..Limits::default()
    };
    for (limits, kind) in [
        (any_ratio, LimitKind::Output),
        (Limits::default(), LimitKind::Ratio),
    ] {
        let expected = (vec![], Outcome::Incomplete(kind));
        assert_eq!(run_with(limits, input.as_bytes()), expected);
        let attribute = input.replace("<a>", "<a k=\"").replace("</a>", "\"/>");
        assert_eq!(run_with(limits, attribute.as_bytes()), expected);
    }
}

#[test]
fn nested_entities_without_text_hit_the_work_limit() {
    let input = nested_entities(12, "");
    let expected = (vec![], Outcome::Incomplete(LimitKind::Work));
    assert_eq!(run_with(Limits::default(), input.as_bytes()), expected);
}

#[test]
fn a_long_chain_of_entities_is_no_recursion() {
    let count = 20_000;
    let mut input = String::from("<!DOCTYPE a [<!ENTITY e0 \"x\">");
    for at in 1..count {
        input += &format!("<!ENTITY e{at} \"&e{};\">", at - 1);
    }
    input += &format!("]><a>&e{};</a>", count - 1);
    check(&input, &[("a", "x")], COMPLETE);
}

#[test]
fn references_in_a_value_are_decoded_once_when_it_is_declared() {
    // `&#38;` becomes `&` in the declaration, and `&lt;` a character where the entity is used.
    check(
        "<!DOCTYPE a [<!ENTITY e \"&#38;lt;&#60;b &#38;#62;\">]><a k='&e;'>&e;</a>",
        &[("a.k", "<<b >"), ("a", "<<b >")],
        COMPLETE,
    );
}

#[test]
fn every_encoding_is_read() {
    let text = "<a>x\u{e4}\u{1f600}</a>";
    let units = || text.encode_utf16();
    let little: Vec<u8> = units().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = units().flat_map(u16::to_be_bytes).collect();
    let expected = (kv(&[("a", "x\u{e4}\u{1f600}")]), COMPLETE);
    assert_eq!(run(&[b"\xff\xfe", &little[..]].concat()), expected);
    assert_eq!(run(&[b"\xfe\xff", &big[..]].concat()), expected);
    let declared = |name: &str, rest: &[u8]| {
        [
            format!("<?xml version='1.0' encoding='{name}'?>").as_bytes(),
            rest,
        ]
        .concat()
    };
    for (name, rest, value, is_complete) in [
        ("ISO-8859-1", &b"<a>\xe4\x80</a>"[..], "\u{e4}\u{80}", true),
        (
            "Windows-1252",
            b"<a>\xe4\x80\x9f</a>",
            "\u{e4}\u{20ac}\u{178}",
            true,
        ),
        ("windows-1252", b"<a>\x81</a>", "\u{fffd}", false),
        ("US-ascii", b"<a>x</a>", "x", true),
        ("us-ascii", b"<a>\xc3\xa4</a>", "\u{e4}", false),
        ("utf-8", b"<a>\xc3\xa4</a>", "\u{e4}", true),
        ("utf-7", b"<a>\xc3\xa4</a>", "\u{e4}", false),
        ("utf-16", b"<a>x</a>", "x", false),
    ] {
        let (fields, outcome) = run(&declared(name, rest));
        assert_eq!(fields, kv(&[("a", value)]), "{name}");
        assert_eq!(outcome == COMPLETE, is_complete, "{name}: {outcome:?}");
    }
}

#[test]
fn the_offset_counts_the_bytes_of_the_input() {
    // The name of the end tag is the first error in each of them.
    for (start, unit) in [
        (&b"\xff\xfe"[..], 2),
        (b"\xfe\xff", 2),
        (b"\xef\xbb\xbf", 1),
    ] {
        let text = "<a>\u{20ac}</b>";
        let units = text.encode_utf16();
        let body: Vec<u8> = match start[0] {
            0xff => units.flat_map(u16::to_le_bytes).collect(),
            0xfe => units.flat_map(u16::to_be_bytes).collect(),
            _ => text.bytes().collect(),
        };
        let before = if unit == 2 { 2 + 2 * 6 } else { 3 + 8 };
        let (_, outcome) = run(&[start, &body[..]].concat());
        assert_eq!(outcome, malformed(before), "{start:?}");
    }
    let latin = b"<?xml version='1.0' encoding='iso-8859-1'?><a>\xe4\xe4</b>";
    assert_eq!(run(latin).1, malformed(50));
    // Half a unit at the end, and a surrogate without its partner.
    assert_eq!(run(b"\xff\xfe<\0a\0/\0>\0x").1, malformed(10));
    let (fields, outcome) = run(b"\xff\xfe<\0a\0>\0\0\xd8x\0<\0/\0a\0>\0");
    assert_eq!((fields, outcome), (kv(&[("a", "\u{fffd}x")]), malformed(8)));
}

#[test]
fn attributes_with_a_default_value_follow() {
    check(
        "<!DOCTYPE a [<!ATTLIST a k CDATA \"1\" l NMTOKENS \" 2  &#51; \" m CDATA #IMPLIED>\
         <!ATTLIST a k CDATA \"4\" m CDATA \"5\" n (x|y) #FIXED 'x'>]><a l='  6  7 '/>",
        &[("a.l", "6 7"), ("a.k", "1"), ("a.n", "x"), ("a", "")],
        COMPLETE,
    );
}

#[test]
fn two_things_that_are_no_error_alone_are_one_together() {
    for input in [
        "<n:a>x</n:a>",
        "<a n:k=''>x</a>",
        "<a>&foo;</a>",
        "<a><?xml?></a>",
    ] {
        assert_eq!(run(input.as_bytes()).1, COMPLETE, "{input}");
    }
    for input in [
        "<n:a>&foo;</n:a>",
        "<a>&foo;<b n:k=''/></a>",
        "<n:a xmlns:n=''><?xml?></n:a>",
    ] {
        assert_ne!(run(input.as_bytes()).1, COMPLETE, "{input}");
    }
    check("<n:a xmlns:n='u:'>&foo;</n:a>", &[("a", "&foo;")], COMPLETE);
    check(
        "<a><b xmlns:n='u:'/>&foo;<n:c/></a>",
        &[("a.b", ""), ("a.c", ""), ("a", "&foo;")],
        malformed(25),
    );
}

#[test]
fn a_tag_that_cannot_be_read_ends_at_the_next_bracket() {
    check(
        "<a><b k='1' l=v m='>'>x</b>y</a>",
        &[("a.b.k", "1"), ("a.b", "'>x"), ("a", "y")],
        malformed(14),
    );
    // What follows the name of an end tag is text.
    check(
        "<a><b>x</b0<c k='v'>y</c></a>",
        &[("a.b", "x"), ("a.c.k", "v"), ("a.c", "y")],
        malformed(9),
    );
}

#[test]
fn an_element_after_broken_declarations_is_found() {
    for (input, offset) in [
        ("<!DOCTYPE a [ ><a>x</a>", 14),
        ("<!DOCTYPE a [<!E<a>x</a>", 13),
        ("<!DOCTYPE a ![<!ELEMENT a ANY>]><a>x</a>", 12),
        ("<!DOCTYPE a>[%p;]><a>x</a>", 12),
    ] {
        check(input, &[("a", "x")], malformed(offset));
    }
}

#[test]
fn a_control_character_ends_a_comment() {
    check(
        "<a><!-- \x01<b/>x</a>",
        &[("a.b", ""), ("a", "x")],
        malformed(8),
    );
    check(
        "<a><?p \x01<b/>x</a>",
        &[("a.b", ""), ("a", "x")],
        malformed(7),
    );
    check("<!-- \x01 --><a>x</a>", &[], malformed(5));
}

#[test]
fn defaults_that_are_no_fields_hit_the_work_limit() {
    let mut input = String::from("<!DOCTYPE a [<!ATTLIST a ");
    for at in 0..10_000 {
        input += &format!("xmlns:p{at} CDATA 'u:' ");
    }
    input += &format!(">]><r>{}</r>", "<a/>".repeat(5_000));
    let (fields, outcome) = run(input.as_bytes());
    assert_eq!(outcome, Outcome::Incomplete(LimitKind::Work));
    assert!(fields.len() < 5_000);
}

/// Input that needs more than `each` units of work for each of its `steps`, but less than twice
/// as many.
fn check_work_of_steps(input: &str, steps: usize, each: usize) {
    for (each, is_enough) in [(each, false), (each * 2, true)] {
        let limits = Limits {
            work_bytes: (input.len() + each * steps) as u64,
            ..Limits::default()
        };
        let (_, outcome) = run_with(limits, input.as_bytes());
        let expected = if is_enough {
            COMPLETE
        } else {
            Outcome::Incomplete(LimitKind::Work)
        };
        assert_eq!(outcome, expected, "{limits:?}");
    }
}

#[test]
fn each_reference_in_the_value_of_an_entity_is_more_work_than_its_bytes() {
    let inner = "&e;".repeat(100);
    let outer = "&f;".repeat(1_000);
    let input = format!("<!DOCTYPE a [<!ENTITY e \"\"><!ENTITY f \"{inner}\">]><a>{outer}</a>");
    check_work_of_steps(&input, 100 * 1_000, 32);
}

#[test]
fn each_default_of_an_element_is_more_work_than_its_bytes() {
    let mut input = String::from("<!DOCTYPE a [<!ATTLIST a ");
    for at in 0..100 {
        input += &format!("xmlns:p{at} CDATA 'u:' ");
    }
    input += &format!(">]><r>{}</r>", "<a/>".repeat(1_000));
    check_work_of_steps(&input, 100 * 1_000, 64);
}

/// The shortest of some runs, so that other load on the machine counts less.
fn time(input: &str) -> Duration {
    let runs = (0..5).map(|_| {
        let start = Instant::now();
        assert_eq!(run(input.as_bytes()).1, COMPLETE);
        start.elapsed()
    });
    runs.min().unwrap()
}

/// `input` makes a document with this name of an element and this many attributes. Together they
/// may take little more time than each of them alone.
fn check_long_name(input: impl Fn(&str, usize) -> String) {
    let long = "a".repeat(200_000);
    let alone = time(&input("a", 5_000)) + time(&input(&long, 1));
    let both = time(&input(&long, 5_000));
    assert!(both < alone * 8, "{both:?}, alone {alone:?}");
}

#[test]
fn the_name_of_an_element_is_not_read_again_for_each_attribute() {
    // Declarations of prefixes are no fields. So the long path does not count for the output.
    check_long_name(|name, count| {
        let mut input = format!("<!DOCTYPE a [<!ATTLIST b k CDATA ''>]><{name}");
        for at in 0..count {
            input += &format!(" xmlns:k{at}=''");
        }
        input + "/>"
    });
}

#[test]
fn the_name_of_an_element_is_not_read_again_for_each_declaration() {
    check_long_name(|name, count| {
        let declarations = " k CDATA ''".repeat(count);
        format!("<!DOCTYPE a [<!ATTLIST {name}{declarations}>]><b/>")
    });
}

#[test]
fn an_attlist_that_cannot_be_read_to_its_end_keeps_what_was_declared() {
    for rest in ["l>]><a/>", "1<a/>", "l CDATA '2'1<a/>"] {
        let input = format!("<!DOCTYPE a [<!ATTLIST a k CDATA '1' {rest}");
        let (fields, outcome) = run(input.as_bytes());
        assert!(matches!(outcome, Outcome::Malformed { .. }), "{input}");
        assert_eq!(fields, kv(&[("a.k", "1"), ("a", "")]), "{input}");
    }
}

#[test]
fn an_attribute_with_two_prefixes_for_one_name_is_there_twice() {
    let start = "<a xmlns:p='u:' xmlns:q='u:' p:k='1' ";
    let input = format!("{start}q:k='2'/>");
    let fields = [("a.k", "1"), ("a.k", "2"), ("a", "")];
    check(&input, &fields, malformed(start.len() as u64));
    check(&input.replace("q='u:'", "q='v:'"), &fields, COMPLETE);
}

#[test]
fn input_of_four_bytes_has_no_field() {
    for input in ["", "<a/>", "\0", "&&&&"] {
        assert_eq!(run(input.as_bytes()), (vec![], COMPLETE), "{input:?}");
    }
    check("<b />", &[("b", "")], COMPLETE);
}

/// The value of a string in the notation of the text.
fn unescaped(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'\\' => match bytes.next().unwrap() {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'x' => {
                    let digits = [bytes.next().unwrap(), bytes.next().unwrap()];
                    u8::from_str_radix(str::from_utf8(&digits).unwrap(), 16).unwrap()
                }
                byte @ (b'\\' | b'"') => byte,
                byte => panic!("{byte}"),
            },
            _ => byte,
        });
    }
    out
}

/// Splits `"string" rest`.
fn string(text: &str) -> (Vec<u8>, &str) {
    let text = text.strip_prefix('"').unwrap();
    let mut is_escaped = false;
    let end = text.bytes().position(|byte| {
        let ends = byte == b'"' && !is_escaped;
        is_escaped = byte == b'\\' && !is_escaped;
        ends
    });
    let (string, rest) = text.split_at(end.unwrap());
    (unescaped(string), &rest[1..])
}

#[test]
fn every_example_of_the_text_is_right() {
    let text = include_str!("../../../docs/behaviour/xml.md");
    let examples = text.split("```text\n").nth(1).unwrap();
    let examples = examples.split("```").next().unwrap();
    let mut count = 0;
    for line in examples.lines() {
        let (input, rest) = string(line);
        let mut rest = rest.strip_prefix(" => ").unwrap();
        if let Some((before, ids)) = rest.split_once("  [") {
            assert!(ids.starts_with("xml-"), "{line}");
            rest = before;
        }
        let is_malformed = rest.ends_with("; Malformed");
        rest = rest.strip_suffix("; Malformed").unwrap_or(rest);
        let mut entities = 0;
        let mut fields = Vec::new();
        if rest != "no field" {
            loop {
                if let Some(after) = rest.strip_prefix("external entity") {
                    entities += 1;
                    rest = after;
                } else {
                    let (path, after) = string(rest);
                    let (value, after) = string(after.strip_prefix(' ').unwrap());
                    fields.push((path, value));
                    rest = after;
                }
                if rest.is_empty() {
                    break;
                }
                rest = rest.strip_prefix(", ").unwrap();
            }
        }
        let (sink, outcome) = run_pieces(Limits::default(), &[&input]);
        assert_eq!(sink.fields, fields, "{line}");
        assert_eq!(sink.entities.len(), entities, "{line}");
        let is_right = match outcome {
            Outcome::Malformed { offset } => is_malformed && offset <= input.len() as u64,
            _ => outcome == COMPLETE && !is_malformed,
        };
        assert!(is_right, "{line}: {outcome:?}");
        count += 1;
    }
    assert!(count >= 200, "{count}");
}

/// Inputs that use every part of the decoder.
const MIXED: &[&[u8]] = &[
    b"<!DOCTYPE a [<!ENTITY e 'v&#38;lt;'><!ENTITY f SYSTEM 'u'><!ATTLIST a l ID 'd'>]>\
      <a k='x&amp;&e;'>t\r\n &e;<n:b>\xc3\xa4 ]]></n:b><![CDATA[ c ]]><!-- c -->&foo;</a>",
    b"\xff\xfe<\0a\0>\0\xe4\0<\0b\0/\0>\0<\0/\0a\0>\0",
    b"<?xml version='1.0' encoding='windows-1252'?><a>\x80</a>",
    b"<a>x\r\xe4\x01<b k='1' l=v>y</c></a",
];

#[test]
fn every_split_gives_the_same_fields() {
    for &input in MIXED {
        let whole = run(input);
        for first in 0..=input.len() {
            for second in [first, first + 1, first + 3, input.len()] {
                let second = second.min(input.len());
                let pieces = [
                    &input[..first],
                    &input[first..second],
                    &[],
                    &input[second..],
                ];
                let (sink, outcome) = run_pieces(Limits::default(), &pieces);
                assert_eq!((sink.fields, outcome), whole, "{first} {second}");
            }
        }
    }
}

#[test]
fn every_limit_ends_with_incomplete() {
    let input = b"<!DOCTYPE a [<!ENTITY e 'vvvvvvvv'>]><a k='1'><b>&e;&e;</b></a>";
    let default = Limits::default();
    let (all, outcome) = run(input);
    assert_eq!((all.len(), outcome), (2, COMPLETE));
    for (limits, kind, count) in [
        (
            Limits {
                body_bytes: 50,
                ..default
            },
            LimitKind::Body,
            1,
        ),
        (
            Limits {
                depth: 1,
                ..default
            },
            LimitKind::Depth,
            1,
        ),
        (
            Limits {
                fields: 1,
                ..default
            },
            LimitKind::Fields,
            1,
        ),
        (
            Limits {
                output_bytes: 12,
                ..default
            },
            LimitKind::Output,
            1,
        ),
        (
            Limits {
                work_bytes: 70,
                ..default
            },
            LimitKind::Work,
            1,
        ),
        (
            Limits {
                work_bytes: 50,
                ..default
            },
            LimitKind::Work,
            1,
        ),
    ] {
        let (fields, outcome) = run_with(limits, input);
        assert_eq!(outcome, Outcome::Incomplete(kind), "{limits:?}");
        assert_eq!(fields, all[..count], "{limits:?}");
    }
    // The ratio counts only from 64 KiB of output on.
    let long = nested_entities(6, "0123456789");
    let limits = Limits {
        ratio: 1,
        ..default
    };
    assert_eq!(
        run_with(limits, long.as_bytes()).1,
        Outcome::Incomplete(LimitKind::Ratio)
    );
    // This decoder never charges `layers`: only nested decoding opens them.
    let limits = Limits {
        layers: 0,
        ..default
    };
    assert_eq!(run_with(limits, input), (all, COMPLETE));
}

#[test]
fn input_that_was_cut_off_does_not_count_for_the_ratio() {
    let input = format!(
        "<!DOCTYPE a [<!ENTITY e '{}'>]><a>{}</a>{}",
        "x".repeat(1000),
        "<a>&e;</a>".repeat(200),
        " ".repeat(200_000)
    );
    let limits = Limits {
        body_bytes: 3500,
        ratio: 20,
        ..Limits::default()
    };
    let (whole, outcome) = run_with(limits, input.as_bytes());
    for size in [1, 7, 3499, 3502] {
        let pieces: Vec<_> = input.as_bytes().chunks(size).collect();
        let (sink, cut) = run_pieces(limits, &pieces);
        assert_eq!((&sink.fields, cut), (&whole, outcome), "pieces of {size}");
    }
}

#[test]
fn a_limit_counts_more_than_an_error() {
    let limits = Limits {
        body_bytes: 20,
        ..Limits::default()
    };
    let input = b"<a><b>x</c><d>y</d></a>";
    let expected = (
        kv(&[("a.b", "x"), ("a.d", "y")]),
        Outcome::Incomplete(LimitKind::Body),
    );
    assert_eq!(run_with(limits, input), expected);
}

#[test]
fn an_enter_has_a_leave() {
    let too_deep: &[u8] = b"<a><b><c><d>";
    for input in MIXED.iter().copied().chain([
        too_deep,
        b"<a><b>",
        b"<a><b k=",
        b"<a><b></a>",
        b"<a><b/><b/></a>",
        b"<a><b/><1>",
    ]) {
        for fields in [0, 1, 100] {
            let mut budget = Budget::new(Limits {
                depth: 4,
                fields,
                ..Limits::default()
            });
            budget.enter().unwrap();
            let mut sink = Collect::default();
            let mut decoder = Xml::new();
            let _ = decoder.push(input, &mut budget, &mut sink);
            let outcome = decoder.finish(&mut budget, &mut sink);
            let is_too_deep = outcome == Outcome::Incomplete(LimitKind::Depth);
            assert_eq!(is_too_deep, input == too_deep, "{}", input.escape_ascii());
            // After the limit was hit, `enter` always fails. Only this output has the depth.
            let state = format!("{budget:?}");
            assert!(state.contains(" depth: 1, depth_hit: "), "{state}");
        }
    }
}

#[test]
fn a_limit_that_was_hit_stops_further_input() {
    let limits = Limits {
        body_bytes: 10,
        ..Limits::default()
    };
    let pieces: &[&[u8]] = &[b"<a>x</a>", b"   ", b"<b>"];
    let (sink, outcome) = run_pieces(limits, pieces);
    assert_eq!(sink.fields, kv(&[("a", "x")]));
    assert_eq!(outcome, Outcome::Incomplete(LimitKind::Body));
}
