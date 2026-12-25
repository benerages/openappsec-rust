//! Fragments of HTML.
#![allow(clippy::arithmetic_side_effects)]

mod common;

use common::{Collect, Fields};
use oas_decode::{Budget, Decoder, Html, LimitKind, Limits, Outcome, Sink, Skipped, ValueKind};

fn run_with(pieces: &[&[u8]], limits: Limits) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = Html::new();
    let mut pushed = Ok(());
    // Goes on after a limit: this must give the same error again and no more fields.
    for piece in pieces {
        let result = decoder.push(piece, &mut budget, &mut sink);
        assert!(pushed.is_ok() || result == pushed);
        pushed = result;
    }
    assert_eq!(decoder.stopped_at(), None);
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(&[input], Limits::default())
}

/// Fields with these values. Every path is `html`.
fn html(values: &[&[u8]]) -> Fields {
    let field = |value: &&[u8]| (b"html".to_vec(), value.to_vec());
    values.iter().map(field).collect()
}

/// An input, its values and whether it is malformed.
type Example<'a> = (&'a [u8], &'a [&'a [u8]], bool);

fn check(examples: &[Example]) {
    for (input, values, is_malformed) in examples {
        let text = input.escape_ascii();
        let (fields, outcome) = run(input);
        assert_eq!(fields, html(values), "{text}");
        match outcome {
            Outcome::Complete => assert!(!is_malformed, "{text}"),
            Outcome::Malformed { offset } => {
                assert!(is_malformed, "{text}");
                assert!(offset <= input.len() as u64, "{text}: {offset}");
            }
            Outcome::Incomplete(_) => assert_eq!(outcome, Outcome::Complete, "{text}"),
        }
    }
}

/// The examples of `docs/behaviour/html.md`, in the same order.
const EXAMPLES: &[Example] = &[
    (b"<p>x</p>", &[b"x"], false),
    (b"<html><body><p>x</p></body></html>", &[b"x"], false),
    (b"<div>a<b>c</b>d</div>", &[b"c", b"ad"], false),
    (b"plain text", &[b"plain text"], false),
    (b"text <b>x</b>", &[b"x", b"text"], false),
    (b"<b>x</b>", &[b"x"], false),
    (b"<p k=\"v\">x</p>", &[b"v", b"x"], false),
    (b"<p k>x</p>", &[b"", b"x"], false),
    (b"<p k=v>x</p>", &[b"v", b"x"], false),
    (
        b"<input type=text value=\"a&lt;b\">",
        &[b"text", b"a<b", b""],
        false,
    ),
    (
        b"<p k=\"&amp;&foo;&eacute;\">x</p>",
        &[b"&&foo;\xc3\xa9", b"x"],
        false,
    ),
    (
        b"<p>&lt;b&gt; &amp; &foo; &eacute; &copy;</p>",
        &[b"<b>&&foo;\xc3\xa9\xc2\xa9"],
        false,
    ),
    (b"<p>&#60;x&#x3e;</p>", &[b"<x>"], false),
    (b"<p>a & b</p>", &[b"a&b"], true),
    (b"<p>a<br>b</p>", &[b"", b"ab"], false),
    (b"<p>a<p>b", &[b"a", b"b"], false),
    (b"<ul><li>a<li>b</ul>", &[b"a", b"b"], false),
    (
        b"<table><tr><td>a<td>b<tr><td>c</table>",
        &[b"a", b"b", b"c"],
        false,
    ),
    (b"<div><p>a</div>", &[b"a"], false),
    (b"<b><i>x</b></i>", &[b"x"], true),
    (b"<foo>x</foo>", &[b"x"], true),
    (b"<svg>x</svg>", &[b"x"], true),
    (b"<script>a<b</script>", &[b"a<b"], false),
    (b"<script>a</b></script>", &[b"a</b>"], true),
    (b"<script>\nx\n</script>", &[b"x"], false),
    (b"<style>a{}</style>", &[b"a{}"], false),
    (b"<p><script>x</script></p>", &[b"x"], false),
    (b"<!DOCTYPE html><p>x</p>", &[b"x"], false),
    (b"<!-- c --><p>x</p>", &[b"x"], false),
    (b"<p><!-- c -->x</p>", &[b"x"], false),
    (b"<p><![CDATA[x]]></p>", &[b""], true),
    (b"<?php x ?><p>y</p>", &[b"y"], false),
    (b"<p a=\"1\" a=\"2\">x</p>", &[b"1", b"x"], true),
    (b"<P K=\"V\">x</P>", &[b"V", b"x"], false),
    (
        b"<head><title>t</title></head><body>x</body>",
        &[b"t", b"x"],
        false,
    ),
    (b"<title>t</title>x", &[b"t", b"x"], false),
    (b"<p>x</p></p>", &[b"x", b""], true),
    (b"<p>  a\r\n b </p>", &[b"a\r\n b"], false),
    (b"<p>a \xc3\xa4b</p>", &[b"a \xc3\xa4b"], false),
    (b"<p>\xe4</p>", &[b"\xe4"], true),
    (b"<p>x\x00y</p>", &[b"x y"], true),
    (b"<p>\x01x</p>", &[b"x"], true),
    (b"<a href=\"x\">y</a>", &[b"x", b"y"], false),
    (
        b"<a href=\"1\">x<a href=\"2\">y</a></a>",
        &[b"1", b"x", b"2", b"y"],
        true,
    ),
    (
        b"<form><input name=a><select><option>1<option selected>2</select></form>",
        &[b"a", b"", b"1", b"", b"2"],
        false,
    ),
    (b"<img src=x onerror=\"a()\">", &[b"x", b"a()", b""], false),
    (b"< p>x</p>", &[b"p>x"], true),
    (b"<textarea><b>x</b></textarea>", &[b"x"], false),
    (b"<h1>a<h2>b</h2></h1>", &[b"b", b"a"], false),
    (b"<body a=1><body b=2>x</body>", &[b"1", b"x"], true),
    (b"<html a=1><html b=2>x</html>", &[b"1", b"x"], true),
    (
        b"<meta charset=\"iso-8859-1\"><p>\xe4</p>",
        &[b"iso-8859-1", b"", b"\xe4"],
        true,
    ),
    (b"<frameset><frame src=x></frameset>", &[b"x", b""], false),
    (b"<div><div>x</div>y</div>z", &[b"x", b"y", b"z"], false),
    (b"<table>x<tr><td>y</td></tr></table>", &[b"y", b"x"], false),
    (b"<p>&#0;x</p>", &[b"x"], true),
    (b"<p>&ltb</p>", &[b"&ltb"], true),
    (b"<span>a</span> <span>b</span>", &[b"a", b"b"], false),
    (b"<p>a</p>\n<p>b</p>", &[b"a", b"b"], false),
    (b"<div\nclass=\"x\"\n>y</div>", &[b"x", b"y"], false),
    (b"<p \"x\">y</p>", &[b"y"], true),
    (b"<p k=\"a<b\">y</p>", &[b"a<b", b"y"], false),
    (b"<p k='a\"b'>y</p>", &[b"a\"b", b"y"], false),
    (b"<x:y>z</x:y>", &[b"z"], true),
    (b"<body><td>x</td></body>", &[b"x"], false),
    (b"<dl><dt>a<dd>b</dl>", &[b"a", b"b"], false),
    (b"<p>foo bar</p>", &[b"foo bar"], false),
    (b"<div>foo bar</div>", &[b"foo bar"], false),
    (b"<script>a</script>", &[b"a"], false),
    (b"<br/>", &[b""], false),
    (b"<div>x", &[b"x"], false),
    (b"<p/>x", &[b"", b"x"], false),
    (b"<p>x</p", &[b"x"], true),
    (b"<p k=\"v", &[b"v", b""], true),
    (b"<abcd", &[b""], true),
    (b"<p>x", &[], false),
    (b"<br>", &[], false),
    (b"</p>", &[], false),
    (b"a<b", &[], false),
    (b"", &[], false),
];

/// Rules of the text that have no example there.
const RULES: &[Example] = &[
    // Names of elements and attributes.
    (b"<a_:b-c.1 K=v>x</A_:B-C.1>", &[b"v", b"x"], true),
    (b"<b a=1 A=2 b=3>x</b>", &[b"1", b"3", b"x"], true),
    (b"<b a = 1 b= '2'c>x</b>", &[b"1", b"2", b"", b"x"], false),
    (b"<a href=/x/y/>z</a>", &[b"/x/y/", b"z"], false),
    (b"<b a=>x</b>", &[b"", b"x"], false),
    (b"<b =1 b/c d>x</b>", &[b"", b"", b"x"], true),
    (b"<b _a=1 :b=2>x</b>", &[b"1", b"2", b"x"], false),
    (b"<b>x<_a>y<:b>z</_a>w</b>", &[b"x<_a>y<:b>zw"], true),
    // Pieces of text.
    (b"<b> a &lt; b \t<!-- c -->\r\n d </b>", &[b"a<bd"], false),
    (b"<b>a < b << c</b>", &[b"a<b<<c"], true),
    (b"<b>a&#32;b&#160;c</b>", &[b"ab\xc2\xa0c"], false),
    (b"a &amp; b<b>c</b>d", &[b"c", b"a&bd"], false),
    (
        b" \n <b>x</b> y <b>z</b> &gt; ",
        &[b"x", b"z", b"y>"],
        false,
    ),
    (b" \n <!-- c --> \n ", &[], false),
    (b"</b> x</b>", &[b"x"], true),
    // Elements.
    (
        b"<b><br>\n</b><div><i></i>x</div>",
        &[b"", b"", b"x"],
        false,
    ),
    (b"<b>x<div/>y</b>", &[b"", b"xy"], false),
    (
        b"<p>a<table><tr><td>b</p>c</table>d",
        &[b"a", b"", b"bc", b"d"],
        true,
    ),
    (
        b"<table><tr><td>a<div>b</td>c</table>",
        &[b"b", b"a", b"c"],
        false,
    ),
    (b"<div><td>a</div>b</td></div>", &[b"ab"], true),
    (b"<head><title>a<body b=c>d", &[b"a", b"c", b"d"], false),
    (b"<u><i>a</u>b", &[b"a", b"b"], true),
    (b"<u><a>a</u>b", &[b"a", b"b"], false),
    (
        b"<xmp>a<ul>b</ul></xmp><p>c<xmp>d",
        &[b"a", b"b", b"c", b"d"],
        true,
    ),
    // Raw text.
    (b"<SCRIPT>&lt;<b></ScRiPt >x", &[b"&lt;<b>", b"x"], false),
    (b"<style>a</1</style>", &[b"a</1"], false),
    (b"<style>a</styles>b</style>", &[b"ab"], true),
    (b"<script>a</script", &[b"a"], true),
    (b"<script>a</scrip", &[b"a</scrip"], true),
    (b"<script>\x00a\x01\xff</script>", &[b"a\xff"], true),
    // References.
    (b"<b>&amp &apos;&Lt;&lt;&LT</b>", &[b"&amp'&Lt;<&LT"], true),
    (
        b"<b>&#x1F600;&#128512&#x3C&#65;</b>",
        &["\u{1f600}\u{1f600}<A".as_bytes()],
        true,
    ),
    (
        b"<b>&#xd800;&#1114112;&#99999999999999999999;&#1;a</b>",
        &[b"a"],
        true,
    ),
    (b"<b>&#;&#x;&#g;&;</b>", &[b"&#;&#x;&#g;&;"], true),
    (
        b"<b k='&#x41;&#66&#0;&quot;&lt&;&#z & '>x</b>",
        &[b"AB\"&lt&;&#z & ", b"x"],
        true,
    ),
    (b"<b k=a&gt;b>x</b>", &[b"a>b", b"x"], false),
    (
        b"<b>&Alpha;&thetasym;&euro;&diams;&fnof;&nbsp;x</b>",
        &["\u{391}\u{3d1}\u{20ac}\u{2666}\u{192}\u{a0}x".as_bytes()],
        false,
    ),
    // Letters above 0x7F belong to the name of a reference, also as a single byte.
    (
        b"<b k='&lt\xe9x &\xee; &\xc3\xa4 &lt\xbe'>x &amp\xe9 y &\xc3\xa4\xcb z &a\xd7 b</b>",
        &[
            b"&lt\xe9x &\xee; &\xc3\xa4 &lt\xc2\xbe",
            b"x&amp\xe9y&\xc3\xa4\xcbz&a\xd7 b",
        ],
        true,
    ),
    (b"<b>&lt\xe9;</b>", &[b"&lt\xe9;"], true),
    (
        b"<b>&lt\xc3\xa9; x</b>",
        &["&lt\u{e9}; x".as_bytes()],
        false,
    ),
    // Bytes.
    (
        b"<b k='\xc3\xa4\xe4\x01'>\xff</b>",
        &[b"\xc3\xa4\xc3\xa4\x01", b"\xff"],
        true,
    ),
    (b"<b>\x0b\x0ca</b>", &[b"a"], true),
    (b"<b>\x02 \x7fa\x1f\tb\x00</b>", &[b"\x7fa\tb"], true),
    // A NUL ends a tag.
    (
        b"<div><b c='d\x00e' f>g</div>",
        &[b"d", b"", b"e' f>g"],
        true,
    ),
    (
        b"<div><b c\x00e>g</b\x00>h</div>",
        &[b"", b"", b"e>g>h"],
        true,
    ),
    // What is not reported.
    (b"<b>a<!b <c>d<?e <f>g<!doctype h>i</b>", &[b"adgi"], true),
    (b"<b>a<!-- <c>", &[b"a"], true),
    (b"<b>a<? <c", &[b"a"], true),
    (b"<b>a<!DOCTYPE", &[b"a"], true),
    (b"<b>a</b><!-->c-->d", &[b"a", b"d"], false),
    (b"<b>a</ b>c</>d</b>", &[b"ab>c>d"], true),
    (b"<b>a</b c=d>e", &[b"a", b"e"], true),
];

#[test]
fn text_and_attributes_are_reported() {
    let input = b"<div class=\"a\">b<b>c</b>d</div>";
    assert_eq!(run(input), (html(&[b"a", b"c", b"bd"]), Outcome::Complete));
}

#[test]
fn the_examples_of_the_text_give_these_values() {
    check(EXAMPLES);
}

#[test]
fn the_rules_without_an_example_give_these_values() {
    check(RULES);
}

#[test]
fn every_example_of_the_text_is_in_the_table() {
    let text = include_str!("../../../docs/behaviour/html.md");
    let lines = text.split("```text\n").nth(1).unwrap();
    let lines = lines.split("```").next().unwrap().lines();
    let table = EXAMPLES.iter().map(|(input, values, is_malformed)| {
        let quoted = |bytes: &[u8]| {
            let text = bytes.escape_ascii().to_string();
            format!("\"{}\"", text.replace("\\'", "'"))
        };
        let values: Vec<_> = values.iter().map(|value| quoted(value)).collect();
        let values = if values.is_empty() {
            "no field".to_owned()
        } else {
            values.join(", ")
        };
        let end = if *is_malformed { "; Malformed" } else { "" };
        format!("{} => {values}{end}", quoted(input))
    });
    let lines = lines.map(|line| line.trim_end_matches("  [html-structure]").to_owned());
    assert_eq!(lines.collect::<Vec<_>>(), table.collect::<Vec<_>>());
}

#[test]
fn input_of_at_most_4_bytes_gives_no_field() {
    for input in [&b""[..], b"a", b"<", b"&", b"\x00", b"<b>x", b"</p>"] {
        assert_eq!(run(input), (vec![], Outcome::Complete), "{input:?}");
    }
    assert_eq!(run(b"<b>xy").0, html(&[b"xy"]));
}

#[test]
fn the_offset_is_the_one_of_the_first_error() {
    for (input, offset) in [
        (&b"<b>a & b &lt</b>"[..], 5),
        (b"<b>x</b></b>", 8),
        (b"<b>x\xff</b>", 4),
        (b"<b a='1' a='2'>x</b>", 9),
        (b"<b>x</b", 7),
        (b"<b k='x", 7),
    ] {
        let text = input.escape_ascii();
        assert_eq!(run(input).1, Outcome::Malformed { offset }, "{text}");
    }
}

#[test]
fn values_are_text() {
    struct Kinds(Vec<ValueKind>);
    impl Sink for Kinds {
        fn field(&mut self, _path: &[u8], _value: &[u8], kind: ValueKind) {
            self.0.push(kind);
        }

        fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

        fn external_entity(&mut self, _path: &[u8]) {}
    }
    let mut budget = Budget::new(Limits::default());
    let mut sink = Kinds(vec![]);
    let mut decoder = Html::new();
    decoder
        .push(b"<b k=1>2</b>", &mut budget, &mut sink)
        .unwrap();
    assert_eq!(decoder.finish(&mut budget, &mut sink), Outcome::Complete);
    assert_eq!(sink.0, [ValueKind::Text, ValueKind::Text]);
}

fn all() -> impl Iterator<Item = &'static [u8]> {
    EXAMPLES.iter().chain(RULES).map(|(input, ..)| *input)
}

/// Every way to cut the input in two, single bytes, and empty pieces.
fn check_splits(input: &[u8], limits: Limits) {
    let whole = run_with(&[input], limits);
    let text = input.escape_ascii();
    for at in 0..=input.len() {
        let (left, right) = input.split_at(at);
        let pieces: [&[u8]; 5] = [b"", left, b"", right, b""];
        assert_eq!(
            run_with(&pieces, limits),
            whole,
            "{text} split at {at} with {limits:?}"
        );
    }
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    assert_eq!(run_with(&bytes, limits), whole, "{text} with {limits:?}");
}

#[test]
fn every_split_gives_the_same_fields() {
    for input in all() {
        check_splits(input, Limits::default());
    }
}

/// Limits of which one has the value `n`.
fn small_limits(n: u8) -> [Limits; 5] {
    let all = Limits::default();
    [
        Limits {
            body_bytes: n.into(),
            ..all
        },
        Limits {
            work_bytes: n.into(),
            ..all
        },
        Limits {
            output_bytes: n.into(),
            ..all
        },
        Limits {
            fields: n.into(),
            ..all
        },
        Limits {
            depth: n.into(),
            ..all
        },
    ]
}

#[test]
fn every_split_hits_a_limit_at_the_same_place() {
    for input in all() {
        for n in 0..=20 {
            for limits in small_limits(n) {
                check_splits(input, limits);
            }
        }
    }
}

/// `layers` is not here: this decoder never charges it. Only nested decoding uses it.
#[test]
fn every_limit_ends_with_incomplete() {
    let input = b"<div k=v>a<b>c</b>d</div>";
    let all = Limits::default();
    for (limits, kind) in [
        (
            Limits {
                body_bytes: 24,
                ..all
            },
            LimitKind::Body,
        ),
        (Limits { depth: 1, ..all }, LimitKind::Depth),
        (Limits { fields: 2, ..all }, LimitKind::Fields),
        (
            Limits {
                output_bytes: 15,
                ..all
            },
            LimitKind::Output,
        ),
        (
            Limits {
                work_bytes: 24,
                ..all
            },
            LimitKind::Work,
        ),
    ] {
        assert_eq!(
            run_with(&[input], limits).1,
            Outcome::Incomplete(kind),
            "{limits:?}"
        );
    }
    // The output is never much longer than the input, so only a ratio below 1 is ever hit.
    let long = [b"<b>", &[b'a'; 70_000][..]].concat();
    let limits = Limits { ratio: 0, ..all };
    assert_eq!(
        run_with(&[&long], limits).1,
        Outcome::Incomplete(LimitKind::Ratio)
    );
    // One more is enough for each of them.
    let enough = Limits {
        body_bytes: 25,
        depth: 2,
        fields: 3,
        layers: 0,
        output_bytes: 16,
        ratio: 1,
        work_bytes: 25,
    };
    assert_eq!(
        run_with(&[input], enough),
        (html(&[b"v", b"c", b"ad"]), Outcome::Complete)
    );
}

#[test]
fn a_limit_in_the_input_keeps_the_beginning_of_what_it_cuts() {
    for (input, values) in [
        // The innermost text. The texts around it can still go on, so they are left out.
        (&b"<div>a<b>c"[..], &[&b"c"[..]][..]),
        (b"<div k=v>abc", &[b"v", b"abc"]),
        (b"<b>c</b>text", &[b"c", b"text"]),
        (b"plain text", &[b"plain text"]),
        (b"<b>a &am", &[b"a"]),
        (b"<b>a &#x3", &[b"a"]),
        // The value of an attribute. The tag has not ended, so there is no text yet.
        (b"<b>x<i k='v w", &[b"v w"]),
        (b"<b>x<i k='v&l", &[b"v"]),
        (b"<b>x<i k=v l", &[b"v"]),
        (b"<b>x<i", &[]),
        (b"<b>x</b", &[]),
        (b"<b>x", &[]),
        // The beginning of a tag. Two of them are text and then the beginning of a tag.
        (b"<p>abc<", &[b"abc"]),
        (b"<p>abc</", &[b"abc"]),
        (b"<p>abc<<", &[b"abc<"]),
        (b"<b k='a<", &[b"a<"]),
        // The beginning of the end tag of `script` or `style`, also in upper case.
        (b"<script>abc<", &[b"abc"]),
        (b"<script>abc</", &[b"abc"]),
        (b"<script>abc</SCrip", &[b"abc"]),
        (b"<script>abc</script", &[]),
        (b"<style>a</b></sty", &[b"a</b>"]),
        (b"<style>a</b", &[b"a</b"]),
        // The beginning of a character.
        (b"<b k='a\xc3", &[b"a"]),
        (b"<b k='a\xf0\x9f\x98", &[b"a"]),
        (b"<b k='a&;\xe0\xa4", &[b"a&;"]),
        (b"<b k='a&b\xe0\xa4", &[b"a"]),
        (b"<b k='\xe4b", &[b"\xc3\xa4b"]),
        // A reference is only left out if it can go on.
        (b"<b>a &", &[b"a"]),
        (b"<b>a &#", &[b"a"]),
        (b"<b>a &#x", &[b"a"]),
        (b"<b k='a&#X", &[b"a"]),
        (b"<b>a &lt;", &[b"a<"]),
        (b"<b>a &#60;", &[b"a<"]),
        (b"<b>a &x;", &[b"a&x;"]),
        (b"<b>a &#g", &[b"a&#g"]),
        (b"<b>a &#65g", &[b"aAg"]),
        (
            b"<p>a &\xe3\x80\x81\xe6\x97\xa5",
            &[b"a&\xe3\x80\x81\xe6\x97\xa5"],
        ),
        (b"<style>&abcd", &[b"&abcd"]),
        (b"<script>go&&run", &[b"go&&run"]),
    ] {
        let limits = Limits {
            body_bytes: input.len() as u64,
            ..Limits::default()
        };
        let longer = [input, b"longer"].concat();
        assert_eq!(
            run_with(&[&longer], limits),
            (html(values), Outcome::Incomplete(LimitKind::Body)),
            "{}",
            input.escape_ascii()
        );
    }
}

/// The fields before the last one are those of the whole input. The last one is the beginning of a
/// field there, but others can come before it: those of elements that begin after the cut.
#[test]
fn every_cut_gives_the_beginning_of_the_whole() {
    let more: [&[u8]; 6] = [
        b"<p>a<<b>c</b>&<i>d<e</i></p>",
        b"<style>a</b>&lt;<</STYLE>b",
        b"<script>\xc3\xa4</scr</sc</script>",
        b"<b k='&\xe0\xa4\x85&a\xd7\x90;\xf0\x9f\x98\x80' l=\xf0\x9f\x98>x</b>",
        b"<b>&\xe0\xa4\x85&a\xd7\x90;\xf0\x9f\x98\x80&\xf0\x9f\x98 x</b>",
        "<p>a &\u{3001}\u{65e5}\u{672c}&\u{e4}\u{3001}</p>".as_bytes(),
    ];
    for input in all().chain(more) {
        let (whole, _) = run(input);
        for at in 0..input.len() {
            let body = Limits {
                body_bytes: at as u64,
                ..Limits::default()
            };
            let work = Limits {
                work_bytes: at as u64,
                ..Limits::default()
            };
            for (limits, kind) in [(body, LimitKind::Body), (work, LimitKind::Work)] {
                let (fields, outcome) = run_with(&[input], limits);
                let text = input[..at].escape_ascii();
                assert_eq!(outcome, Outcome::Incomplete(kind), "{text}");
                let Some(((_, last), before)) = fields.split_last() else {
                    continue;
                };
                assert!(whole.starts_with(before), "{text}: {fields:?}");
                let mut rest = whole[before.len()..].iter();
                assert!(
                    rest.any(|(_, value)| value.starts_with(last)),
                    "{text}: {fields:?}"
                );
            }
        }
    }
}

#[test]
fn a_limit_counts_more_than_an_error() {
    let limits = Limits {
        fields: 1,
        ..Limits::default()
    };
    assert_eq!(
        run_with(&[b"</i><b>x</b><b>y</b>"], limits),
        (html(&[b"x"]), Outcome::Incomplete(LimitKind::Fields))
    );
}

#[test]
fn an_enter_has_a_leave() {
    for input in all() {
        for limits in (0..=20).flat_map(small_limits) {
            let limits = Limits {
                depth: limits.depth.min(9),
                ..limits
            };
            let mut budget = Budget::new(limits);
            let mut sink = Collect::default();
            let mut decoder = Html::new();
            let _ = decoder.push(input, &mut budget, &mut sink);
            let outcome = decoder.finish(&mut budget, &mut sink);
            if outcome == Outcome::Incomplete(LimitKind::Depth) {
                // The budget refuses every level now.
                continue;
            }
            for _ in 0..limits.depth {
                assert_eq!(budget.enter(), Ok(()), "{}", input.escape_ascii());
            }
            assert_eq!(budget.enter(), Err(LimitKind::Depth));
        }
    }
}

#[test]
fn long_input_takes_no_more_than_linear_time() {
    let limits = Limits {
        depth: 100,
        fields: u32::MAX,
        ..Limits::default()
    };
    for piece in [
        "<",
        "&",
        "&#",
        "</",
        "<!--",
        "<b ",
        "<b a='",
        "<b/>",
        "</b>",
        "a ",
        " ",
        "\0",
        "&a",
        "<script></b",
        "<script>",
        "<p>",
    ] {
        let input = piece.repeat(1024 * 1024 / piece.len());
        let start = std::time::Instant::now();
        let _ = run_with(&[input.as_bytes()], limits);
        assert!(start.elapsed().as_secs() < 5, "{piece}");
    }
    let names: String = (0..100_000).map(|n| format!(" a{n}")).collect();
    let (fields, outcome) = run_with(&[format!("<b{names}>").as_bytes()], limits);
    assert_eq!((fields.len(), outcome), (100_001, Outcome::Complete));
}
