mod common;

use common::{Collect, Fields, kv};
use oas_decode::{
    Budget, Decoder, LimitKind, Limits, Outcome, Sink, Skipped, UrlEncoded, ValueKind,
};

fn run_with(separator: u8, limits: Limits, input: &[u8]) -> (Fields, Outcome) {
    let mut budget = Budget::new(limits);
    let mut sink = Collect::default();
    let mut decoder = UrlEncoded::new(separator);
    let pushed = decoder.push(input, &mut budget, &mut sink);
    let outcome = decoder.finish(&mut budget, &mut sink);
    if let Err(kind) = pushed {
        assert_eq!(outcome, Outcome::Incomplete(kind));
    }
    (sink.fields, outcome)
}

fn run(input: &[u8]) -> (Fields, Outcome) {
    run_with(b'&', Limits::default(), input)
}

#[test]
fn escapes_and_plus_are_decoded() {
    assert_eq!(run(b"a=1&b=x%20y+z").0, kv(&[("a", "1"), ("b", "x y z")]));
    assert_eq!(run(b"a=%2f%2F").0, kv(&[("a", "//")]));
}

#[test]
fn keys_are_decoded_like_values() {
    assert_eq!(run(b"%61+b%zz=1").0, kv(&[("a b%zz", "1")]));
}

#[test]
fn every_occurrence_is_reported() {
    assert_eq!(run(b"a=1&a=2").0, kv(&[("a", "1"), ("a", "2")]));
}

#[test]
fn empty_fields_are_reported() {
    assert_eq!(
        run(b"=v&k&&").0,
        kv(&[("", "v"), ("k", ""), ("", ""), ("", "")])
    );
    assert_eq!(run(b"=&k=").0, kv(&[("", ""), ("k", "")]));
    assert_eq!(run(b"&a=1").0, kv(&[("", ""), ("a", "1")]));
    assert_eq!(run(b"a=1&").0, kv(&[("a", "1"), ("", "")]));
}

#[test]
fn invalid_escapes_stay_as_they_are() {
    assert_eq!(run(b"a=%zz%4").0, kv(&[("a", "%zz%4")]));
    assert_eq!(run(b"a=%").0, kv(&[("a", "%")]));
}

#[test]
fn a_byte_after_an_invalid_escape_keeps_its_meaning() {
    assert_eq!(
        run(b"a=%&b=%4&c%=%+%%41").0,
        kv(&[("a", "%"), ("b", "%4"), ("c%", "% %A")])
    );
}

#[test]
fn decoded_bytes_do_not_separate_and_are_not_decoded_again() {
    assert_eq!(run(b"a%3Db=%26c%2541").0, kv(&[("a=b", "&c%41")]));
}

#[test]
fn only_the_first_equals_sign_ends_the_key() {
    assert_eq!(run(b"a=b=c").0, kv(&[("a", "b=c")]));
}

#[test]
fn any_byte_is_passed_on() {
    assert_eq!(run(b"a=%00%ff").0, vec![(b"a".to_vec(), vec![0, 255])]);
    assert_eq!(
        run(b" \x00\xff=\n\xc3").0,
        vec![(b" \x00\xff".to_vec(), b"\n\xc3".to_vec())]
    );
}

#[test]
fn empty_input_is_one_empty_field() {
    assert_eq!(run(b""), (kv(&[("", "")]), Outcome::Complete));
}

#[test]
fn empty_fields_count_for_the_field_limit() {
    let limits = Limits {
        fields: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"&&&"),
        (
            kv(&[("", ""), ("", "")]),
            Outcome::Incomplete(LimitKind::Fields)
        )
    );
}

#[test]
fn invalid_escapes_are_complete() {
    assert_eq!(run(b"a=%zz%4").1, Outcome::Complete);
}

#[test]
fn the_separator_can_be_chosen() {
    assert_eq!(
        run_with(b';', Limits::default(), b"a=1&2;b=3").0,
        kv(&[("a", "1&2"), ("b", "3")])
    );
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
    let decoder = {
        let mut d = UrlEncoded::new(b'&');
        d.push(b"a=1&b", &mut budget, &mut sink).unwrap();
        d
    };
    assert_eq!(decoder.finish(&mut budget, &mut sink), Outcome::Complete);
    assert_eq!(sink.0, [ValueKind::Text, ValueKind::Text]);
}

#[test]
fn a_whole_field_without_escapes_is_not_copied() {
    struct Pointers(Vec<*const u8>);
    impl Sink for Pointers {
        fn field(&mut self, path: &[u8], value: &[u8], _kind: ValueKind) {
            self.0.extend([path.as_ptr(), value.as_ptr()]);
        }

        fn skipped(&mut self, _what: Skipped, _bytes: u64) {}

        fn external_entity(&mut self, _path: &[u8]) {}
    }
    let input = b"key=value&";
    let mut budget = Budget::new(Limits::default());
    let mut sink = Pointers(vec![]);
    let mut decoder = UrlEncoded::new(b'&');
    decoder.push(input, &mut budget, &mut sink).unwrap();
    assert_eq!(sink.0, [input[0..].as_ptr(), input[4..].as_ptr()]);
}

#[test]
fn the_field_limit_keeps_what_was_found() {
    let limits = Limits {
        fields: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=2"),
        (kv(&[("a", "1"), ("b", "2")]), Outcome::Complete)
    );
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=2&c=3&d=4"),
        (
            kv(&[("a", "1"), ("b", "2")]),
            Outcome::Incomplete(LimitKind::Fields)
        )
    );
}

#[test]
fn the_field_limit_also_holds_for_the_last_field() {
    let limits = Limits {
        fields: 1,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=2"),
        (kv(&[("a", "1")]), Outcome::Incomplete(LimitKind::Fields))
    );
}

#[test]
fn input_up_to_the_body_limit_is_decoded() {
    let limits = Limits {
        body_bytes: 7,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=2"),
        (kv(&[("a", "1"), ("b", "2")]), Outcome::Complete)
    );
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=23&c=4"),
        (
            kv(&[("a", "1"), ("b", "2")]),
            Outcome::Incomplete(LimitKind::Body)
        )
    );
}

#[test]
fn input_up_to_the_work_limit_is_decoded() {
    let limits = Limits {
        work_bytes: 7,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=23&c=4"),
        (
            kv(&[("a", "1"), ("b", "2")]),
            Outcome::Incomplete(LimitKind::Work)
        )
    );
}

#[test]
fn an_escape_that_a_limit_cuts_is_left_out() {
    let cut = |input: &[u8], length: u64| {
        let body = Limits {
            body_bytes: length,
            ..Limits::default()
        };
        let work = Limits {
            work_bytes: length,
            ..Limits::default()
        };
        let (fields, outcome) = run_with(b'&', body, input);
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Body));
        assert_eq!(
            run_with(b'&', work, input),
            (fields.clone(), Outcome::Incomplete(LimitKind::Work))
        );
        fields
    };
    assert_eq!(cut(b"a=x%41", 4), kv(&[("a", "x")]));
    assert_eq!(cut(b"a=x%41", 5), kv(&[("a", "x")]));
    assert_eq!(cut(b"a=x%41b", 6), kv(&[("a", "xA")]));
    assert_eq!(cut(b"a%41=1", 2), kv(&[("a", "")]));
    assert_eq!(cut(b"a%41=1", 3), kv(&[("a", "")]));
    // What is certain stays: these signs begin no escape, whatever follows.
    assert_eq!(cut(b"a=%%41", 4), kv(&[("a", "%")]));
    assert_eq!(cut(b"a=%zz", 4), kv(&[("a", "%z")]));
}

#[test]
fn an_escape_that_the_end_of_the_input_cuts_stays() {
    for (input, value) in [(&b"a=%"[..], "%"), (b"a=%4", "%4")] {
        assert_eq!(run(input), (kv(&[("a", value)]), Outcome::Complete));
    }
}

#[test]
fn the_limit_that_cuts_first_is_named() {
    let limits = Limits {
        body_bytes: 5,
        work_bytes: 3,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=12345"),
        (kv(&[("a", "1")]), Outcome::Incomplete(LimitKind::Work))
    );
}

#[test]
fn a_limit_hit_by_the_input_counts_before_one_hit_by_the_last_field() {
    let limits = Limits {
        body_bytes: 5,
        output_bytes: 2,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=12345"),
        (vec![], Outcome::Incomplete(LimitKind::Body))
    );
}

#[test]
fn a_limit_hit_by_a_field_in_two_pieces_is_named_at_once() {
    let fields = Limits {
        fields: 1,
        ..Limits::default()
    };
    let output = Limits {
        output_bytes: 2,
        ..Limits::default()
    };
    for (limits, kind) in [(fields, LimitKind::Fields), (output, LimitKind::Output)] {
        let mut budget = Budget::new(limits);
        let mut sink = Collect::default();
        let mut decoder = UrlEncoded::new(b'&');
        assert_eq!(decoder.push(b"a=1&b", &mut budget, &mut sink), Ok(()));
        assert_eq!(decoder.push(b"=2&", &mut budget, &mut sink), Err(kind));
        assert_eq!(
            decoder.finish(&mut budget, &mut sink),
            Outcome::Incomplete(kind)
        );
        assert_eq!(sink.fields, kv(&[("a", "1")]));
    }
}

#[test]
fn keys_and_values_count_as_output() {
    let limits = Limits {
        output_bytes: 4,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=%31&b=2"),
        (kv(&[("a", "1"), ("b", "2")]), Outcome::Complete)
    );
    assert_eq!(
        run_with(b'&', limits, b"a=1&b=23&c"),
        (kv(&[("a", "1")]), Outcome::Incomplete(LimitKind::Output))
    );
}

#[test]
fn nothing_is_decoded_after_a_limit_was_hit() {
    let mut budget = Budget::new(Limits {
        body_bytes: 3,
        ..Limits::default()
    });
    let mut sink = Collect::default();
    let mut decoder = UrlEncoded::new(b'&');
    assert_eq!(
        decoder.push(b"a=12", &mut budget, &mut sink),
        Err(LimitKind::Body)
    );
    assert_eq!(
        decoder.push(b"&b=2&", &mut budget, &mut sink),
        Err(LimitKind::Body)
    );
    assert_eq!(
        decoder.finish(&mut budget, &mut sink),
        Outcome::Incomplete(LimitKind::Body)
    );
    assert_eq!(sink.fields, kv(&[("a", "1")]));
}

/// C++ stops at them with an error, so that the source is examined too.
#[test]
fn a_raw_byte_is_malformed_but_decoding_goes_on() {
    for (input, fields, offset) in [
        ("a=1&b=\u{fc}", kv(&[("a", "1"), ("b", "\u{fc}")]), 6),
        (
            "a\n=1&b=\x7f&c=3",
            kv(&[("a\n", "1"), ("b", "\x7f"), ("c", "3")]),
            1,
        ),
    ] {
        assert_eq!(
            run(input.as_bytes()),
            (fields, Outcome::Malformed { offset }),
            "{input:?}"
        );
    }
    assert_eq!(run(b"a=%00%ff").1, Outcome::Complete);
    assert_eq!(run(b" ~=1").1, Outcome::Complete);
}

#[test]
fn a_limit_counts_more_than_a_raw_byte() {
    let limits = Limits {
        body_bytes: 3,
        ..Limits::default()
    };
    assert_eq!(
        run_with(b'&', limits, b"a=\n1"),
        (kv(&[("a", "\n")]), Outcome::Incomplete(LimitKind::Body))
    );
}
