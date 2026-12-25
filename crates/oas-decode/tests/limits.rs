#![allow(clippy::arithmetic_side_effects)]

mod common;

use common::Collect;
use oas_decode::{Budget, Decoder, Json, LimitKind, Limits, Outcome, UrlEncoded};

#[test]
fn defaults_are_the_documented_values() {
    assert_eq!(
        Limits::default(),
        Limits {
            body_bytes: 1_048_576,
            depth: 40,
            fields: 10_000,
            layers: 7,
            output_bytes: 8_388_608,
            ratio: 32,
            work_bytes: 67_108_864,
        }
    );
}

#[test]
fn exact_limit_is_allowed_one_more_is_not() {
    let mut b = Budget::new(Limits {
        fields: 2,
        ..Limits::default()
    });
    assert_eq!(b.field(), Ok(()));
    assert_eq!(b.field(), Ok(()));
    assert_eq!(b.field(), Err(LimitKind::Fields));
}

#[test]
fn byte_limits_add_up_over_calls() {
    let mut b = Budget::new(Limits {
        body_bytes: 4,
        output_bytes: 5,
        work_bytes: 6,
        ..Limits::default()
    });
    assert_eq!(b.input(3), Ok(()));
    assert_eq!(b.input(1), Ok(()));
    assert_eq!(b.input(0), Ok(()));
    assert_eq!(b.input(1), Err(LimitKind::Body));
    assert_eq!(b.output(3), Ok(()));
    assert_eq!(b.output(2), Ok(()));
    assert_eq!(b.output(1), Err(LimitKind::Output));
    assert_eq!(b.work(3), Ok(()));
    assert_eq!(b.work(3), Ok(()));
    assert_eq!(b.work(1), Err(LimitKind::Work));
}

#[test]
fn a_hit_limit_stays_hit() {
    let mut b = Budget::new(Limits {
        work_bytes: 4,
        ..Limits::default()
    });
    assert_eq!(b.work(5), Err(LimitKind::Work));
    assert_eq!(b.work(1), Err(LimitKind::Work));
}

fn with_work(work_bytes: u64) -> Budget {
    Budget::new(Limits {
        work_bytes,
        ..Limits::default()
    })
}

#[test]
fn a_share_limits_the_work_until_it_ends() {
    let mut b = with_work(100);
    assert_eq!(b.work(10), Ok(()));
    b.begin_share(5);
    assert_eq!(b.work(5), Ok(()));
    assert_eq!(b.work(1), Err(LimitKind::Work));
    // It stays hit, also for less.
    assert_eq!(b.work(0), Err(LimitKind::Work));
    assert_eq!(b.end_share(), 5);
    // What did not fit was not done and does not count.
    assert_eq!(b.work_used(), 15);
    assert_eq!(b.work(85), Ok(()));
    assert_eq!(b.work(1), Err(LimitKind::Work));
}

#[test]
fn nothing_fits_a_share_after_something_did_not() {
    let mut b = with_work(100);
    b.begin_share(5);
    assert_eq!(b.work(6), Err(LimitKind::Work));
    assert_eq!(b.work(1), Err(LimitKind::Work));
    assert_eq!((b.end_share(), b.work_used()), (0, 0));
    // The next share is a new one.
    b.begin_share(5);
    assert_eq!(b.work(5), Ok(()));
    assert_eq!(b.end_share(), 5);
}

#[test]
fn the_limit_for_all_work_holds_inside_a_share() {
    let mut b = with_work(10);
    b.begin_share(1000);
    assert_eq!(b.work(10), Ok(()));
    assert_eq!(b.work(1), Err(LimitKind::Work));
    b.end_share();
    // This one stays hit.
    assert_eq!(b.work(0), Err(LimitKind::Work));
}

#[test]
fn a_decoder_reads_no_more_than_the_share() {
    // Every cut gives the same count and the same outcome.
    for cut in 0..=8 {
        let (mut b, mut found) = (with_work(100), Collect::default());
        b.begin_share(5);
        let mut decoder = UrlEncoded::new(b'&');
        let (first, second) = b"a=1&b=23".split_at(cut);
        let _ = decoder.push(first, &mut b, &mut found);
        let _ = decoder.push(second, &mut b, &mut found);
        let outcome = decoder.finish(&mut b, &mut found);
        assert_eq!(outcome, Outcome::Incomplete(LimitKind::Work), "{cut}");
        assert!(b.end_share() <= 5, "{cut}");
    }
}

#[test]
fn ratio_counts_only_above_64_kib_of_output() {
    let mut b = Budget::new(Limits {
        ratio: 32,
        ..Limits::default()
    });
    b.input(10).unwrap();
    assert_eq!(b.output(65_536), Ok(()));
    assert_eq!(b.output(1), Err(LimitKind::Ratio));
}

#[test]
fn exact_ratio_is_allowed_one_more_is_not() {
    let mut b = Budget::new(Limits {
        ratio: 32,
        ..Limits::default()
    });
    b.input(4_096).unwrap();
    assert_eq!(b.output(131_072), Ok(()));
    assert_eq!(b.output(1), Err(LimitKind::Ratio));
}

#[test]
fn a_hit_ratio_stays_hit_after_more_input() {
    let mut b = Budget::new(Limits::default());
    b.input(10).unwrap();
    assert_eq!(b.output(65_537), Err(LimitKind::Ratio));
    b.input(100_000).unwrap();
    assert_eq!(b.output(1), Err(LimitKind::Ratio));
}

#[test]
fn head_and_body_each_have_the_whole_limit_for_input() {
    let mut b = Budget::new(Limits {
        body_bytes: 4,
        ..Limits::default()
    });
    assert_eq!(b.input(4), Ok(()));
    b.begin_body();
    assert_eq!(b.input(4), Ok(()));
    assert_eq!(b.input(1), Err(LimitKind::Body));
    // Also after too much input in the head.
    let mut b = Budget::new(Limits {
        body_bytes: 4,
        ..Limits::default()
    });
    assert_eq!(b.input(5), Err(LimitKind::Body));
    b.begin_body();
    assert_eq!(b.input(4), Ok(()));
}

#[test]
fn head_and_body_share_all_other_counters() {
    let mut b = Budget::new(Limits {
        ratio: 32,
        work_bytes: 10,
        fields: 1,
        ..Limits::default()
    });
    b.input(2_048).unwrap();
    b.work(10).unwrap();
    b.field().unwrap();
    b.output(65_536).unwrap();
    b.begin_body();
    b.input(2_048).unwrap();
    assert_eq!(b.work(1), Err(LimitKind::Work));
    assert_eq!(b.field(), Err(LimitKind::Fields));
    assert_eq!(b.output(65_536), Ok(()));
    assert_eq!(b.output(1), Err(LimitKind::Ratio));
}

#[test]
fn a_hit_output_limit_keeps_its_reason() {
    let mut b = Budget::new(Limits::default());
    b.input(1_048_576).unwrap();
    assert_eq!(b.output(8_388_609), Err(LimitKind::Output));
    assert_eq!(b.output(usize::MAX), Err(LimitKind::Output));
}

#[test]
fn huge_counts_do_not_wrap() {
    let mut b = Budget::new(Limits::default());
    assert_eq!(b.input(usize::MAX), Err(LimitKind::Body));
    assert_eq!(b.input(usize::MAX), Err(LimitKind::Body));
    // One more would be 0 if the count wrapped.
    let mut b = Budget::new(Limits::default());
    assert_eq!(b.input(usize::MAX), Err(LimitKind::Body));
    assert_eq!(b.input(1), Err(LimitKind::Body));
    assert_eq!(b.work(usize::MAX), Err(LimitKind::Work));
    assert_eq!(b.work(1), Err(LimitKind::Work));
    assert_eq!(b.output(usize::MAX), Err(LimitKind::Output));
    assert_eq!(b.output(1), Err(LimitKind::Output));
}

/// The most bytes that any limit allows.
const MOST: usize = usize::MAX - 1;

const UNLIMITED: Limits = Limits {
    body_bytes: u64::MAX,
    depth: u16::MAX,
    fields: u32::MAX,
    layers: u8::MAX,
    output_bytes: u64::MAX,
    ratio: u32::MAX,
    work_bytes: u64::MAX,
};

#[test]
fn the_largest_byte_limits_are_still_limits() {
    let mut b = Budget::new(UNLIMITED);
    assert_eq!(b.input(MOST), Ok(()));
    assert_eq!(b.input(0), Ok(()));
    assert_eq!(b.output(MOST), Ok(()));
    assert_eq!(b.output(0), Ok(()));
    assert_eq!(b.work(MOST), Ok(()));
    assert_eq!(b.work(0), Ok(()));
    for _ in 0..2 {
        assert_eq!(b.input(1), Err(LimitKind::Body));
        assert_eq!(b.output(1), Err(LimitKind::Output));
        assert_eq!(b.work(1), Err(LimitKind::Work));
    }
    // A limit that was hit stays hit.
    assert_eq!(b.input(0), Err(LimitKind::Body));
    assert_eq!(b.output(0), Err(LimitKind::Output));
    assert_eq!(b.work(0), Err(LimitKind::Work));
}

#[test]
fn input_over_the_largest_limit_is_not_complete() {
    for kind in [LimitKind::Body, LimitKind::Work] {
        let used_up = || {
            let mut b = Budget::new(UNLIMITED);
            let result = match kind {
                LimitKind::Body => b.input(MOST),
                _ => b.work(MOST),
            };
            assert_eq!(result, Ok(()));
            b
        };
        let (mut b, mut found) = (used_up(), Collect::default());
        let mut decoder = UrlEncoded::new(b'&');
        assert_eq!(decoder.push(b"a=1&b=2", &mut b, &mut found), Err(kind));
        let outcome = decoder.finish(&mut b, &mut found);
        assert_eq!(outcome, Outcome::Incomplete(kind));

        let (mut b, mut found) = (used_up(), Collect::default());
        let mut decoder = Json::new(b"");
        assert_eq!(decoder.push(b"[1,2]", &mut b, &mut found), Err(kind));
        let outcome = decoder.finish(&mut b, &mut found);
        assert_eq!(
            (outcome, found.fields.len()),
            (Outcome::Incomplete(kind), 0)
        );
    }
}

#[test]
fn a_path_over_the_largest_output_limit_is_not_reported() {
    // The path is reported again, so it counts like more output.
    for (used, fields, outcome) in [
        (MOST - 2, 1, Outcome::Complete),
        (MOST - 1, 0, Outcome::Incomplete(LimitKind::Output)),
        (MOST, 0, Outcome::Incomplete(LimitKind::Output)),
    ] {
        let (mut b, mut found) = (Budget::new(UNLIMITED), Collect::default());
        b.input(usize::MAX / 2).unwrap();
        b.output(used).unwrap();
        let mut decoder = Json::new(b"");
        let _ = decoder.push(br#"{"a":1}"#, &mut b, &mut found);
        assert_eq!(
            (decoder.finish(&mut b, &mut found), found.fields.len()),
            (outcome, fields),
            "{used}"
        );
    }
}

#[test]
fn a_huge_ratio_does_not_wrap() {
    let mut b = Budget::new(Limits {
        body_bytes: u64::MAX,
        output_bytes: u64::MAX,
        ratio: 2,
        ..Limits::default()
    });
    b.input(usize::MAX / 2 + 1).unwrap();
    assert_eq!(b.output(1 << 20), Ok(()));
}

#[test]
fn depth_is_released() {
    let mut b = Budget::new(Limits {
        depth: 1,
        ..Limits::default()
    });
    b.enter().unwrap();
    b.leave();
    assert_eq!(b.enter(), Ok(()));
}

#[test]
fn a_hit_depth_stays_hit_after_leaving() {
    let mut b = Budget::new(Limits {
        depth: 1,
        ..Limits::default()
    });
    assert_eq!(b.enter(), Ok(()));
    assert_eq!(b.enter(), Err(LimitKind::Depth));
    b.leave();
    b.leave();
    assert_eq!(b.enter(), Err(LimitKind::Depth));
}

#[test]
fn leaving_too_often_does_not_add_depth() {
    let mut b = Budget::new(Limits {
        depth: 1,
        ..Limits::default()
    });
    b.leave();
    assert_eq!(b.enter(), Ok(()));
    assert_eq!(b.enter(), Err(LimitKind::Depth));
}

#[test]
fn the_largest_depth_is_still_a_limit() {
    let mut b = Budget::new(Limits {
        depth: u16::MAX,
        ..Limits::default()
    });
    for _ in 0..u16::MAX {
        assert_eq!(b.enter(), Ok(()));
    }
    assert_eq!(b.enter(), Err(LimitKind::Depth));
}

#[test]
fn the_eighth_layer_is_too_much() {
    let mut b = Budget::new(Limits::default());
    for _ in 0..7 {
        assert_eq!(b.enter_layer(), Ok(()));
    }
    assert_eq!(b.enter_layer(), Err(LimitKind::Layers));
    b.leave_layer();
    assert_eq!(b.enter_layer(), Err(LimitKind::Layers));
}

#[test]
fn asking_for_a_layer_does_not_hit_the_limit() {
    let mut b = Budget::new(Limits {
        layers: 1,
        ..Limits::default()
    });
    assert!(b.has_layer_left());
    assert_eq!(b.enter_layer(), Ok(()));
    assert!(!b.has_layer_left());
    b.leave_layer();
    assert!(b.has_layer_left());
    assert_eq!(b.enter_layer(), Ok(()));
    assert_eq!(b.enter_layer(), Err(LimitKind::Layers));
    b.leave_layer();
    // The limit stays hit.
    assert!(!b.has_layer_left());
}

#[test]
fn a_layer_that_was_left_can_be_entered_again() {
    let mut b = Budget::new(Limits {
        layers: 1,
        ..Limits::default()
    });
    b.leave_layer();
    for _ in 0..3 {
        assert_eq!(b.enter_layer(), Ok(()));
        b.leave_layer();
    }
}

#[test]
fn layers_and_depth_are_counted_apart() {
    let mut b = Budget::new(Limits {
        depth: 1,
        layers: 1,
        ..Limits::default()
    });
    assert_eq!(b.enter(), Ok(()));
    assert_eq!(b.enter_layer(), Ok(()));
    b.leave_layer();
    assert_eq!(b.enter(), Err(LimitKind::Depth));
}

/// Gives a decoder `n` bytes without a field.
fn push(b: &mut Budget, n: usize) -> Result<(), LimitKind> {
    UrlEncoded::new(b'&').push(&vec![b'a'; n], b, &mut Collect::default())
}

#[test]
fn bytes_in_an_inner_layer_are_not_input() {
    let limits = Limits {
        body_bytes: 10,
        ..Limits::default()
    };
    for count in [push, Budget::input] {
        let mut b = Budget::new(limits);
        assert_eq!(b.enter_layer(), Ok(()));
        assert_eq!(count(&mut b, 8), Ok(()));
        assert_eq!(b.enter_layer(), Ok(()));
        assert_eq!(count(&mut b, 8), Ok(()));
        b.leave_layer();
        assert_eq!(count(&mut b, 3), Err(LimitKind::Body));
    }
}

#[test]
fn bytes_in_an_inner_layer_count_once_as_work() {
    let limits = Limits {
        body_bytes: 1,
        work_bytes: 10,
        ..Limits::default()
    };
    for count in [push, Budget::input] {
        let mut b = Budget::new(limits);
        b.enter_layer().unwrap();
        b.enter_layer().unwrap();
        assert_eq!(count(&mut b, 10), Ok(()));
        assert_eq!(count(&mut b, 1), Err(LimitKind::Work));
    }
}

#[test]
fn bytes_in_an_inner_layer_do_not_allow_more_output() {
    let mut b = Budget::new(Limits {
        ratio: 1,
        ..Limits::default()
    });
    b.input(1).unwrap();
    b.enter_layer().unwrap();
    b.enter_layer().unwrap();
    b.input(100_000).unwrap();
    assert_eq!(b.output(65_537), Err(LimitKind::Ratio));
}
