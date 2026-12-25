use oas_decode::{Budget, LimitKind, Limits};

#[test]
fn defaults_are_the_documented_values() {
    assert_eq!(
        Limits::default(),
        Limits {
            body_bytes: 1_048_576,
            depth: 40,
            fields: 10_000,
            layers: 8,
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
