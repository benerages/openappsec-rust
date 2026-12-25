//! The arithmetic of the reputation, on a view alone.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use oas_engine::{Class, Entry, ReputationView, Standing, StateEvent, step};

#[track_caller]
fn near(ours: f64, expected: f64) {
    let distance = (ours - expected).abs();
    assert!(distance <= 1e-9 * expected.abs(), "{ours} != {expected}");
}

fn clean() -> StateEvent {
    StateEvent::Clean {
        source: b"192.0.2.1".to_vec(),
        user_agent: b"agent/1.0".to_vec(),
    }
}

fn observed() -> StateEvent {
    StateEvent::Observed {
        source: b"192.0.2.1".to_vec(),
        user_agent: b"agent/1.0".to_vec(),
    }
}

fn attack(strength: f64, punish: bool) -> StateEvent {
    StateEvent::Attack {
        source: b"192.0.2.1".to_vec(),
        user_agent: b"agent/1.0".to_vec(),
        strength,
        punish,
    }
}

fn times(view: &mut ReputationView, event: &StateEvent, count: usize) -> Standing {
    let mut last = step(view, event);
    for _ in 1..count {
        last = step(view, event);
    }
    last
}

#[test]
fn clean_requests() {
    for (count, relative, absolute, mean, variance) in [
        (1, 4.37, 61.992, 40.02197002997003, 100.3827821169839),
        (200, 4.43, 63.0, 43.804773333333294, 155.72814436195583),
    ] {
        let mut view = ReputationView::default();
        let standing = times(&mut view, &clean(), count);
        near(standing.relative, relative);
        near(standing.absolute, absolute);
        near(view.mean, mean);
        near(view.variance, variance);
        assert_eq!(view.count, 1000 + count as u64);
        let legit = u32::try_from(count).unwrap();
        for entry in [view.source, view.user_agent, view.both] {
            assert_eq!((entry.legit, entry.missed, entry.attacks), (legit, 0, 0.0));
        }
    }
}

#[test]
fn an_attack_is_counted_once_and_changes_the_mean_twice() {
    let mut view = ReputationView::default();
    let standing = step(&mut view, &attack(5.0 * 8.649 / 10.0, true));
    near(standing.relative, 1.58);
    near(standing.absolute, 19.07712);
    near(view.mean, 39.958237764471065);
    near(view.variance, 100.67244135978424);
    assert_eq!(view.count, 1002);
    for entry in [view.source, view.user_agent, view.both] {
        assert_eq!((entry.legit, entry.missed), (0, 1));
        near(entry.attacks, 4.3245 * 8.0);
    }
}

#[test]
fn the_strength_is_rounded_to_five_digits() {
    let mut view = ReputationView::default();
    step(&mut view, &attack(1.234567, true));
    near(view.both.attacks, 1.23457 * 8.0);
}

/// The numbers are those of two clean requests, because the count of clean ones does not matter
/// yet.
#[test]
fn an_attack_without_punishment_still_changes_the_mean_twice() {
    let mut view = ReputationView::default();
    let standing = step(&mut view, &attack(9.0, false));
    near(standing.relative, 4.37);
    near(standing.absolute, 61.992);
    near(view.mean, 40.04389620758483);
    near(view.variance, 100.76383772176204);
    assert_eq!(view.both, Entry::default());
}

#[test]
fn an_observed_request_changes_the_mean_once_and_no_entry() {
    let mut view = ReputationView::default();
    let standing = step(&mut view, &observed());
    near(standing.absolute, 61.992);
    assert_eq!(view.count, 1001);
    assert_eq!(view.source, Entry::default());
    assert_eq!(view.both, Entry::default());
}

#[test]
fn clean_requests_before_an_attack_help() {
    let mut view = ReputationView::default();
    times(&mut view, &clean(), 100);
    let standing = step(&mut view, &attack(4.0 * 8.649 / 10.0, true));
    near(standing.relative, 2.51);
    near(standing.absolute, 32.19264);
}

/// `abs` is 34 * 20.8 * 1 / 10000.
#[test]
fn a_very_low_reputation_does_not_change_the_mean() {
    let bad = Entry {
        attacks: 1e6,
        missed: 10_000,
        ..Entry::default()
    };
    let mut view = ReputationView {
        source: bad,
        user_agent: bad,
        both: bad,
        ..ReputationView::default()
    };
    let before = view;
    let standing = step(&mut view, &observed());
    near(standing.absolute, 0.07072);
    assert_eq!(view, before);
}

#[test]
fn an_event_does_not_take_the_mark_away() {
    let marked = Entry {
        to_remove: true,
        ..Entry::default()
    };
    for event in [clean(), observed(), attack(4.0, true)] {
        let mut view = ReputationView {
            both: marked,
            ..ReputationView::default()
        };
        step(&mut view, &event);
        assert!(view.both.to_remove);
        assert!(!view.source.to_remove);
    }
}

#[test]
fn other_events_change_nothing() {
    let classified = StateEvent::Classified {
        class: Class::TruePositive,
        uri: b"/".to_vec(),
        name: b"a".to_vec(),
        source: Vec::new(),
        user_agent: Vec::new(),
        count: true,
    };
    let learn = StateEvent::LearnScore {
        class: Class::Unknown,
        headers_pool: false,
        keywords: Vec::new(),
        pairs: Vec::new(),
        html: false,
        reputation: 10.0,
    };
    for event in [classified, learn] {
        let mut view = ReputationView::default();
        step(&mut view, &event);
        assert_eq!(view, ReputationView::default());
    }
}
