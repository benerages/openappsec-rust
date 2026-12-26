//! Names and numbers of windows, and where data that waits is looked for.
#![allow(clippy::unwrap_used)]

use oas_learn_core::{State, Window};

fn number(name: &str) -> Option<i64> {
    Window::parse(name).map(Window::number)
}

fn window(number: i64) -> Window {
    Window::from_number(number)
}

#[test]
fn names_have_the_numbers_of_the_text() {
    let known = [
        ("window_1_2", 14),
        ("window_1_15", 27),
        ("window_-1_0", -12),
        ("window_-1_-1", -13),
        ("window_20000_3", 240_003),
    ];
    for (name, expected) in known {
        assert_eq!(number(name), Some(expected), "{name}");
    }
    let unknown = [
        "remote",
        "window_1",
        "window_x_1",
        "window_1_x",
        "window_1_2_3",
        "window__1",
        "window_1_",
        "window_ 1_2",
        "",
    ];
    for name in unknown {
        assert_eq!(number(name), None, "{name}");
    }
}

#[test]
fn numbers_have_the_names_of_the_text() {
    let names = [
        (14, "window_1_2"),
        (27, "window_2_3"),
        (-7, "window_0_-7"),
        (0, "window_0_0"),
        (-13, "window_-1_-1"),
    ];
    for (number, name) in names {
        assert_eq!(window(number).name(), name);
    }
    for number in [i64::MIN, i64::MIN + 1, -12, 11, i64::MAX] {
        let window = window(number);
        assert_eq!(Window::parse(&window.name()), Some(window));
    }
}

#[test]
fn the_next_window_can_be_on_the_next_day() {
    let next = Window::parse("window_1_11").unwrap().next().unwrap();
    assert_eq!(next.name(), "window_2_0");
}

#[test]
fn a_window_number_that_overflows_is_unknown() {
    assert_eq!(number("window_9223372036854775807_1"), None);
    assert_eq!(number("window_9223372036854775808_1"), None);
    assert_eq!(number("window_-9223372036854775808_1"), None);
    // Only the sum does not fit.
    assert_eq!(number("window_768614336404564650_7"), Some(i64::MAX));
    assert_eq!(number("window_768614336404564650_8"), None);
    assert_eq!(window(i64::MAX).next(), None);
}

#[test]
fn the_word_window_is_not_checked() {
    assert_eq!(number("abc_1_2"), Some(14));
    assert_eq!(number("_1_2"), Some(14));
    assert_eq!(number("window_+1_2"), Some(14));
    let negative = Window::parse("window_0_-7").unwrap();
    assert_eq!(negative.number(), -7);
    assert_eq!(negative.name(), "window_0_-7");
}

#[test]
fn the_distance_13_waits_and_14_does_not() {
    for first in [i64::MIN, -5, 0, 1200, i64::MAX - 14] {
        let later = |distance| window(first.checked_add(distance).unwrap());
        assert!(!window(first).too_old(later(0)));
        assert!(!window(first).too_old(later(13)));
        assert!(window(first).too_old(later(14)));
        assert!(!later(14).too_old(window(first)));
    }
    assert!(window(i64::MIN).too_old(window(i64::MAX)));
    assert!(!window(i64::MAX).too_old(window(i64::MIN)));
}

#[test]
fn where_waiting_data_is_looked_for() {
    let carried = |last: Option<i64>, now: Option<i64>| {
        let state = State {
            last_window: last.map(window),
            ..State::empty()
        };
        state.carried_in(now.map(window)).map(Window::number)
    };
    // The name of the window is unknown.
    assert_eq!(carried(Some(14), None), None);
    assert_eq!(carried(None, None), None);
    // There is no last window.
    assert_eq!(carried(None, Some(14)), Some(14));
    assert_eq!(carried(Some(0), Some(14)), Some(14));
    assert_eq!(carried(None, Some(1_000_000)), Some(1_000_000));
    // One of the two is too old for the other one.
    assert_eq!(carried(Some(14), Some(28)), None);
    assert_eq!(carried(Some(28), Some(14)), None);
    assert_eq!(carried(Some(i64::MAX), Some(i64::MIN)), None);
    // Else the window after the last one, also for a late window.
    assert_eq!(carried(Some(14), Some(27)), Some(15));
    assert_eq!(carried(Some(27), Some(14)), Some(28));
    assert_eq!(carried(Some(14), Some(14)), Some(15));
    assert_eq!(carried(Some(i64::MAX), Some(i64::MAX)), None);
}
