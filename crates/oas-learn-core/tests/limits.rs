use oas_learn_core::{Budget, LimitKind, Limits};

const SMALL: Limits = Limits {
    text_bytes: 10,
    unpacked_bytes: 100,
    memory_bytes: 50,
    files: 2,
};

#[test]
fn a_budget_can_be_used_up_exactly() {
    let mut budget = Budget::new(SMALL);
    assert_eq!(budget.take(30), Ok(()));
    assert_eq!(budget.take(20), Ok(()));
    assert_eq!(budget.used(), 50);
    assert_eq!(budget.take(0), Ok(()));
    assert_eq!(budget.take(1), Err(LimitKind::Memory));
}

#[test]
fn a_budget_stays_used_up_after_an_error() {
    let mut budget = Budget::new(SMALL);
    assert_eq!(budget.take(usize::MAX), Err(LimitKind::Memory));
    assert_eq!(budget.take(usize::MAX), Err(LimitKind::Memory));
    assert_eq!(budget.take(0), Err(LimitKind::Memory));
}

#[test]
fn files_are_counted_apart_from_the_memory() {
    let mut budget = Budget::new(SMALL);
    assert_eq!(budget.take_file(), Ok(()));
    assert_eq!(budget.take_file(), Ok(()));
    assert_eq!(budget.take_file(), Err(LimitKind::Files));
    assert_eq!(budget.used(), 0);
    assert_eq!(budget.take(50), Ok(()));
}
