//! The entry `bounded-state`: the memory of the state does not depend on the length of the texts.
//!
//! The only test of this program, so nothing else takes memory at the same time.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::fs;

use oas_engine::{Class, Effects, StateEvent};
use oas_learn::{AssetState, commit};

/// The memory of this process in KiB.
fn resident() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    line.unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

/// New texts in every map.
fn events(number: u32, length: usize) -> Effects {
    let text = |kind: u8| {
        let mut text = vec![kind; length];
        text.extend(number.to_be_bytes());
        text
    };
    let (source, user_agent) = (text(b's'), text(b'u'));
    let classified = |class| StateEvent::Classified {
        class,
        uri: text(b'/'),
        name: text(b'n'),
        source: source.clone(),
        user_agent: user_agent.clone(),
        count: true,
    };
    Effects {
        events: vec![
            classified(Class::TruePositive),
            classified(Class::FalsePositive),
            StateEvent::Clean {
                source: source.clone(),
                user_agent: user_agent.clone(),
            },
        ],
    }
}

#[test]
fn long_texts_take_no_more_memory() {
    let mut state = AssetState::new();
    let before = resident();
    // First all maps are filled, then the texts are much longer.
    let requests = (0..100_000)
        .map(|n| (n, 1024))
        .chain((100_000..100_200).map(|n| (n, 512 * 1024)));
    for (number, length) in requests {
        commit(&mut state, &events(number, length));
        if number % 100 == 99 {
            let more = resident().saturating_sub(before);
            assert!(more < 200 * 1024, "{more} KiB after {number} requests");
        }
    }
}
