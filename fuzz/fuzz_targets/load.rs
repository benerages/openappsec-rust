#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_engine::Model;
use oas_engine::signatures::translate::{Pattern, translate};

/// One list of each kind: keywords, ranges, yes or no.
const LISTS: [&str; 3] = ["words_regex_list", "comment_ev_pattern", "longtext_re"];
const MOST: usize = 5;

// The data is a model, and also a pattern, a LF and a value to search.
fuzz_target!(|data: &[u8]| {
    let _ = Model::load(data);

    let end = data.iter().position(|byte| *byte == b'\n');
    let (pattern, value) = data.split_at(end.unwrap_or(data.len()));
    let Ok(pattern) = str::from_utf8(pattern) else {
        return;
    };
    for list in LISTS {
        let translated = translate(list, pattern);
        assert_eq!(translated, translate(list, pattern));
        let Ok(regex) = Pattern::new(list, "fuzz", pattern) else {
            continue;
        };
        assert!(translated.is_ok());
        let Some(ranges) = regex.ranges(value, MOST) else {
            continue;
        };
        assert_eq!(regex.is_match(value), !ranges.is_empty());
        assert!(ranges.len() <= MOST);
        assert!(ranges.iter().all(|range| range.end <= value.len()));
        assert!(ranges.is_sorted_by(|one, next| one.end <= next.start));
    }
});
