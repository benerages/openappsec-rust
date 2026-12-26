//! A path that is accepted is clean, and cleaning it again changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_learnd::storage::StorePath;
use oas_learnd::storage::path::decode;

fn check(path: &StorePath) {
    let clean = path.as_bytes();
    assert!(clean.len() <= 4096);
    if !clean.is_empty() {
        let names: Vec<_> = clean.split(|byte| *byte == b'/').collect();
        assert!(names.len() <= 32);
        for name in &names {
            assert!(!matches!(*name, b"" | b"." | b".."));
        }
        assert_ne!(names[0], b".unfinished");
    }
    let again = StorePath::new(clean).expect("a clean path is valid");
    assert_eq!(again.as_bytes(), clean);
}

fuzz_target!(|raw: &[u8]| {
    if let Some(path) = StorePath::new(raw) {
        check(&path);
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };
    let decoded = decode(raw);
    if let Some(path) = StorePath::from_agent(text) {
        check(&path);
        let decoded = decoded.expect("the text has no broken escape");
        assert!(!decoded.iter().any(u8::is_ascii_control));
        assert_eq!(StorePath::new(&decoded), Some(path));
    } else if !text.contains(['%', '?']) && !raw.iter().any(u8::is_ascii_control) {
        assert!(StorePath::new(raw).is_none());
    }
});
