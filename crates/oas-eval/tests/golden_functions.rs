//! Functions of a single value. The answers are from the C++ agent.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oas_decode::base64::{Finding, replace, test};
use oas_decode::{Budget, Endian, FileType, Limits, Stats, detect};
use oas_eval::golden::read_lines;
use serde_json::{Value, json};

fn from_base64(text: &Value) -> Vec<u8> {
    STANDARD.decode(text.as_str().unwrap()).unwrap()
}

fn budget() -> Budget {
    Budget::new(Limits::default())
}

/// Case, value and answer of every line whose answer differs from that of `ours`.
fn differences(name: &str, ours: impl Fn(&Value, &[u8]) -> Value) -> Vec<(Value, Vec<u8>, Value)> {
    let cases: Vec<Value> = read_lines(&format!("function_{name}.cases"));
    let answers: Vec<Value> = read_lines(&format!("function_{name}.oracle"));
    assert_eq!(cases.len(), answers.len(), "{name}");
    assert!(cases.len() >= 2000, "{name}: {} values", cases.len());
    let mut different = Vec::new();
    for (case, answer) in cases.into_iter().zip(answers) {
        assert_eq!(case["id"], answer["id"], "{name}");
        let value = from_base64(&case["value"]);
        if ours(&case, &value) != answer["result"] {
            different.push((case, value, answer["result"].clone()));
        }
    }
    different
}

fn check(name: &str, ours: impl Fn(&Value, &[u8]) -> Value) {
    let different = differences(name, &ours);
    if let Some((case, value, cpp)) = different.first() {
        let ours = ours(case, value);
        let (count, value) = (different.len(), value.escape_ascii());
        panic!("{name}: {count} differences, the first is {value}: {ours}, C++ has {cpp}");
    }
}

#[test]
fn url_encoded() {
    check("url_encoded", |_, value| {
        detect::is_url_encoded(value).into()
    });
}

#[test]
fn percent() {
    check("percent", |case, value| {
        let plus = case["plus"].as_bool().unwrap();
        let mut out = Vec::new();
        if detect::is_url_encoded(value) {
            detect::unquote(value, plus, &mut out);
        } else {
            // No escape is decoded, only `+`.
            let space = |byte: &u8| if plus && *byte == b'+' { b' ' } else { *byte };
            out.extend(value.iter().map(space));
        }
        STANDARD.encode(out).into()
    });
}

#[test]
fn is_json() {
    check("is_json", |_, value| detect::looks_like_json(value).into());
}

#[test]
fn json_param() {
    check("json_param", |_, value| {
        let found = detect::json_param(value);
        let (name, param) = found.flatten().unwrap_or_default();
        json!({
            "found": found.is_some(),
            "key": STANDARD.encode(name),
            "value": STANDARD.encode(param),
        })
    });
}

#[test]
fn prefixed_json() {
    check("prefixed_json", |_, value| {
        detect::prefixed_json(value).map_or(json!(-1), |at| json!(at))
    });
}

#[test]
fn screened_json() {
    check("screened_json", |_, value| {
        detect::is_screened_json(value).into()
    });
}

#[test]
fn html_tag() {
    check("html_tag", |_, value| {
        let value = value.split(|byte| *byte == 0).next().unwrap();
        detect::starts_with_html_tag(value).into()
    });
}

#[test]
fn is_wbxml() {
    check("is_wbxml", |_, value| detect::is_wbxml(value).into());
}

#[test]
fn base64_test() {
    let offset = |case: &Value| usize::try_from(case["offset"].as_u64().unwrap_or(0)).unwrap();
    let different = differences("base64_test", |case, value| {
        let found = test(value, offset(case), &mut budget()).unwrap();
        let (variant, key, text) = match found.finding {
            Finding::AsIs => ("as-is", &[][..], Vec::new()),
            Finding::Single { value } => ("single", &[][..], value),
            Finding::KeyValue { key, value } => ("key-value", key, value),
            Finding::Dual { key, value } => ("dual", key, value),
        };
        let file = match found.file {
            None => 0,
            Some(FileType::Png) => 1,
            Some(FileType::Jpeg) => 2,
            Some(FileType::Pdf) => 3,
        };
        json!({
            "variant": variant,
            "key": STANDARD.encode(key),
            "value": STANDARD.encode(text),
            "file": file,
        })
    });
    // If the text after a key is not in the alphabet, or the key is empty, C++ also leaves the key
    // in its answer. Nothing is decoded then, so `AsIs` has no key. All else must be equal.
    for (case, value, cpp) in &different {
        let end = value.iter().position(|byte| *byte == b'=').unwrap();
        let key = STANDARD.encode(&value[offset(case)..=end]);
        let expected = json!({"variant": "as-is", "key": key, "value": "", "file": 0});
        assert_eq!(*cpp, expected, "{case}");
        let found = test(value, offset(case), &mut budget()).unwrap();
        assert_eq!(found.finding, Finding::AsIs, "{case}");
        assert_eq!(found.file, None, "{case}");
    }
    assert_eq!(different.len(), 66);
}

#[test]
fn base64_decode() {
    check("base64_decode", |_, value| {
        let found = replace(value, &mut budget()).unwrap();
        json!({
            "text": STANDARD.encode(found.text),
            "decoded": found.decoded,
            "deleted": found.deleted,
        })
    });
}

fn is_listed(id: &str) -> bool {
    let text = include_str!("../../../docs/differences/text.md");
    text.lines()
        .any(|line| line.strip_prefix("## ") == Some(id))
}

/// The units of a value, high byte first, without the byte order mark.
fn units(value: &[u8], endian: Endian) -> Vec<[u8; 2]> {
    let units = value.as_chunks::<2>().0.iter().map(|pair| match endian {
        Endian::Big => [pair[0], pair[1]],
        Endian::Little => [pair[1], pair[0]],
    });
    let mark = usize::from(units.clone().next() == Some([0xFE, 0xFF]));
    units.skip(mark).collect()
}

/// The text of the units if `number` says which number a byte is.
fn text_of(units: &[[u8; 2]], number: impl Fn(u8) -> i32) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in units {
        let [high, low] = unit.map(&number);
        let code = high.wrapping_mul(256).wrapping_add(low);
        let bits = code.cast_unsigned();
        let tail = (bits & 0x3F) | 0x80;
        let bytes = match code {
            0..=0x7F => vec![bits],
            0x80..=0x7FF => vec![(bits >> 6) | 0xC0, tail],
            _ => vec![(bits >> 12) | 0xE0, ((bits >> 6) & 0x3F) | 0x80, tail],
        };
        out.extend(bytes.into_iter().map(|byte| byte.to_le_bytes()[0]));
    }
    out
}

#[test]
fn utf16() {
    let ours = |_: &Value, value: &[u8]| {
        let text = Stats::of(value).utf16.map_or_else(
            || value.to_vec(),
            |endian| detect::utf16_to_utf8(value, endian, &mut budget()).unwrap(),
        );
        STANDARD.encode(text).into()
    };
    assert!(is_listed("utf16-high-byte"));
    let different = differences("utf16", ours);
    // C++ takes both bytes of a unit as signed numbers, we take them as unsigned ones.
    let signed = |byte: u8| i32::from(byte.cast_signed());
    for (case, value, cpp) in &different {
        let endian = Stats::of(value).utf16.unwrap();
        let units = units(value, endian);
        assert!(units.iter().flatten().any(|byte| *byte >= 0x80), "{case}");
        assert_eq!(from_base64(cpp), text_of(&units, signed), "{case}");
        let ours = from_base64(&ours(case, value));
        assert_eq!(ours, text_of(&units, i32::from), "{case}");
    }
    assert_eq!(different.len(), 216);
}
