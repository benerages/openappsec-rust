//! Functions that give the same results as those of Go's standard library.

/// The natural logarithm with the bits that Go computes on amd64, for `x >= 1`.
///
/// The steps are those of docs/learnd/behaviour/learning.md in the same order. Every step is one
/// operation on `f64`, so the result is the same on every architecture.
///
/// Other numbers: positive normal numbers below 1 go through the same steps. The sign is ignored.
/// Zero, subnormal numbers, infinity and NaN give a finite number without a meaning.
#[must_use]
pub fn ln(x: f64) -> f64 {
    const HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000);
    const LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76);
    const L1: f64 = f64::from_bits(0x3fe5_5555_5555_5593);
    const L2: f64 = f64::from_bits(0x3fd9_9999_9997_fa04);
    const L3: f64 = f64::from_bits(0x3fd2_4924_9422_9359);
    const L4: f64 = f64::from_bits(0x3fcc_71c5_1d8e_78af);
    const L5: f64 = f64::from_bits(0x3fc7_4664_96cb_03de);
    const L6: f64 = f64::from_bits(0x3fc3_9a09_d078_c69f);
    const L7: f64 = f64::from_bits(0x3fc2_f112_df3e_5244);
    const HALF_SQRT_2: f64 = f64::from_bits(0x3fe6_a09e_667f_3bcd);
    const FRACTION: u64 = (1 << 52) - 1;
    const EXPONENT_OF_HALF: u64 = 0x3fe << 52;

    // x = f1 * 2^k with 0.5 <= f1 < 1. The exponent has 11 bits, so its conversion is exact.
    let bits = x.to_bits();
    let mut f1 = f64::from_bits((bits & FRACTION) | EXPONENT_OF_HALF);
    let mut k = ((bits >> 52) & 0x7ff) as f64 - 1022.0;
    if f1 < HALF_SQRT_2 {
        f1 *= 2.0;
        k -= 1.0;
    }
    let f = f1 - 1.0;

    let s = f / (2.0 + f);
    let s2 = s * s;
    let s4 = s2 * s2;
    let t1 = s2 * (L1 + s4 * (L3 + s4 * (L5 + s4 * L7)));
    let t2 = s4 * (L2 + s4 * (L4 + s4 * L6));
    let r = t1 + t2;
    let hfsq = (0.5 * f) * f;
    k * HI - ((hfsq - (s * (hfsq + r) + k * LO)) - f)
}

/// `strings.TrimSpace`: removes characters with the property `White_Space` at both ends.
#[must_use]
pub fn trim_space(text: &str) -> &str {
    text.trim()
}

/// `strings.EqualFold`: compares character by character, without a difference between upper and
/// lower case.
///
/// It is exact if one side is ASCII. Next to the ASCII letters, only U+017F (`s`) and U+212A (`k`)
/// equal an ASCII letter. Other characters are compared by the mappings of [`char`] to upper and
/// then to lower case. A mapping to more than one character is not used. So U+0130 and `ß` stay
/// as they are, and a character always stands for one character. Three pairs that are equal in Go
/// are different here: U+0390 and U+1FD3, U+03B0 and U+1FE3, U+FB05 and U+FB06. For letters that
/// are new in Unicode, the versions of the tables decide.
#[must_use]
pub fn equal_fold(a: &str, b: &str) -> bool {
    a.chars().map(fold).eq(b.chars().map(fold))
}

fn fold(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    // Its upper case is the ASCII letter `I`, but in Go it equals only itself.
    if c == '\u{131}' {
        return c;
    }
    let upper = single(c.to_uppercase()).unwrap_or(c);
    single(upper.to_lowercase()).unwrap_or(upper)
}

/// The character of a mapping, if it is only one.
fn single(mut mapping: impl Iterator<Item = char>) -> Option<char> {
    let first = mapping.next()?;
    mapping.next().is_none().then_some(first)
}

/// `path.Clean`, for any bytes.
#[must_use]
pub fn clean_path(path: &[u8]) -> Vec<u8> {
    let rooted = path.first() == Some(&b'/');
    let mut clean = Vec::with_capacity(path.len().max(1));
    if rooted {
        clean.push(b'/');
    }
    // What `..` cannot remove: the leading `/`, or each `..` that had nothing before it.
    let mut fixed = clean.len();
    for part in path.split(|&byte| byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." if clean.len() > fixed => {
                // Only bytes that go away are looked at, so all calls together are linear.
                let removable = clean.get(fixed..).unwrap_or_default();
                let slash = removable.iter().rposition(|&byte| byte == b'/');
                clean.truncate(fixed.saturating_add(slash.unwrap_or(0)));
            }
            b".." if rooted => {}
            _ => {
                if !clean.is_empty() && clean != b"/" {
                    clean.push(b'/');
                }
                clean.extend_from_slice(part);
                if part == b".." {
                    fixed = clean.len();
                }
            }
        }
    }
    if clean.is_empty() {
        clean.push(b'.');
    }
    clean
}

/// `strconv.Atoi`: a sign is allowed, an underscore is not.
#[must_use]
pub fn parse_int(text: &str) -> Option<i64> {
    text.parse().ok()
}
