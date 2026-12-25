//! Unicode, UTF-7, backslashes and spaces.

use super::{copy_to, hex, start};

/// Shorter values are never binary.
const BINARY_BYTES: usize = 26;

/// The letters for U+00C0 to U+017F. The two `?` stand for signs that have no letter.
const LATIN: &[u8; 192] = b"\
    AAAAAAACEEEEIIIIDNOOOOO?OUUUUYTsaaaaaaaceeeeiiiidnooooo?ouuuuyty\
    AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlL\
    lLlNnNnNnnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs";

/// The ASCII character that a code stands for.
fn ascii_of(code: u32) -> Option<u8> {
    match code {
        0..=0x7F => u8::try_from(code).ok(),
        0xD7 | 0xF7 => None,
        0xC0..=0x17F => {
            let at = usize::try_from(code.saturating_sub(0xC0)).ok()?;
            LATIN.get(at).copied()
        }
        _ => sign(code),
    }
}

/// The part of `ascii_of` that UTF-7 uses too: wide characters, ends of lines and slashes.
fn sign(code: u32) -> Option<u8> {
    match code {
        0xFF01..=0xFF5E => u8::try_from(code.saturating_sub(0xFF01 - 0x21)).ok(),
        0x2028 | 0x2029 => Some(b'\n'),
        0x2215 => Some(b'/'),
        0x2216 | 0xEFC8 | 0xF025 => Some(b'\\'),
        _ => None,
    }
}

/// Makes a space of each 0xA0 that is not the second byte of a letter.
pub fn fix_nbsp(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut before = 0;
    out.extend(value.iter().map(|&byte| {
        let is_space = byte == 0xA0 && !matches!(before, 0xC3..=0xC5);
        before = byte;
        if is_space { b' ' } else { byte }
    }));
}

/// Decodes UTF-8, also in forms that are not valid, and keeps what stands for an ASCII character.
pub fn filter_unicode(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut acc = 0_u32;
    // How many bytes of the character are still to come.
    let mut left = 0_u8;
    for &byte in value {
        if byte < 0x80 {
            // `acc` keeps its value, as in C++.
            out.push(byte);
            left = 0;
        } else if left > 0 {
            acc = acc << 6 | u32::from(byte & 0x3F);
            left = left.saturating_sub(1);
            if left == 0 {
                out.extend(ascii_of(acc));
                acc = 0;
            }
        } else {
            let (bits, length) = match byte {
                // The value before stays.
                0xC0 | 0xC1 => {
                    left = 1;
                    continue;
                }
                0xC2..=0xDF => (byte & 0x1F, 1),
                0xE0..=0xEF => (byte & 0x0F, 2),
                0xF0..=0xF7 => (byte & 0x07, 3),
                0xF8..=0xFB => (byte & 0x03, 4),
                0xFC | 0xFD => (byte & 0x01, 5),
                _ => continue,
            };
            acc = bits.into();
            left = length;
        }
    }
}

/// Decodes chunks of UTF-7. A chunk that has an error stays as it is.
pub fn filter_utf7(value: &[u8], out: &mut Vec<u8>) {
    decode_utf7(value, out);
}

/// Returns how many bytes were read inside of chunks. A test limits this number.
fn decode_utf7(value: &[u8], out: &mut Vec<u8>) -> usize {
    start(value, out);
    let mut run = Run::default();
    let mut rest = value;
    while let Some(after) = copy_to(b'+', rest, out) {
        rest = match after {
            [] => {
                out.push(b'+');
                after
            }
            [b'-', after @ ..] => {
                out.push(b'+');
                after
            }
            [next, unchanged @ ..] => {
                let at = value.len().saturating_sub(after.len());
                if run.decode(value, at, out) {
                    value.get(run.end.saturating_add(1)..).unwrap_or_default()
                } else {
                    out.extend([b'+', *next]);
                    unchanged
                }
            }
        };
    }
    run.reads
}

/// What is known about the letters of the alphabet that follow each other.
///
/// A `+` is one of them, so many chunks can begin in one run, and all of them end with it. Eight
/// letters are three codes. So two chunks have the same codes if their starts are a multiple of
/// eight apart, and then a code that is not allowed is one for both.
#[derive(Default)]
struct Run {
    /// Where the first byte is that is no letter.
    end: usize,
    /// Whether that byte is the `-` that ends a chunk.
    closed: bool,
    /// For each start modulo eight: a chunk that begins here or before has an error.
    failed: [Option<usize>; 8],
    /// Bytes that were read, counted again each time.
    reads: usize,
}

impl Run {
    /// Writes the chunk that begins at `at`. False if it has an error, then nothing is written.
    fn decode(&mut self, value: &[u8], at: usize, out: &mut Vec<u8>) -> bool {
        if at > self.end {
            let rest = value.get(at..).unwrap_or_default();
            let length = rest.iter().position(|byte| letter(*byte).is_none());
            let length = length.unwrap_or(rest.len());
            self.reads = self.reads.saturating_add(length);
            self.end = at.saturating_add(length);
            self.closed = value.get(self.end) == Some(&b'-');
            self.failed = [None; 8];
        }
        let Some(failed) = self.failed.get_mut(at & 7) else {
            return false;
        };
        if !self.closed || failed.is_some_and(|failed| at <= failed) {
            return false;
        }
        let chunk = value.get(at..self.end).unwrap_or_default();
        let before = out.len();
        let (mut acc, mut bits) = (0_u32, 0_u32);
        for (offset, &byte) in chunk.iter().enumerate() {
            self.reads = self.reads.saturating_add(1);
            acc = acc << 6 | letter(byte).unwrap_or_default();
            bits = bits.saturating_add(6);
            let Some(more) = bits.checked_sub(16) else {
                continue;
            };
            let code = (acc >> more) & 0xFFFF;
            match sign(code).or_else(|| u8::try_from(code).ok()) {
                Some(byte @ (0 | 0x20..=0x7E)) => out.push(byte),
                _ => {
                    // Eight letters begin a new state, so the error counts from there.
                    *failed = Some(at.saturating_add(offset & !7));
                    out.truncate(before);
                    return false;
                }
            }
            bits = more;
            // Not the mask for these bits, but the one that C++ has.
            acc &= 1_u32.wrapping_sub(1 << bits);
        }
        out.len() > before
    }
}

/// The value of a letter of the Base64 alphabet.
fn letter(byte: u8) -> Option<u32> {
    let value = match byte {
        b'A'..=b'Z' => byte.wrapping_sub(b'A'),
        b'a'..=b'z' => byte.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => byte.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(value.into())
}

/// Decodes the escapes of C. Others stay as they are.
pub fn backslashes(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut rest = value;
    while let Some(after) = copy_to(b'\\', rest, out) {
        rest = match after {
            [] => {
                out.push(b'\\');
                after
            }
            [b'x', after @ ..] => {
                if let [high, low, after @ ..] = after
                    && let (Some(high), Some(low)) = (hex(*high), hex(*low))
                {
                    out.push(high << 4 | low);
                    after
                } else {
                    // What follows is handled as usual, and can begin an escape.
                    out.extend(b"\\x");
                    after
                }
            }
            [b'0'..=b'7', ..] => {
                let digits = count(after, 3, |byte| matches!(byte, b'0'..=b'7'));
                let (digits, after) = after.split_at_checked(digits).unwrap_or_default();
                // The highest bit is lost.
                let add = |sum: u8, digit: &u8| sum << 3 | (digit & 7);
                out.push(digits.iter().fold(0, add));
                after
            }
            [byte, after @ ..] => {
                match byte {
                    b'a' => out.push(7),
                    b'b' => out.push(8),
                    b'e' => out.push(27),
                    b't' => out.push(b'\t'),
                    b'n' => out.push(b'\n'),
                    b'v' => out.push(11),
                    b'f' => out.push(12),
                    b'r' => out.push(b'\r'),
                    b'?' | b'\\' | b'"' | b'\'' => out.push(*byte),
                    _ => out.extend([b'\\', *byte]),
                }
                after
            }
        };
    }
}

/// How many bytes at the start `is` is true for, at most `most`.
fn count(value: &[u8], most: usize, is: impl Fn(&u8) -> bool) -> usize {
    value.iter().take(most).take_while(|byte| is(byte)).count()
}

/// Decodes `\u`, `\U` and `\x`.
pub fn unescape_unicode(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut rest = value;
    while let Some(after) = copy_to(b'\\', rest, out) {
        // How many bytes belong to the escape, and whether it is a valid one.
        let (length, valid) = match after {
            [b'u', digits @ ..] => unicode(digits, 4, out),
            [b'U', digits @ ..] => unicode(digits, 8, out),
            [b'x', digits @ ..] => hex_byte(digits, out),
            _ => (0, false),
        };
        // An escape that is not valid stays as it is, with the byte that ended it. For any other
        // backslash this is the byte after it.
        let length = length.saturating_add(1).min(after.len());
        let (escape, after) = after.split_at_checked(length).unwrap_or_default();
        if !valid {
            out.push(b'\\');
            out.extend_from_slice(escape);
        }
        rest = after;
    }
}

/// Reads exactly `length` digits. Returns how many bytes belong to the escape, and whether it is
/// valid.
fn unicode(digits: &[u8], length: usize, out: &mut Vec<u8>) -> (usize, bool) {
    let found = count(digits, length, u8::is_ascii_hexdigit);
    if found < length {
        return (found.saturating_add(1), false);
    }
    let digits = digits.iter().take(length).filter_map(|digit| hex(*digit));
    let code = digits.fold(0_u32, |code, digit| code << 4 | u32::from(digit));
    out.extend(ascii_of(code));
    (length, true)
}

/// Skips zeros, then reads up to two digits. The result is like that of `unicode`.
fn hex_byte(digits: &[u8], out: &mut Vec<u8>) -> (usize, bool) {
    let zeros = count(digits, usize::MAX, |byte| *byte == b'0');
    let digits = digits.get(zeros..).unwrap_or_default();
    let found = count(digits, 2, u8::is_ascii_hexdigit);
    let length = zeros.saturating_add(found);
    if length == 0 {
        return (1, false);
    }
    let digits = digits.iter().take(found).filter_map(|digit| hex(*digit));
    out.push(digits.fold(0, |byte, digit| byte << 4 | digit));
    (length, true)
}

/// Where `trim_spaces` stands.
#[derive(Clone, Copy)]
enum Space {
    /// After anything but white space.
    Text,
    Blank,
    Cr,
    Lf,
    /// After CR LF or LF CR.
    Both,
}

/// Leaves at most two bytes of each run of white space.
pub fn trim_spaces(value: &[u8], out: &mut Vec<u8>) {
    start(value, out);
    let mut state = Space::Text;
    for &byte in value {
        let next = match byte {
            b'\t' | b' ' | 0x0B | 0x0C => match state {
                Space::Text => Space::Blank,
                _ => continue,
            },
            b'\r' => match state {
                Space::Text | Space::Blank => Space::Cr,
                Space::Lf => Space::Both,
                Space::Cr | Space::Both => continue,
            },
            b'\n' => match state {
                Space::Text | Space::Blank => Space::Lf,
                Space::Cr => Space::Both,
                Space::Lf | Space::Both => continue,
            },
            _ => Space::Text,
        };
        // The end of a line takes the place of a blank.
        if matches!((state, next), (Space::Blank, Space::Cr | Space::Lf)) {
            out.pop();
        }
        out.push(byte);
        state = next;
    }
}

/// More than 25 bytes, and at least 10 of 32 are no printable ASCII, tab, LF or CR.
pub fn is_binary_text(value: &[u8]) -> bool {
    let is_other = |byte: &&u8| !matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r');
    let others = value.iter().filter(is_other).count();
    value.len() >= BINARY_BYTES && others.saturating_mul(32) >= value.len().saturating_mul(10)
}

#[cfg(test)]
mod tests {
    use super::decode_utf7;

    /// Each byte is read once to find the end of its run, and once for each start modulo eight.
    fn check(value: &[u8]) -> usize {
        let reads = decode_utf7(value, &mut Vec::new());
        let shown = value.get(..60).unwrap_or(value).escape_ascii();
        assert!(
            reads <= value.len().saturating_mul(9),
            "{reads} reads for {shown}"
        );
        reads
    }

    #[test]
    fn many_chunks_do_not_read_the_same_text_again_and_again() {
        let mut most = 0;
        for unit in [
            "+",
            "+A",
            "+A+AAAAA",
            "+AAAAAAA",
            "+AAAAAAAA",
            "+ADw",
            "+ADwAPgA8",
            "+ADw-",
            "AAAA+AAA",
            "+/",
        ] {
            for end in ["", "-", " ", "////-", "+AP8-", "AAAA////////-"] {
                let value = unit.repeat(5_000) + end;
                most = most.max(check(value.as_bytes()));
                // One long chunk after many starts.
                let value = unit.repeat(50) + &"A".repeat(20_000) + end;
                most = most.max(check(value.as_bytes()));
            }
        }
        // The bound means something: some text is read more than twice.
        assert!(most > 40_000, "{most}");
    }

    #[test]
    fn every_short_value_of_a_few_letters_is_read_a_fixed_number_of_times() {
        for number in 0..4_usize.pow(9) {
            let digit = |at: u32| number / 4_usize.pow(at) % 4;
            let value: Vec<u8> = (0..9).map(|at| b"+AD-"[digit(at)]).collect();
            check(&value.repeat(6));
        }
    }
}
