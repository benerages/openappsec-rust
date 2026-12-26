//! The paths that are never learned.

use crate::go::clean_path;

const FILES: [&[u8]; 33] = [
    b"/.env",
    b"/.env.backup",
    b"/.env.bak",
    b"/.env.dev",
    b"/.env.local",
    b"/.env.old",
    b"/.env.prod",
    b"/.env.production",
    b"/.env.save",
    b"/.env.staging",
    b"/.git-credentials",
    b"/.git/config",
    b"/.git/index",
    b"/.aws/config",
    b"/.aws/credentials",
    b"/.docker/config.json",
    b"/.kube/config",
    b"/.htpasswd",
    b"/.my.cnf",
    b"/.netrc",
    b"/.npmrc",
    b"/.pgpass",
    b"/.pypirc",
    b"/.vscode/sftp.json",
    b"/.bash_history",
    b"/.mysql_history",
    b"/.zsh_history",
    b"/wp-config.php.bak",
    b"/wp-config.php.old",
    b"/wp-config.php.save",
    b"/wp-config.php.swp",
    b"/wp-config.php.txt",
    b"/wp-config.php~",
];

/// With everything below them.
const FOLDERS: [&[u8]; 4] = [
    b"/.git/logs",
    b"/.ssh",
    b"/.svn",
    b"/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
];

/// Is this key a path that is never learned?
///
/// A key is `url#` or `body#` with a path. The path is compared after it was decoded and cleaned,
/// so other ways to write it are found too. The steps are those of
/// docs/learnd/behaviour/learning.md.
#[must_use]
pub fn never_learned(key: &str) -> bool {
    let Some(("url" | "body", path)) = key.split_once('#') else {
        return false;
    };
    if !path.starts_with('/') {
        return false;
    }
    let path = path.strip_suffix(".#base64").unwrap_or(path);
    let path = decode(&decode(path.as_bytes()));
    let path = lower_case(&clean_path(&without_parameters(&path)));
    FILES.contains(&path.as_slice())
        || FOLDERS.iter().any(|folder| {
            path.strip_prefix(*folder)
                .is_some_and(|rest| matches!(rest, [] | [b'/', ..]))
        })
}

/// Replaces each `%` with two hexadecimal digits by the byte. Everything else stays.
fn decode(mut text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    while let [first, rest @ ..] = text {
        if let [b'%', high, low, after @ ..] = text
            && let (Some(high), Some(low)) = (hex_digit(*high), hex_digit(*low))
        {
            decoded.push((high << 4) | low);
            text = after;
        } else {
            decoded.push(*first);
            text = rest;
        }
    }
    decoded
}

fn hex_digit(byte: u8) -> Option<u8> {
    let digit = char::from(byte).to_digit(16)?;
    u8::try_from(digit).ok()
}

/// Replaces each `\` by `/`, and removes each `;` with everything up to the next `/`.
fn without_parameters(path: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(path.len());
    let mut in_parameter = false;
    for &byte in path {
        match byte {
            b'/' | b'\\' => {
                in_parameter = false;
                kept.push(b'/');
            }
            b';' => in_parameter = true,
            _ if in_parameter => {}
            _ => kept.push(byte),
        }
    }
    kept
}

/// ASCII letters in lower case, U+0130 as `i` and U+212A as `k`.
///
/// Both begin with a byte that is never inside another character, so this is right for bytes that
/// are no text too.
fn lower_case(mut text: &[u8]) -> Vec<u8> {
    let mut lower = Vec::with_capacity(text.len());
    while let [first, rest @ ..] = text {
        let (byte, after) = match text {
            [0xc4, 0xb0, after @ ..] => (b'i', after),
            [0xe2, 0x84, 0xaa, after @ ..] => (b'k', after),
            _ => (first.to_ascii_lowercase(), rest),
        };
        lower.push(byte);
        text = after;
    }
    lower
}
