#![no_main]

//! Compares `never_learned` with a second version that follows the text in
//! docs/learnd/behaviour/learning.md step by step, and checks that a clean path stays as it is.

use libfuzzer_sys::fuzz_target;
use oas_learn_core::{clean_path, never_learned};

const FILES: &str = "/.env /.env.backup /.env.bak /.env.dev /.env.local /.env.old /.env.prod \
    /.env.production /.env.save /.env.staging /.git-credentials /.git/config /.git/index \
    /.aws/config /.aws/credentials /.docker/config.json /.kube/config /.htpasswd /.my.cnf /.netrc \
    /.npmrc /.pgpass /.pypirc /.vscode/sftp.json /.bash_history /.mysql_history /.zsh_history \
    /wp-config.php.bak /wp-config.php.old /wp-config.php.save /wp-config.php.swp \
    /wp-config.php.txt /wp-config.php~";
const FOLDERS: &str = "/.git/logs /.ssh /.svn /vendor/phpunit/phpunit/src/util/php/eval-stdin.php";

fn decode(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let digits = text.get(at + 1..at + 3).unwrap_or_default();
        if text[at] == b'%' && digits.len() == 2 && digits.iter().all(u8::is_ascii_hexdigit) {
            let digits = std::str::from_utf8(digits).unwrap();
            decoded.push(u8::from_str_radix(digits, 16).unwrap());
            at += 3;
        } else {
            decoded.push(text[at]);
            at += 1;
        }
    }
    decoded
}

/// The parts of a path that begins with `/`, after `.` and `..`.
fn parts(path: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    for part in path.split(|&byte| byte == b'/') {
        if part == b".." {
            parts.pop();
        } else if !part.is_empty() && part != b"." {
            parts.push(part);
        }
    }
    parts
}

fn simple(key: &str) -> bool {
    // 1. The part before the first `#`, and a path.
    let Some(at) = key.find('#') else {
        return false;
    };
    let (part, mut path) = (&key[..at], &key[at + 1..]);
    if (part != "url" && part != "body") || !path.starts_with('/') {
        return false;
    }
    // 2. One ending.
    if path.ends_with(".#base64") {
        path = &path[..path.len() - ".#base64".len()];
    }
    // 3. Decode twice.
    let path = decode(&decode(path.as_bytes()));
    // 4. Each `\` is a `/`.
    let path: Vec<u8> = path
        .iter()
        .map(|&byte| if byte == b'\\' { b'/' } else { byte })
        .collect();
    // 5. A `;` ends the text up to the next `/`.
    let path = path
        .split(|&byte| byte == b'/')
        .map(|part| part.split(|&byte| byte == b';').next().unwrap())
        .collect::<Vec<_>>()
        .join(&b'/');
    // 6. Clean the path.
    let mut clean = b"/".to_vec();
    clean.extend(parts(&path).join(&b'/'));
    // 7. Lower case. A byte that is no text becomes U+FFFD, which is in no path of the list.
    let lower: String = String::from_utf8_lossy(&clean)
        .chars()
        .map(|c| match c {
            '\u{130}' => 'i',
            '\u{212a}' => 'k',
            _ => c.to_ascii_lowercase(),
        })
        .collect();
    // 8. The list.
    FILES.split(' ').any(|file| lower == file)
        || FOLDERS
            .split(' ')
            .any(|folder| lower == folder || lower.starts_with(&format!("{folder}/")))
}

fuzz_target!(|key: &str| {
    // Most inputs should get behind the first step.
    for key in [key, &format!("url#/{key}")] {
        assert_eq!(never_learned(key), simple(key));
    }

    let clean = clean_path(key.as_bytes());
    assert_eq!(clean_path(&clean), clean);
    let rooted = format!("/{key}");
    let mut expected = b"/".to_vec();
    expected.extend(parts(rooted.as_bytes()).join(&b'/'));
    assert_eq!(clean_path(rooted.as_bytes()), expected);
});
