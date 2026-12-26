#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oas_learn_core::never_learned;
use serde_json::Value;

const FILES: [&str; 33] = [
    "/.env",
    "/.env.backup",
    "/.env.bak",
    "/.env.dev",
    "/.env.local",
    "/.env.old",
    "/.env.prod",
    "/.env.production",
    "/.env.save",
    "/.env.staging",
    "/.git-credentials",
    "/.git/config",
    "/.git/index",
    "/.aws/config",
    "/.aws/credentials",
    "/.docker/config.json",
    "/.kube/config",
    "/.htpasswd",
    "/.my.cnf",
    "/.netrc",
    "/.npmrc",
    "/.pgpass",
    "/.pypirc",
    "/.vscode/sftp.json",
    "/.bash_history",
    "/.mysql_history",
    "/.zsh_history",
    "/wp-config.php.bak",
    "/wp-config.php.old",
    "/wp-config.php.save",
    "/wp-config.php.swp",
    "/wp-config.php.txt",
    "/wp-config.php~",
];

const FOLDERS: [&str; 4] = [
    "/.git/logs",
    "/.ssh",
    "/.svn",
    "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
];

/// The lines of a file with recorded steps or answers.
fn lines(name: &str) -> Vec<Value> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/learnd-oracle/texts"
    );
    std::fs::read_to_string(format!("{folder}/{name}"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn every_path_of_the_list_is_found() {
    for part in ["url", "body"] {
        for path in FILES.iter().chain(&FOLDERS) {
            assert!(never_learned(&format!("{part}#{path}")), "{part}#{path}");
        }
        for folder in FOLDERS {
            let below = format!("{part}#{folder}/x");
            assert!(never_learned(&below), "{below}");
        }
        for file in FILES {
            let below = format!("{part}#{file}/x");
            assert!(!never_learned(&below), "{below}");
        }
    }
}

#[test]
fn other_ways_to_write_a_path_are_found() {
    for key in [
        "url#//.env",
        "url#/%2eenv",
        "url#/.%65nv",
        "url#/%252eenv",
        "url#/%25%32%65env",
        "url#/%%32%65env",
        "url#/.ENV",
        "url#/.G\u{130}T/config",
        "url#/.g%C4%b0t/config",
        "url#/.\u{212a}ube/config",
        "url#/a/../.git/config",
        "url#/.git\\config",
        "url#/.git%5cconfig",
        "url#/..;/.env",
        "url#/.env;a=1",
        "url#/.env;x=1",
        "url#/.env%3bx=1",
        "url#/.git;x=1/config",
        "url#/.git;x=1\\config",
        "url#/.env;\n%ff",
        "url#/%2essh/100%",
        "url#/.ssh/id_rsa",
        "url#/.ssh/%ff",
        "url#/.svn",
        "url#/.git/logs/HEAD",
        "url#/.env/",
    ] {
        assert!(never_learned(key), "{key}");
    }
}

#[test]
fn similar_paths_are_not_found() {
    for key in [
        "",
        "#",
        "#/.env",
        "url",
        "url#",
        "url/.env",
        "url#.env",
        "url#%2f.env",
        "url##/.env",
        "url_param#/.env",
        "header#/.env",
        "URL#/.env",
        "url#/%zz",
        "url#/%25252eenv",
        "url#/.environment",
        "url#/.env.example",
        "url#/.env.html",
        "url#/.env%ff",
        "url#/.git/HEAD",
        "url#/.git/info/refs",
        "url#/user/project.git/config",
        "url#/.sshkeys",
        "url#/.\u{17f}sh",
        "url#/.g\u{131}t/config",
        "url#/.ssh/../login",
        "url#/login;/.env/x",
        "url#/.env;x\\y",
        "url#/x/.env",
        "url#/",
        "url#/wp-config.php",
        "url#/wp-login.php",
    ] {
        assert!(!never_learned(key), "{key}");
    }
}

#[test]
fn only_one_ending_is_removed() {
    assert!(never_learned("body#/.env.#base64"));
    assert!(!never_learned("body#/.env.#base64.#base64"));
    // The ending is removed before anything is decoded.
    assert!(!never_learned("body#/.env.%23base64"));
}

#[test]
fn the_recorded_answers_are_equal() {
    let steps = lines("06-never.steps.jsonl");
    let answers = lines("06-never.answers.jsonl");
    assert_eq!(steps.len(), answers.len());
    let mut keys = 0;
    for (step, answer) in steps.iter().zip(&answers) {
        assert_eq!(
            (&step["id"], &step["step"]),
            (&answer["id"], &answer["step"])
        );
        let list = step["never"].as_array().unwrap();
        let expected = answer["answers"][0]["value"].as_array().unwrap();
        assert_eq!(list.len(), expected.len());
        for (key, expected) in list.iter().zip(expected) {
            let key = key.as_str().unwrap();
            assert_eq!(never_learned(key), expected.as_bool().unwrap(), "{key}");
            keys += 1;
        }
    }
    assert_eq!(keys, 79);
}
