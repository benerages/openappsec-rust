//! The storage in a directory. Time is an argument of [`Expiry`], so these tests do not wait for it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use oas_learnd::storage::expiry::{Expiry, Now};
use oas_learnd::storage::local::Local;
use oas_learnd::storage::path::decode;
use oas_learnd::storage::{Entry, Storage, StoreError, StorePath};
use uuid::Uuid;

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3600);
const LIFE: Duration = Duration::from_secs(4 * 3600);
const DATA: &str = "T/A/Indicators/Confidence/window_1_1/agent/data.data";

/// A directory that goes with its test.
struct Temporary(PathBuf);

impl Temporary {
    fn new() -> Self {
        Self::below(&env::temp_dir())
    }

    fn below(place: &Path) -> Self {
        let path = place.join(format!("oas-learnd-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// The root of the storage. It does not exist yet.
    fn root(&self) -> PathBuf {
        self.0.join("db")
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A directory on the small file system, which only one test uses at a time.
fn small_disk() -> (MutexGuard<'static, ()>, Temporary) {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE.lock().unwrap();
    let disk = env::var_os("OAS_LEARND_SMALL_DISK")
        .expect("OAS_LEARND_SMALL_DISK has to name a directory on a file system of 256 KiB");
    (alone, Temporary::below(Path::new(&disk)))
}

fn path(text: impl AsRef<[u8]>) -> StorePath {
    let text = text.as_ref();
    StorePath::new(text).unwrap_or_else(|| panic!("invalid: {}", text.escape_ascii()))
}

fn put(storage: &Local, name: impl AsRef<[u8]>, content: &[u8]) -> Result<(), StoreError> {
    storage.put(&path(name), &mut |out| out.write_all(content))
}

fn get(storage: &Local, name: impl AsRef<[u8]>) -> Result<Vec<u8>, StoreError> {
    let mut content = Vec::new();
    let mut file = storage.open(&path(name))?;
    file.read_to_end(&mut content).unwrap();
    Ok(content)
}

fn list(storage: &Local, prefix: impl AsRef<[u8]>) -> Vec<String> {
    let prefix = prefix.as_ref();
    let entries = storage
        .list(prefix)
        .unwrap_or_else(|error| panic!("{}: {error}", prefix.escape_ascii()));
    names(entries)
}

fn names(entries: Vec<Entry>) -> Vec<String> {
    let name = |entry: Entry| String::from_utf8(entry.path).unwrap();
    entries.into_iter().map(name).collect()
}

fn is_io<T>(result: Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::Io(_)))
}

/// Writes a file without the storage.
fn write(path: &Path, modified: SystemTime) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"x").unwrap();
    set_time(path, modified);
}

fn set_time(path: &Path, modified: SystemTime) {
    let file = File::options().write(true).open(path).unwrap();
    file.set_modified(modified).unwrap();
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn later(now: Now, time: Duration) -> Now {
    Now {
        steady: now.steady + time,
        clock: now.clock + time,
    }
}

/// The storage without its thread, and a time after its start.
fn prepared(place: &Temporary, life: Duration) -> (Local, PathBuf) {
    (Local::prepare(&place.root(), life).unwrap(), place.root())
}

/// Checks that `file` is there one second before `end`, and gone at `end`.
fn goes_at(expiry: &Expiry, file: &Path, start: Now, end: Duration) {
    expiry.run(later(start, end - SECOND));
    assert!(exists(file), "{} goes too early", file.display());
    expiry.run(later(start, end));
    assert!(!exists(file), "{} stays", file.display());
}

// Paths

#[test]
fn names_are_cleaned_and_stay_below_the_root() {
    let place = Temporary::new();
    let (storage, _) = prepared(&place, LIFE);
    let outside = place.0.join("outside");
    fs::write(&outside, b"old").unwrap();

    for (text, clean) in [
        ("T/A/remote/x", "T/A/remote/x"),
        ("/T/A/remote/y", "T/A/remote/y"),
        ("T//A/remote/z..data", "T/A/remote/z..data"),
        ("T/../T/f", "T/f"),
        ("./T/./g", "T/g"),
        ("///T/h", "T/h"),
        (".unfinished/../T/i", "T/i"),
        (".unfinished2/x", ".unfinished2/x"),
        ("T/.unfinished/x", "T/.unfinished/x"),
        ("...", "..."),
    ] {
        assert_eq!(path(text).as_bytes(), clean.as_bytes(), "{text}");
        put(&storage, text, text.as_bytes()).unwrap();
        assert_eq!(get(&storage, text).unwrap(), text.as_bytes());
        assert_eq!(get(&storage, clean).unwrap(), text.as_bytes());
        assert_eq!(list(&storage, clean), [clean]);
    }

    let invalid = [
        "..",
        "../outside",
        "/../outside",
        "//../outside",
        "T/../../outside",
        "/a/../../x",
        "../db/T/f",
        ".unfinished",
        ".unfinished/",
        ".unfinished/x",
        "./.unfinished",
        "a/../.unfinished/x",
    ];
    for text in invalid {
        assert!(StorePath::new(text.as_bytes()).is_none(), "{text}");
        assert_eq!(
            storage.list(text.as_bytes()).unwrap_err(),
            StoreError::Io(ErrorKind::InvalidInput),
            "{text}"
        );
    }
    assert_eq!(fs::read(&outside).unwrap(), b"old");

    // the root is a path without a name
    for text in ["", ".", "/", "./", "T/..", "T/../"] {
        assert_eq!(path(text).as_bytes(), b"", "{text}");
        assert!(is_io(get(&storage, text)), "{text}");
        assert!(is_io(put(&storage, text, b"1")), "{text}");
    }

    // bytes stay as they are
    let bytes = b"T/\xff\xfe [*]\\+&#";
    put(&storage, bytes, b"1").unwrap();
    assert_eq!(get(&storage, bytes).unwrap(), b"1");
    assert_eq!(storage.list(b"T/\xff").unwrap()[0].path, bytes);

    // the limits: the length is that of the text, and names count after cleaning
    let long = |length: usize| [b"T/".repeat(8), vec![b'a'; length - 16]].concat();
    assert_eq!(path(long(4096)).as_bytes().len(), 4096);
    assert!(StorePath::new(&long(4097)).is_none());
    assert!(StorePath::new(&b"/".repeat(4097)).is_none());
    assert_eq!(path(b"/".repeat(4096)).as_bytes(), b"");
    let deep = |names| vec!["a"; names].join("/");
    assert_eq!(path(deep(32)).as_bytes(), deep(32).as_bytes());
    assert!(StorePath::new(deep(33).as_bytes()).is_none());
    assert_eq!(path("a/../".repeat(100) + "b").as_bytes(), b"b");
    // the system has a limit for the path with the root
    let many = vec!["a".repeat(127); 32].join("/");
    assert_eq!(many.len(), 4095);
    assert!(is_io(put(&storage, &many, b"1")));
    assert!(is_io(get(&storage, &many)));
    assert!(
        fs::read_dir(place.root().join(".unfinished"))
            .unwrap()
            .next()
            .is_none()
    );

    // two texts for one file
    assert_eq!(path("T//x"), path("T/x"));
    assert_eq!(path("T/x/").as_bytes(), path("T/x").as_bytes());
}

#[test]
fn one_decoding_gives_the_file_of_the_agent() {
    for (text, clean) in [
        ("a%2Fb", "a/b"),
        ("a%2fb", "a/b"),
        ("a%252Fb", "a%2Fb"),
        ("a+b", "a+b"),
        ("a&b", "a&b"),
        ("a#b", "a#b"),
        ("a b", "a b"),
        ("a%20b", "a b"),
        ("a%3Fb", "a?b"),
        ("a%25zz", "a%zz"),
        ("ä%C3%A4", "ää"),
        ("a%2F..%2Fb", "b"),
        (
            "T/example.com/a%2Fb/Indicators/Confidence/remote/confidence.data",
            "T/example.com/a/b/Indicators/Confidence/remote/confidence.data",
        ),
    ] {
        let found = StorePath::from_agent(text).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(found.as_bytes(), clean.as_bytes(), "{text}");
    }
    for text in [
        "a?b",
        "a%zz",
        "a%",
        "a%2",
        "a%+1",
        "a%0Ab",
        "a\nb",
        "a%00b",
        "a%7Fb",
        "a\u{7f}b",
        "%2E%2E/x",
        "%2Eunfinished/x",
    ] {
        assert!(StorePath::from_agent(text).is_none(), "{text:?}");
    }
    // the limit is for the decoded path
    assert!(StorePath::from_agent(&"%61".repeat(4096)).is_some());
    assert!(StorePath::from_agent(&"%61".repeat(4097)).is_none());
    // the kind is that of the decoded text
    assert!(
        !StorePath::from_agent("T/A%2Fremote%2Fx")
            .unwrap()
            .is_temporary()
    );

    assert_eq!(decode(b"a%2Fb+%00%ff").unwrap(), b"a/b+\0\xff");
    assert_eq!(decode(b"").unwrap(), b"");
    assert_eq!(decode(b"%"), None);
    assert_eq!(decode(b"%g0"), None);
    assert_eq!(decode(b"%0"), None);
}

// Lists

#[test]
fn the_order_is_the_order_of_go() {
    let place = Temporary::new();
    let (storage, _) = prepared(&place, LIFE);
    for name in ["ä", "a.b", "a/x", "a/b/c", "B", "a-b/x"] {
        put(&storage, format!("T/{name}"), b"1").unwrap();
    }
    let sorted = ["T/B", "T/a/b/c", "T/a/x", "T/a-b/x", "T/a.b", "T/ä"];
    assert_eq!(list(&storage, "T/"), sorted);
    assert_eq!(list(&storage, ""), sorted);
    assert_eq!(list(&storage, "T/a"), sorted[1..5]);
}

#[test]
fn a_prefix_is_literal_and_ends_in_a_name() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    write(&root.join(".unfinished/1"), SystemTime::now());
    put(&storage, "T/file", b"1").unwrap();
    for prefix in [
        "", ".", "./", "T/", "T//f", "T/./f", "./T/", "T/../", "T/..", "T", "/T/", "/",
    ] {
        assert_eq!(list(&storage, prefix), ["T/file"], "{prefix}");
    }
    for prefix in [
        "T/x", "./.unf", ".unf", "t", "T/file/", "T/filex", "T/*", "T/f*", "T/[f]ile",
    ] {
        assert!(list(&storage, prefix).is_empty(), "{prefix}");
    }
    for prefix in [".unfinished", ".unfinished/x"] {
        assert!(is_io(storage.list(prefix.as_bytes())), "{prefix}");
    }

    put(&storage, "T/A/remote/x", b"1").unwrap();
    put(&storage, "T/A/remote2/x", b"1").unwrap();
    assert_eq!(
        list(&storage, "T/A/remote"),
        ["T/A/remote/x", "T/A/remote2/x"]
    );
    assert_eq!(list(&storage, "T/A/remote/"), ["T/A/remote/x"]);

    for name in ["U/[::1]/x", "U/a\\b/x", "U/*/x", "U/c/x"] {
        put(&storage, name, b"1").unwrap();
        assert_eq!(list(&storage, &name[..name.len() - 1]), [name]);
        assert_eq!(list(&storage, &name[..name.len() - 2]), [name]);
    }
}

#[test]
fn a_missing_directory_is_an_empty_list() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, "T/file", b"1").unwrap();
    fs::create_dir_all(root.join("T/only/directories")).unwrap();
    for prefix in [
        "none/",
        "none/x",
        "T/none/none/",
        "T/file/",
        "T/file/x",
        "T/file/x/y",
        "T/only",
        "T/only/",
    ] {
        assert!(list(&storage, prefix).is_empty(), "{prefix}");
    }
}

#[test]
fn links_are_listed_and_not_followed() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let old = SystemTime::UNIX_EPOCH + HOUR;
    write(&root.join("T/a/x"), old);
    symlink("a", root.join("T/b")).unwrap();
    symlink("nowhere", root.join("T/c")).unwrap();
    let entries = storage.list(b"T/").unwrap();
    assert_eq!(entries[0].modified, old);
    assert!(entries[1].modified > old);
    assert_eq!(names(entries), ["T/a/x", "T/b", "T/c"]);
}

#[test]
fn a_list_over_its_limit_is_an_error() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let directory = root.join("T/many");
    fs::create_dir_all(&directory).unwrap();
    for number in 0..100_000 {
        File::create(directory.join(number.to_string())).unwrap();
    }
    let start = Instant::now();
    assert_eq!(storage.list(b"T/").unwrap().len(), 100_000);
    println!("a list of 100,000 files: {:?}", start.elapsed());
    let start = Instant::now();
    assert_eq!(list(&storage, "T/many/99999"), ["T/many/99999"]);
    println!("one of 100,000 names: {:?}", start.elapsed());

    put(&storage, "T/one-more", b"1").unwrap();
    assert_eq!(storage.list(b"T/").unwrap_err(), StoreError::Limit);
    assert_eq!(storage.list(b"").unwrap_err(), StoreError::Limit);
    // only names with the prefix count
    assert_eq!(storage.list(b"T/many/").unwrap().len(), 100_000);
    File::create(directory.join("x")).unwrap();
    assert_eq!(storage.list(b"T/many/").unwrap_err(), StoreError::Limit);
    assert_eq!(list(&storage, "T/many/x"), ["T/many/x"]);
}

#[test]
fn a_list_has_at_most_64_mib_of_paths() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let directory = vec!["d".repeat(250); 14].join("/");
    fs::create_dir_all(root.join(&directory)).unwrap();
    let create = |number: usize| {
        let name = format!("{directory}/{number:0>250}");
        File::create(root.join(&name)).unwrap();
        name.len()
    };
    let most = (64 << 20) / create(0);
    for number in 1..most {
        create(number);
    }
    let prefix = format!("{directory}/");
    assert_eq!(storage.list(prefix.as_bytes()).unwrap().len(), most);
    // the paths of the directories count too
    assert_eq!(storage.list(b"").unwrap_err(), StoreError::Limit);
    create(most);
    let over = storage.list(prefix.as_bytes()).unwrap_err();
    assert_eq!(over, StoreError::Limit);
    // only names with the prefix count
    assert_eq!(list(&storage, format!("{directory}/{:0>250}", 7)).len(), 1);
}

#[test]
fn an_unreadable_directory_is_no_empty_list() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, "T/A/w/data", b"1").unwrap();
    let directory = root.join("T/A/w");
    let mode = |mode| fs::set_permissions(&directory, Permissions::from_mode(mode)).unwrap();
    mode(0);
    if fs::read_dir(&directory).is_ok() {
        println!("not tested: this user can read every directory");
        return;
    }
    assert!(is_io(storage.list(b"T/A/w/")));
    assert!(is_io(storage.list(b"T/A/w")));
    assert!(list(&storage, "T/A/").is_empty());
    assert!(list(&storage, "").is_empty());
    mode(0o444);
    assert!(is_io(storage.list(b"T/A/w/")));
    mode(0o755);
    assert_eq!(list(&storage, ""), ["T/A/w/data"]);
}

// Reading and writing

#[test]
fn the_steps_recorded_from_go() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, "T/A/x", b"1").unwrap();
    put(&storage, "api", b"2").unwrap();
    assert_eq!(get(&storage, "T/A/x").unwrap(), b"1");
    assert_eq!(get(&storage, "T/A/y").unwrap_err(), StoreError::NotFound);
    assert_eq!(get(&storage, "U/A/y").unwrap_err(), StoreError::NotFound);
    assert_eq!(get(&storage, "T/A/y/").unwrap_err(), StoreError::NotFound);
    for name in ["", "T/A/x/y", "T/A", "T/A/x/", "T/A/"] {
        assert!(is_io(put(&storage, name, b"3")), "{name}");
    }
    assert!(!exists(&root.join("T/B")));
    // the directories are there before the error
    assert!(is_io(put(&storage, "T/B/c/", b"3")));
    assert!(root.join("T/B/c").is_dir());
    for name in ["T/A", "T/A/", "T/A/x/y", "T/A/x/"] {
        assert!(is_io(get(&storage, name)), "{name}");
        assert!(is_io(storage.file(&path(name))), "{name}");
    }
    assert_eq!(list(&storage, ""), ["T/A/x", "api"]);
    assert_eq!(get(&storage, "T/A/x").unwrap(), b"1");

    let (mut file, length) = storage.file(&path("T/A/x")).unwrap();
    put(&storage, "T/A/x", b"").unwrap();
    let mut old = Vec::new();
    file.read_to_end(&mut old).unwrap();
    assert_eq!((old.as_slice(), length), (b"1".as_slice(), 1));
    assert_eq!(get(&storage, "T/A/x").unwrap(), b"");
    assert_eq!(storage.file(&path("T/A/x")).unwrap().1, 0);

    let mode = |name: &str| fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("T/A/x"), 0o644);
    assert_eq!(mode("T/A") & !0o750, 0);
    assert_eq!(mode(".unfinished") & !0o750, 0);

    // the directory for uploads comes back
    fs::remove_dir(root.join(".unfinished")).unwrap();
    put(&storage, "T/A/z", b"1").unwrap();
    assert_eq!(get(&storage, "T/A/z").unwrap(), b"1");
}

#[test]
fn readers_see_the_old_or_the_new_file() {
    let place = Temporary::new();
    let (storage, _) = prepared(&place, LIFE);
    let contents = [vec![b'a'; 100_000], vec![b'b'; 30_000]];
    put(&storage, DATA, &contents[0]).unwrap();
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let last = done.load(Ordering::Relaxed);
                    let (mut file, length) = storage.file(&path(DATA)).unwrap();
                    let mut content = Vec::new();
                    file.read_to_end(&mut content).unwrap();
                    assert_eq!(content.len() as u64, length);
                    assert!(contents.contains(&content), "a mixed file");
                    if last {
                        break;
                    }
                }
            });
        }
        let mut result = Ok(());
        for number in 1..=1000 {
            result = result.and(put(&storage, DATA, &contents[number % 2]));
        }
        done.store(true, Ordering::Relaxed);
        result.unwrap();
    });
}

#[test]
fn an_upload_that_ends_early_changes_nothing() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, "T/A/x", b"old").unwrap();
    for (name, kind) in [
        ("T/A/x", ErrorKind::UnexpectedEof),
        ("T/B/y", ErrorKind::NotFound),
    ] {
        for half in [b"half".to_vec(), vec![b'x'; 1 << 20]] {
            let result = storage.put(&path(name), &mut |out| {
                out.write_all(&half)?;
                Err(io::Error::from(kind))
            });
            assert_eq!(result.unwrap_err(), StoreError::Io(kind));
        }
    }
    assert_eq!(get(&storage, "T/A/x").unwrap(), b"old");
    assert_eq!(list(&storage, ""), ["T/A/x"]);
    assert!(!exists(&root.join("T/B")));
    assert!(
        fs::read_dir(root.join(".unfinished"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn an_upload_does_not_hold_up_the_others() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, "T/old", b"1").unwrap();
    let result = storage.put(&path("T/slow"), &mut |out| {
        out.write_all(b"2")?;
        // this ends only if the lock is free while a body arrives
        put(&storage, "T/fast", b"3").unwrap();
        storage.expiry().run(later(Now::read(), LIFE));
        assert!(!exists(&root.join("T")));
        out.write_all(b"2")
    });
    result.unwrap();
    assert_eq!(list(&storage, ""), ["T/slow"]);
    assert_eq!(get(&storage, "T/slow").unwrap(), b"22");
}

/// `.github/scripts/learnd/10-storage.sh` gives a small file system.
#[test]
#[ignore = "needs a file system of 256 KiB in OAS_LEARND_SMALL_DISK"]
fn a_full_disk_keeps_the_old_file() {
    let (_alone, place) = small_disk();
    let (storage, root) = prepared(&place, LIFE);
    let old = vec![b'a'; 100 << 10];
    put(&storage, "T/A/x", &old).unwrap();
    let result = put(&storage, "T/A/x", &vec![b'b'; 400 << 10]);
    assert_eq!(result.unwrap_err(), StoreError::Io(ErrorKind::StorageFull));
    assert_eq!(get(&storage, "T/A/x").unwrap(), old);
    assert!(
        fs::read_dir(root.join(".unfinished"))
            .unwrap()
            .next()
            .is_none()
    );
    assert_eq!(list(&storage, ""), ["T/A/x"]);
    let new = vec![b'c'; 120 << 10];
    put(&storage, "T/A/x", &new).unwrap();
    assert_eq!(get(&storage, "T/A/x").unwrap(), new);
}

#[test]
#[ignore = "needs a file system of 256 KiB in OAS_LEARND_SMALL_DISK"]
fn a_start_with_a_full_disk_goes_on() {
    let (_alone, place) = small_disk();
    let (storage, root) = prepared(&place, LIFE);
    put(&storage, DATA, &vec![b'a'; 100 << 10]).unwrap();
    drop(storage);
    let full = fs::write(root.join("T/remote"), vec![b'b'; 400 << 10]);
    assert_eq!(full.unwrap_err().kind(), ErrorKind::StorageFull);

    let (storage, _) = prepared(&place, LIFE);
    let result = put(&storage, "T/A/x", &[b'c'; 10 << 10]);
    assert_eq!(result.unwrap_err(), StoreError::Io(ErrorKind::StorageFull));
    let mut unfinished = fs::read_dir(root.join(".unfinished")).unwrap();
    assert!(unfinished.next().is_none());

    // one life later there is space again
    let now = Now::read();
    storage.expiry().walk(now);
    storage.expiry().run(later(now, LIFE));
    assert!(!exists(&root.join(DATA)));
    put(&storage, "T/A/x", &[b'c'; 10 << 10]).unwrap();
}

#[test]
fn a_start_needs_the_right_to_write() {
    let place = Temporary::new();
    let root = place.root();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, Permissions::from_mode(0o555)).unwrap();
    if fs::write(root.join("x"), b"1").is_ok() {
        println!("not tested: this user can write in every directory");
        return;
    }
    let error = Local::prepare(&root, LIFE).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn a_name_with_nul_or_300_bytes_is_an_error() {
    let place = Temporary::new();
    let (storage, _) = prepared(&place, LIFE);
    put(&storage, "T/x", b"1").unwrap();
    for name in ["T/a\0b".to_owned(), format!("T/{}", "a".repeat(300))] {
        assert!(is_io(get(&storage, &name)));
        assert!(is_io(storage.file(&path(&name))));
        assert!(is_io(put(&storage, &name, b"1")));
        assert!(is_io(put(&storage, format!("{name}/x"), b"1")));
        assert!(is_io(storage.list(format!("{name}/").as_bytes())));
        // the beginning of a name can be anything
        assert!(list(&storage, &name).is_empty());
    }
    assert_eq!(list(&storage, ""), ["T/x"]);
}

// Expiry

#[test]
fn what_expires_is_decided_by_parts_of_the_path() {
    let kinds = [
        ("T/A/Indicators/Confidence/remote/confidence.data", false),
        ("T/A/Indicators/Confidence/processed/confidence.data", false),
        ("T/A/tuning/decisions.data", false),
        ("T/A/tuning2/x", false),
        ("svc/0123/attributes.data", false),
        (
            "T/A/Indicators/Confidence/window_20000_3/agent-1/data.data",
            true,
        ),
        ("T/A/remote2/x", true),
        ("T/A/myremote/x", true),
    ];
    // name, temporary when it is written, temporary after a start
    let mut cases: Vec<_> = kinds
        .iter()
        .map(|(name, kind)| (*name, *kind, *kind))
        .collect();
    cases.push(("remote/x", true, false));
    cases.push(("T/A/remote/../x", false, true));
    cases.push(("/remote/y", false, false));
    for (name, written, _) in &cases {
        assert_eq!(path(name).is_temporary(), *written, "{name}");
    }

    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let full = |name: &str| root.join(std::ffi::OsStr::from_bytes(path(name).as_bytes()));
    for (name, _, _) in &cases {
        put(&storage, name, b"1").unwrap();
    }
    storage.expiry().run(later(Now::read(), LIFE));
    for (name, written, _) in &cases {
        assert_eq!(!exists(&full(name)), *written, "{name}");
    }

    for (name, _, _) in &cases {
        put(&storage, name, b"1").unwrap();
    }
    drop(storage);
    let (storage, _) = prepared(&place, LIFE);
    let start = Now::read();
    storage.expiry().walk(start);
    storage.expiry().run(later(start, LIFE));
    for (name, _, after_start) in &cases {
        assert_eq!(!exists(&full(name)), *after_start, "{name} after a start");
    }
}

#[test]
fn waiting_data_lives_28_hours() {
    let carry_on = "T/A/window_1_2/msrv/carry-on.data";
    for (life, name, end) in [
        (LIFE, carry_on, 28),
        (30 * HOUR, carry_on, 30),
        // a path is compared as `/` and its names
        (LIFE, "msrv/carry-on.data", 28),
        (LIFE, "T/A/window_1_2/carry-on.data", 4),
        (LIFE, "T/A/window_1_2/xmsrv/carry-on.data", 4),
        (LIFE, "T/A/window_1_2/msrv/carry-on.data2", 4),
    ] {
        let place = Temporary::new();
        let (storage, root) = prepared(&place, life);
        put(&storage, name, b"1").unwrap();
        let start = Now::read();
        set_time(&root.join(name), start.clock);
        goes_at(storage.expiry(), &root.join(name), start, end * HOUR);
    }
}

#[test]
fn writing_again_starts_the_time_again() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let file = root.join(DATA);
    put(&storage, DATA, b"1").unwrap();
    let start = Now::read();
    put(&storage, DATA, b"2").unwrap();
    set_time(&file, start.clock + 3 * HOUR);
    let next = storage.expiry().run(later(start, LIFE + SECOND)).unwrap();
    assert_eq!(next, start.steady + 7 * HOUR);
    goes_at(storage.expiry(), &file, start, 7 * HOUR);
    assert_eq!(storage.expiry().run(later(start, 7 * HOUR)), None);
}

#[test]
fn a_file_from_the_future_waits_one_life() {
    // ahead of the first check, and when the file goes after it
    for (ahead, end) in [(1, 5), (10, 4), (4, 8)] {
        let place = Temporary::new();
        let (storage, root) = prepared(&place, LIFE);
        let file = root.join(DATA);
        put(&storage, DATA, b"1").unwrap();
        let seen = later(Now::read(), LIFE);
        let modified = seen.clock + ahead * HOUR;
        set_time(&file, modified);
        storage.expiry().run(seen);
        assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), modified);
        goes_at(storage.expiry(), &file, seen, end * HOUR);
    }

    // another time in the future begins again
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let file = root.join(DATA);
    put(&storage, DATA, b"1").unwrap();
    let seen = later(Now::read(), LIFE);
    set_time(&file, seen.clock + 1000 * HOUR);
    storage.expiry().run(seen);
    set_time(&file, seen.clock + 2000 * HOUR);
    storage.expiry().run(later(seen, LIFE));
    goes_at(storage.expiry(), &file, seen, 2 * LIFE);
}

#[test]
fn old_files_wait_one_life_after_a_start() {
    let carry_on = "T/A/window_1_2/msrv/carry-on.data";
    let kept = "T/A/Indicators/Confidence/remote/confidence.data";
    // the hour of the start after the file was written, and the hour when it goes
    for (name, start, end) in [
        (DATA, 1, 5),
        (DATA, 8, 12),
        (".unfinished/left", 1, 5),
        (".unfinished/left", 8, 12),
        (carry_on, 1, 28),
        (carry_on, 26, 30),
    ] {
        let place = Temporary::new();
        let now = Now::read();
        let written = now.clock - start * HOUR;
        write(&place.root().join(name), written);
        write(&place.root().join(kept), written);
        let (storage, root) = prepared(&place, LIFE);
        storage.expiry().walk(now);
        assert_eq!(storage.expiry().len(), 1);
        goes_at(
            storage.expiry(),
            &root.join(name),
            now,
            (end - start) * HOUR,
        );
        assert!(exists(&root.join(kept)));
    }

    // a file that is written during the walk has its own time
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let start = Now::read();
    put(&storage, DATA, b"1").unwrap();
    set_time(&root.join(DATA), start.clock + HOUR);
    storage.expiry().walk(start);
    assert_eq!(storage.expiry().len(), 1);
    goes_at(storage.expiry(), &root.join(DATA), start, 5 * HOUR);
}

#[test]
fn empty_directories_go_but_not_the_root() {
    let place = Temporary::new();
    let (storage, root) = prepared(&place, LIFE);
    let there = |name: &str| root.join(name).is_dir();
    // with the last file
    put(&storage, "T/A/tuning/decisions.data", b"1").unwrap();
    put(&storage, DATA, b"1").unwrap();
    put(&storage, "U/x/y", b"1").unwrap();
    put(&storage, "lost+found/x", b"1").unwrap();
    put(&storage, "T/lost+found/x", b"1").unwrap();
    storage.expiry().run(later(Now::read(), LIFE));
    assert_eq!(list(&storage, ""), ["T/A/tuning/decisions.data"]);
    assert!(!there("T/A/Indicators") && !there("U") && !there("T/lost+found"));
    assert!(there("T/A/tuning") && there("lost+found") && there(".unfinished"));

    // those from before a start
    for name in [
        "V/empty/empty",
        "T/lost+found",
        "T/.unfinished",
        "lost+found/x",
    ] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    let start = Now::read();
    storage.expiry().walk(start);
    storage.expiry().run(later(start, LIFE - SECOND));
    assert!(there("V/empty/empty"));
    assert_eq!(storage.expiry().run(later(start, LIFE)), None);
    assert!(!there("V") && !there("T/lost+found") && !there("T/.unfinished"));
    assert!(there("T/A/tuning") && there("lost+found") && there(".unfinished"));
    assert!(!there("lost+found/x"));

    // one that nobody can read
    let closed = root.join("T/closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, Permissions::from_mode(0o000)).unwrap();
    let start = Now::read();
    storage.expiry().walk(start);
    storage.expiry().run(later(start, LIFE));
    assert!(!there("T/closed"));

    // nothing is left but the root
    fs::remove_dir_all(root.join("T")).unwrap();
    put(&storage, "x", b"1").unwrap();
    storage.expiry().run(later(Now::read(), LIFE));
    assert!(!exists(&root.join("x")) && there(""));
}

#[test]
fn ten_thousand_files_need_one_timer() {
    let place = Temporary::new();
    let root = place.root();
    fs::create_dir(&root).unwrap();
    let expiry = Expiry::new(root.clone(), LIFE);
    let now = Now::read();
    for number in 0..10_000 {
        let name = format!("{number}");
        let create = || File::create(root.join(&name)).map(drop);
        expiry.place(&path(&name), now.steady, create).unwrap();
        set_time(&root.join(&name), now.clock);
    }
    assert_eq!(expiry.len(), 10_000);
    let mut next = Some(now.steady + LIFE);
    let mut times = 0;
    while let Some(at) = next {
        next = expiry.run(later(now, at - now.steady));
        times += 1;
    }
    assert_eq!((times, expiry.len()), (1, 0));
    assert!(fs::read_dir(&root).unwrap().next().is_none());

    // with the thread, and one path
    let storage = Local::new(&root, LIFE).unwrap();
    // the walk after a start also notes an upload that is not finished
    while storage.expiry().wakes() == 0 {
        thread::yield_now();
    }
    for _ in 0..10_000 {
        put(&storage, "T/x", b"1").unwrap();
    }
    assert_eq!(storage.expiry().len(), 1);
    // one is for the start and one for the first file; the system can add some of its own
    let wakes = storage.expiry().wakes();
    assert!(wakes < 100, "{wakes}");
}

#[test]
fn the_thread_removes_files_by_itself() {
    // the name of the root says nothing about its files
    let place = Temporary::new();
    let root = place.0.join("remote/tuning/db");
    let kept = "T/A/Indicators/Confidence/remote/confidence.data";
    write(&root.join(DATA), SystemTime::now());
    write(&root.join(kept), SystemTime::now());
    let storage = Local::new(&root, Duration::from_millis(50)).unwrap();
    // without this, the thread could already have removed the first file
    put(&storage, "U/x", b"1").unwrap();
    // it takes as long as it takes; only a thread that does nothing never ends here
    let end = Instant::now() + Duration::from_secs(120);
    while exists(&root.join(DATA)) || exists(&root.join("U")) {
        assert!(Instant::now() < end, "a temporary file stays");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(list(&storage, ""), [kept]);

    // now the queue is empty, and an upload wakes the thread
    while !storage.expiry().is_empty() {
        assert!(Instant::now() < end, "the queue is not empty");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(100));
    put(&storage, "V/x", b"1").unwrap();
    while exists(&root.join("V")) {
        assert!(Instant::now() < end, "a later file stays");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_root_can_be_written_in_any_way() {
    let place = Temporary::new();
    for (written, clean) in [
        ("./one/db", "one/db"),
        ("two//db/", "two/db"),
        ("three/../four", "four"),
    ] {
        let storage = Local::prepare(&place.0.join(written), LIFE).unwrap();
        put(&storage, DATA, b"1").unwrap();
        assert!(exists(&place.0.join(clean).join(DATA)), "{written}");
        assert_eq!(list(&storage, "T/"), [DATA]);
    }
    let found: BTreeSet<_> = fs::read_dir(&place.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(found, ["four", "one", "two"].map(str::to_owned).into());

    // no directory can be there
    fs::write(place.0.join("file"), b"1").unwrap();
    assert!(Local::new(&place.0.join("file"), LIFE).is_err());
    assert!(Local::new(&place.0.join("file/db"), LIFE).is_err());
    // and no file can be written
    fs::create_dir(place.0.join("five")).unwrap();
    fs::write(place.0.join("five/.unfinished"), b"1").unwrap();
    assert!(Local::new(&place.0.join("five"), LIFE).is_err());
}
