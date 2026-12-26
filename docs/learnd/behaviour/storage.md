# Storage of the learning files

This text describes how the learning files are kept: paths, reading, writing, listing and expiry. [http.md](http.md) has the requests and answers. The files themselves are in `files.md`.

The behaviour is that of the Go service, tag `v1.1.38-4` of its [public repository](https://github.com/benerages/openappsec-smartsync-shared-files), files `fileSystemDB.go`, `sharedFilesHandler.go` and `models/files.go`. It was read from the source. `tools/learnd-oracle/services.py` has recorded a part of it with the released image: writing, listing, one life and a restart. One mark is used:

| Mark | Meaning |
|---|---|
| **Rust:** | what `oas-learnd` does differently on purpose. A name such as `late-put` is an entry in the list of differences |
| no mark | read in the source of the Go service |

`T` is a tenant and `A` an asset in all examples.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `FILESYSTEM_DB_ROOT` | `/db/` | the root directory. It is made absolute and created with mode 0755 if it is missing |
| `FILESYSTEM_DB_TTL` | `4h` | the life of a temporary file, called `ttl` below |

Below the root lies `.unfinished`, the directory for uploads in progress. It is created with mode 0750 when it is needed.

**Rust:** The start writes a small file there. If this fails, it ends with code 78 (`start-checks`). If only the disk is full, there is a warning and the service starts, so that files expire and make space.

## Paths

A path is a text of bytes with `/` between the names. It is relative to the root.

1. Leading `/` are removed.
2. The path is cleaned like `filepath.Clean` in Go: repeated `/` become one, `.` goes, `..` removes the name before it.
3. An empty path or `.` is the root itself.
4. A path that would leave the root is invalid. So is `.unfinished` and everything below it.
5. A `/` at the end is remembered. It says that a directory is meant.

| Path | Result |
|---|---|
| `T/A/remote/x` | `T/A/remote/x` |
| `/T/A/remote/y` | `T/A/remote/y` |
| `T//A/remote/z..data` | `T/A/remote/z..data` |
| `T/../T/f` | `T/f` |
| `..`, `../outside`, `/../outside`, `//../outside`, `T/../../outside` | invalid |
| `.unfinished/x` | invalid |

An invalid path has these results:

| Operation | Result |
|---|---|
| read | not found |
| write | error |
| list | error |

`[`, `]`, `*` and `\` are ordinary bytes of a name. Letters are not changed, and bytes that are not UTF-8 stay as they are.

**Rust:** A path of more than 4 KiB after decoding, or with more than 32 names, is an invalid path (`limits`).

## Reading

| State | Result |
|---|---|
| the file exists | its bytes, unchanged |
| the file or a directory above it does not exist | not found |
| the path is a directory | error |
| a name in the middle of the path is a file | error |
| a name is too long for the file system, or has a NUL byte | error |

A reader sees either the whole old file or the whole new one. A reader that has opened the old file gets it to its end.

Go reads the whole file into memory. **Rust:** the file is sent as a stream. Its length is taken from the opened file.

## Writing

1. The whole body is received. **Rust:** it goes to the unfinished file as a stream.
2. It is written to `.unfinished/<random name>`.
3. The mode is set to 0644.
4. A permanent file is synced to the disk. A temporary file is not.
5. The file is closed.
6. Under the lock, the missing directories of the target are created with mode 0750, and the file is renamed to the target.

If a step fails, the unfinished file is removed, the old file stays as it was, and the result is an error. A full disk is such a case: after it, the space is free again.

The body is not looked at. An empty body makes an empty file.

Writing to the root, to a path that ends in `/`, to a directory, or below a file is an error, and the files stay as they are. With a `/` at the end, all directories of the path are created before the error, also the last one. They stay until they are removed as empty directories, see [Expiry](#expiry).

The lock covers step 6 and the removal of files and directories. So a directory is not removed between its creation and the rename.

A body that ends early stores nothing.

## Permanent and temporary files

A file is permanent if its path contains one of these texts at any place:

- `/remote/`
- `/processed/`
- `/tuning`
- `attributes.data`

All others are temporary. The comparison is with the bytes, not with whole names.

| Path | Kind |
|---|---|
| `T/A/Indicators/Confidence/remote/confidence.data` | permanent |
| `T/A/Indicators/Confidence/processed/confidence.data` | permanent |
| `T/A/tuning/decisions.data` | permanent |
| `T/A/tuning2/x` | permanent, as `/tuning` is in it |
| `svc/0123/attributes.data` | permanent |
| `T/A/Indicators/Confidence/window_20000_3/agent-1/data.data` | temporary |
| `T/A/remote2/x` | temporary |

Two places ask this question with a slightly different text:

| When | Text |
|---|---|
| writing | the path as it was sent, before cleaning, without the part `/api/` |
| start of the service | `/` and the cleaned path below the root |

This matters in two cases. For a first name: `remote/x` is temporary when it is written, and permanent after a restart. And for a path that cleaning changes: `T/A/remote/../x` is permanent when it is written, and temporary after a restart. The paths of the agent begin with tenant and asset and have no `..`.

## Expiry

The age of a file is the time now minus its modification time.

| File | Life |
|---|---|
| permanent | no end |
| `/` and the cleaned path end in `/msrv/carry-on.data` | the larger of `ttl` and 28 hours |
| any other | `ttl` |

A temporary file is removed as soon as its age is at least its life. The rules in detail:

- Writing the file again starts the time again. The modification time is read again right before the removal.
- After the file, the empty directories above it are removed, from the inner one to the outer one. It stops at the first directory that is not empty.
- The root is never removed, nor are `.unfinished` and `lost+found` directly below it.
- A modification time in the future: the file waits for one full life from the moment it is seen. If its time is then the same and still in the future, it is removed. If it is no longer in the future, the ordinary rule for the age holds: with 4 h, a file dated 1 h ahead is removed after 5 h. If the time has changed and is in the future, the rule starts again. The modification time itself is not altered.

After a start:

1. All temporary files and all directories are noted, also the files left in `.unfinished`.
2. The service waits for one `ttl`. Nothing that was noted is removed before that.
3. Each noted file is then checked by the rules above. A file that is old enough goes at once. The others wait for the rest of their life.
4. Noted directories that are empty are removed, the inner ones first.

| Case, with `ttl` 4 h | Removed |
|---|---|
| written at 10:00 | 14:00 |
| written at 10:00, again at 13:00 | 17:00 |
| written at 10:00, service restarted at 11:00 | 15:00, one life after the start |
| written at 10:00, service restarted at 18:00 | 22:00 |
| `carry-on.data` written at 10:00 | 14:00 on the next day |
| `carry-on.data` written at 10:00, service restarted at 11:00 | 14:00 on the next day |

Go starts one routine for each file. **Rust:** there is one queue for all times.

A window of learning is two hours, so its files are there for the window and for the one after it. `carry-on.data` lives 28 hours because it is used for up to 24 hours, see `learning.md`.

## Listing

The argument is a prefix.

1. The part up to the last `/` is the directory. The rest is the beginning of a name, compared byte by byte. It has no wildcards.
2. The directory is cleaned as above.
3. All files in the directory whose first name begins with the rest are listed, and everything below directories whose name begins with it.

| Prefix | Finds `T/file` | Reason |
|---|---|---|
| empty, `.`, `./` | yes | the root |
| `T/` | yes | |
| `T//f`, `T/./f`, `./T/` | yes | the directory is cleaned |
| `T/../`, `T/..` | yes | the root |
| `T/x` | no | no such name |
| `./.unf` | nothing | `.unfinished` is never listed |
| `.unfinished`, `.unfinished/x` | error | the directory is an invalid path |

`T/A/remote` finds `T/A/remote/x` and also `T/A/remote2/x`.

Order: the entries of one directory are sorted by the bytes of their names. A directory is listed completely at its place. So `a/x` comes before `a.b`, because the names compared are `a` and `a.b`.

| Case | Result |
|---|---|
| only directories match | empty list |
| the directory does not exist, or is a file | empty list |
| a file or directory disappears while listing | it is left out |
| a directory below cannot be read | it is left out |
| the directory asked for cannot be read | error |
| the prefix leaves the root | error |

Links are not followed. An entry that is a link is listed with its own data.

Each entry has:

- `Key`: the cleaned path below the root, without a leading `/`.
- `LastModified`: the modification time as RFC 3339 with whole seconds, cut off, not rounded. Example: `2026-01-02T03:04:05Z`.

Go writes the time in the local zone. The image has no zone data, so it is always `Z` there, also with `TZ` set, for example to `Asia/Tokyo`. **Rust:** always UTC with `Z` (`utc-time`).

The agent compares `LastModified` as text, see [http.md](http.md#order-of-one-learning-window). So the format must stay the same for all answers of one installation.

**Rust:** A list ends with an error at more than 100,000 entries. So it does when one directory has more than 100,000 directories whose names match, and when the paths of all these files and directories have more than 64 MiB together. Data files, uploads and lists of a role in the same process use this storage directly, with the same rules.

## Storage over HTTP

The role `sync` or `tuning` can run without the role `storage`. It then uses the storage of another process over HTTP. The results are the same as with the local storage:

- `404` is "not found"; `200` is the file, also if it is empty.
- The path and the prefix are percent-encoded, so that `+`, `&`, `#`, `%`, `?`, a space and bytes that are not UTF-8 name the same file on both ways.
- `/` stays `/`.

[http.md](http.md#requests-of-the-learning-service) has the repetitions.

## Tests to carry over

The Go tests are in `fileSystemDB_test.go` and `storage_test.go`, 14 in all. They cover the paths above, the prefixes, the order, the replacement of a file, the future time, the removal of directories and the behaviour after a start. The script `service-test.sh` of the same repository runs the image with a life of 5 seconds. It also runs it with a file system of 256 KiB: an upload that does not fit is answered with 500, the old file stays, the list has one entry, and a smaller upload then succeeds.
