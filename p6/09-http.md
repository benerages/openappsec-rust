Task 9: HTTP. The frame for requests and answers, and the client. Branch p6/09-http. Tasks 8, 10, 13 and 14 are merged. Start when phase-6 has crates/oas-learnd-eval/tests/golden/README.md; if it is missing, say so and stop.

Files: crates/oas-learnd/src/http/{mod,read,write,client}.rs; new crates/oas-learnd/tests/http.rs; additions to crates/oas-learnd/tests/process.rs (nobody else has it now); fuzz-learnd/fuzz_targets/{request,response}.rs, with a dictionary if it helps; docs/learnd/behaviour/http.md, only "Frame" and only if a golden file shows something else.
Tasks 6 and 7 run at the same time, in crates/oas-learn-core.

Texts: docs/learnd/behaviour/http.md, all but "Environment"; differences.md, the entries whose `Where:` is `frame`, and late-put and one-process.

## Interfaces

In http/mod.rs, as they are now. Keep them: main.rs and three roles are written against them.
- `serve(listeners, roles, limits, stop)`, `HttpLimits` with `DEFAULT`, `Request`, `Method`, `Headers`, `Reply`, `ReplyBody`, `ContentType`, `Route { name, limit, time }`.
- `Role::{route, rest, answer, late}`.
- `HttpLimits` comes from the settings, where config.rs has checked it: at most 65,536 connections and 1024 headers. So a semaphore for the connections and one list of headers for each connection are fine.
- The calling side is in start.rs: `prepare` opens the ports, `serve` runs until `stop` and then waits for the jobs. `health.rs`, `settings.rs` and the three stubs are the roles. The first ones compare `Request::target` with whole paths.

New, in client.rs. It blocks and is used on threads for work by `storage::remote` (task 11):

```rust
pub struct Client { /* private */ }
impl Client {
    /// `base` is `http://host[:port][/path]`. `time` is for one attempt, with the body.
    pub fn new(base: &str, time: Duration, attempts: Attempts) -> io::Result<Self>;     // storage::remote::Attempts
    /// `target` follows the path of the base and is encoded already.
    pub fn get(&self, target: &[u8], headers: &[(&str, &str)]) -> Result<Answer, ClientError>;
    pub fn get_once(&self, target: &[u8], headers: &[(&str, &str)]) -> Result<Answer, ClientError>;   // for lists
    pub fn put(&self, target: &[u8], headers: &[(&str, &str)],
               write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> Result<u16, ClientError>;
}
pub struct Answer { pub status: u16, pub body: Box<dyn BufRead + Send> }
pub enum ClientError { Connect(io::ErrorKind), Timeout, Broken, Body(io::ErrorKind) }   // Body: the error of `write`
```

If this form does not work, change it and say so; only task 11 uses it.

## The server

- A head ends with an empty line. Lines end with CRLF or LF. Look for the end of the head only from where the last search stopped, and give the whole head to `httparse` once, so that the work is linear however the head arrives. Check with the source of the locked version of httparse what it accepts, and compare with the table "Frame".
- The target stays as its bytes came. For a target with `http://host`, `Request::target` is what follows the host, and `/` if nothing follows. Say this in the docs of the field. A control character or a broken percent escape in the path, or a space, is 400. The part after `?` is not checked for escapes.
- The body is announced by `Content-Length` or `chunked`, never by both, never twice. A line of `chunked` ends with CRLF; with its extension it has at most 256 bytes, and the lines after the last chunk have the limits of the head. The head of such a request is good, so the role is asked. If the form of `chunked` is broken, reading gives an error of the kind `InvalidData`, the role answers, and the connection is closed after the answer.
- Every request that the frame refuses gets 400 as in the entry `frame-status`, with `Date`, `Content-Length` and `Connection: close`.
- A method that is not one of the nine in "General answers" is 405 before anything else. Then the roles are asked with `route`, then with `rest`. Otherwise it is the 404 of http.md with `X-Content-Type-Options: nosniff`. The frame makes this answer itself, as `Reply` has no other headers. An answer to `HEAD` has no body.
- `Request::trace` is the first of the three headers that is not empty and is UTF-8.
- `answer` runs on a thread for blocking work (`spawn_blocking`), at most one per connection. The body reaches it in parts of at most 64 KiB, with one part waiting. The threads of the network never wait for a role.
- `body` reads at most `Route::limit` bytes. If more is announced or arrives, reading gives an error of the kind `FileTooLarge`, with `Content-Length` already at the first call. If the role has seen this error, the answer is 413 with an empty body in place of its own. A role that does not read the body does not see it, so the small body of a `GET` for a file changes nothing.
- A body that ends too early gives `UnexpectedEof`, and no answer is sent.
- What is left of a body is read and dropped after the answer: up to 1 MiB for `GET`, up to 8 MiB for others. If more is left, end the sending side, and close. Otherwise the connection stays open.
- `Expect: 100-continue` is answered when the role reads the body for the first time, and not if the answer comes first.
- Time: `Route::time` begins when the head is complete and includes the receiving of the body. Then the frame sends `Role::late`, and the connection is closed. From then on reading the body in `answer` is an error, also after its end, where a read gives 0 before: tasks 11 and 15 ask in this way whether there is still time to store something. The result of `answer` is dropped. The frame has no 503 and no 504 of its own: `storage` gives 503 there, `sync` and `tuning` give the errors of their routes.
- A head has `head_time` from its first byte, or from the accepting of a new connection. Between two requests a connection can wait for `idle_time`. An answer of which no byte could be sent for `idle_time` ends the connection.
- At most `connections` are open; more wait in the operating system. If all places are taken and a new one waits, the connection that has waited longest for its next request is closed. One with a request that has begun is not.
- An error of `accept` that concerns one connection, or a lack of file descriptors, is a line in the log and a pause of 100 ms, not the end of `serve`.
- A panic in a role is caught, counted and named in the log with the name of the route. The answer is 500 with an empty body, and the connection is closed.
- `stop`: no new connections, connections without a request are closed, running requests get their answers with `Connection: close`, then `serve` returns.
- `ReplyBody::File` is sent in parts from a thread for blocking work. If the file has fewer bytes than its length, the connection is closed.
- Not there: HTTP/2, TLS, compression, `Content-Encoding`, redirects, 429.

Work with a stream of any kind inside, so that tests can use `tokio::io::duplex` with a clock that the test sets. With real sockets such a clock moves on while the test waits for the network.

## The client

The table "Requests of the learning service" in http.md. With `Attempts::Three`:
- `get`: up to 3 attempts for a status from 500 and for errors of the connection, not after the time is over. Any other status is an answer.
- `put`: up to 3 attempts for every status except 200, also 4xx. Not after an error of the connection and not after an error of `write`: then the caller gets the error of `write` as `Body`. `write` is called again for each attempt. The length is not known before, so the body goes out `chunked`; if `write` fails, the last chunk is not sent.
- Pauses of 1 s and then 2 s, each with 0 to 999 ms at random. The pause and the random number come in as arguments in tests. `uuid` has random bytes.
- `get_once` and everything with `Attempts::One`: one attempt.
- A new connection for each request, with `Connection: close`. All addresses of a name are tried.
- Answers with `Content-Length`, `chunked` or until the end of the connection. 1xx is skipped, a head has the limits of the server.
- If a body breaks off, its reader gives `UnexpectedEof`. Part of it may have been used by then, so the client does not repeat it. `storage::remote` starts again (task 11); say this in the docs of `Answer`.
- `new` accepts `http` only, with a name, an IPv4 address or `[…]` for IPv6, and refuses a user part.

## Tests in tests/http.rs

- the_golden_requests_get_the_golden_answers: `05-http.requests.jsonl.gz` and `05-http.answers.jsonl.gz`, 400 requests. 1 to 300 have the frame of the agent and the services, 301 to 400 other request lines, headers and lengths. The README next to them says the form. 53 answers have `refused`: the HTTP library of Go has answered them and not a service. `continue` and `close` are compared too, `TIME` stands for a value that changes. Status, `Content-Type` and body are compared. The roles come later, so the test has roles of its own: `health` as it is, and one with the paths of `storage`, `sync` and `tuning` from http.md, which gives the recorded answer. So this proves which requests reach a role, with which target and body, and all answers of the frame. A request that Go refuses is never accepted by Rust. One that only Rust refuses belongs to an entry in differences.md. Name the numbers: equal, per entry, unexplained 0. The test has a table from `id` to the entry, so that a new difference is seen. Look at these first:
  - `frame-status`: 323, 324, 360, 389 to 394 and 399 have another status in Go, and some of the refused ones with 400 have a longer text.
  - `limits`: 359 has 65 headers, 362 and 363 have more than 64 KiB in the head. 358 with 64 headers and 361 are good.
  - `equal-lengths` 364, `length-and-chunked` 388, `old-chunked` 396.
  - `decode-once` 264: an answer of the role, so it is equal here.
  - Good in Go and to be decided here: `GET *` (318, 404), `OPTIONS *` (319), HTTP/1.2 (326), an empty `Host` (335), a header on two lines (351), `Content-Length: 01` (372). Do it like Go where it takes a few lines. For the rest propose one new entry `strict-head`.
  - 379 and 381 to 387 are about the form of `chunked`: an empty body and `Chunked` are good. The others get the 500 of the role with `Connection: close`.
- a_get_with_a_body_keeps_the_connection: 25 bytes that the role does not read, then a second request; 1 MiB too; with one byte more the connection is closed after the answer.
- every_answer_has_its_length: empty, 404, 405, 413, 500, 503 from `late`, `HEAD`, a file of 3000 bytes and an empty file. Never `chunked`.
- raw_bytes_in_the_path_arrive_unchanged: `<`, `>`, `` ` ``, `#`, `"`, 0xFF, `é`, `%2F`, `//`.
- a_space_in_the_path_is_400.
- length_and_chunked_together_are_400: also two different lengths, two equal ones, `chunked` with HTTP/1.0, `chunked` twice, `gzip`.
- chunked_bodies_of_requests_are_read: with extensions and lines after the last chunk; after a chunk line of 257 bytes, or LF alone, the role sees an error, and its answer has `Connection: close`.
- a_body_that_is_too_large_is_read_and_answered_413: with a limit of 1000: 1000 bytes are read, 1001 are 413, both with a length and `chunked`. With 8 MiB left the connection can be used again, with one byte more it is closed. The client reads its 413 in all cases.
- a_slow_head_ends_after_ten_seconds: clock of the test, one byte each second. Also 60 s for a connection without a request.
- many_connections_do_not_stop_the_health_answer: 256 connections that wait for their next request, and 200 with a role that does not end: `GET /health/live` is answered on a new connection.
- every_split_of_a_request_gives_the_same: every cut into two parts, single bytes, empty parts, and two requests in one part.
- the_client_repeats_like_smartsync: with the counted calls and pauses for each row above, with a server in the test.
- a_panic_in_a_role_is_500_and_the_next_request_works.

More: the_answer_after_the_time_is_that_of_the_role (the role then sees an error from its body), continue_is_sent_when_the_body_is_read, the_reading_role_gets_a_large_body_in_parts (64 MiB; count the bytes that wait), a_stop_ends_when_the_running_requests_are_answered, one_head_is_parsed_once_for_any_number_of_parts (64 KiB in single bytes; count the bytes that were looked at).

In tests/process.rs, with the role `storage`, a directory of the test and free ports: the_program_serves_on_both_ports (over IPv4, and over IPv6 if the machine has it), the_health_command_asks_the_program (0 while it runs, 1 after its end), sigterm_ends_the_program_with_0 (send the signal with the command `kill`; also SIGINT, and a signal that comes directly after the start), an_unknown_path_is_asked_last (`health` before `storage`, and 404 for a role that is not active). `StorageRole` is still a stub, so a stop during an upload belongs to task 11, and one during a job to task 12.

## Limits and fuzzing

The table "Limits of the Rust frame". Exactly the limit is allowed. The counted limits of bodies come from the roles.
Slowest inputs to look at: a head in single bytes, 64 headers with long names, a body in chunks of 1 byte, a target of 60 KiB, many small requests in one part.
Fuzz `request`: heads and bodies in random parts give the same as in one part; a role never gets more bytes than announced; the work is linear. Fuzz `response`: the same for answers. 15 minutes each.

Not part of this task: the routes of the roles, the encoding of names (11), jobs and locks (12), the settings (8).

The pull request also says: the numbers of the golden requests, the memory of one connection while it waits and while it works, what httparse accepts beyond the table and how it is handled, and the exact texts for differences.md: `limits` needs the empty body of 413, and `strict-head` if you need it.
One commit: "Serve and read HTTP/1.1".
