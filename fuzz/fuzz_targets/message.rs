#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_agent::{Message, encode, parse};

// What `parse` accepts gives the same bytes again. Only the number of a piece of the body is not
// kept, so it comes from the input.
fuzz_target!(|bytes: &[u8]| {
    let Ok(message) = parse(bytes) else {
        return;
    };
    let mut out = Vec::new();
    match message {
        Message::Start { session, start } => encode::start(session, &start, &mut out),
        Message::Headers { session, headers } => {
            let all: Vec<_> = headers.iter().collect();
            encode::headers(session, headers.first, headers.last, &all, &mut out);
        }
        Message::Body {
            session,
            last,
            data,
        } => encode::body(session, last, bytes[7], data, &mut out),
        Message::End { session } => encode::end(session, &mut out),
        Message::Answer {
            session,
            verdict,
            wait_us,
            at_ns,
            uuid,
        } => encode::answer(session, verdict, wait_us, at_ns, uuid, &mut out),
        Message::Done { session, done } => encode::done(session, &done, &mut out),
        Message::Counters(counters) => encode::counters(&counters, &mut out),
        Message::Other { .. } => return,
    }
    assert!(out == bytes, "other bytes after encode");
});
