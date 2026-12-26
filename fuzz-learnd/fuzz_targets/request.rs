//! Reads the requests of one connection. The first byte says how many of the next ones are sizes, and
//! the rest is what comes over the network.
//!
//! The parts in which it comes change nothing. A body never has more bytes than announced or than
//! there is room for, and each byte of a head is looked at once.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_learnd::http::HttpLimits;
use oas_learnd::http::read::{Body, Buffer, Decoded, Length};

#[derive(Debug, PartialEq)]
enum Seen {
    Head(String),
    Body(Vec<u8>, Decoded),
    Refused(String),
}

/// `room` is the largest part of a body.
fn read(input: &[u8], sizes: &[u8], room: usize, limits: &HttpLimits) -> Vec<Seen> {
    let mut buffer = Buffer::default();
    let mut seen = Vec::new();
    let mut body: Option<(Body, Length, Vec<u8>)> = None;
    let mut left = input;
    let mut sizes = sizes.iter().cycle();
    loop {
        // One step with what is there. `true` if more bytes are needed.
        let more = if let Some((decoder, length, data)) = &mut body {
            let before = data.len();
            let (used, decoded) = decoder.decode(buffer.rest(), room, data);
            assert!(used <= buffer.rest().len());
            assert!(data.len() - before <= room.min(used));
            assert!(!matches!(length, Length::Known(size) if data.len() as u64 > *size));
            buffer.consume(used);
            assert!(decoded != Decoded::Full || data.len() - before == room);
            if matches!(decoded, Decoded::End | Decoded::Broken) {
                seen.push(Seen::Body(std::mem::take(data), decoded));
                body = None;
            }
            if decoded == Decoded::Broken {
                break;
            }
            decoded == Decoded::More
        } else {
            match buffer.request(limits) {
                Ok(None) => true,
                Ok(Some(head)) => {
                    let text = head.with(|request| {
                        assert!(!request.target.is_empty());
                        assert!(!request.target.iter().any(|byte| *byte <= b' '));
                        assert!(request.headers.0.len() <= limits.headers);
                        let mut text = format!("{:?} {:?}", request.target, request.trace);
                        for header in request.headers.0 {
                            assert!(!header.value.iter().any(|byte| b"\r\n\0".contains(byte)));
                            text += &format!(" {} {:?}", header.name, header.value);
                        }
                        text
                    });
                    seen.push(Seen::Head(text));
                    body = Some((Body::new(head.length(), limits), head.length(), Vec::new()));
                    false
                }
                Err(refused) => {
                    seen.push(Seen::Refused(format!("{refused:?}")));
                    break;
                }
            }
        };
        if more {
            if left.is_empty() {
                break;
            }
            let size = sizes.next().map_or(left.len(), |size| usize::from(*size));
            let (part, rest) = left.split_at(size.min(left.len()));
            // Sizes that are all 0 would never end.
            let (part, rest) = if part.is_empty() && sizes.clone().take(256).all(|size| *size == 0)
            {
                (left, &[][..])
            } else {
                (part, rest)
            };
            buffer.push(part);
            left = rest;
        }
    }
    if let Some((_, _, data)) = body {
        seen.push(Seen::Body(data, Decoded::More));
    }
    assert!(buffer.looked_at() <= input.len() as u64);
    seen
}

fuzz_target!(|data: &[u8]| {
    let Some((count, rest)) = data.split_first() else {
        return;
    };
    let (sizes, input) = rest.split_at(usize::from(count % 16).min(rest.len()));
    let small = HttpLimits {
        head_bytes: 64,
        headers: 2,
        ..HttpLimits::DEFAULT
    };
    for limits in [HttpLimits::DEFAULT, small] {
        let whole = read(input, &[], usize::MAX, &limits);
        assert_eq!(read(input, sizes, usize::MAX, &limits), whole);
        assert_eq!(read(input, &[1], 1 + usize::from(*count), &limits), whole);
    }
});
