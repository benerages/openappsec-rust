//! Reads the answers on one connection, as the client does. The first byte says how many of the next
//! ones are sizes, and the rest is what comes over the network.
//!
//! The parts in which it comes change nothing, and each byte of a head is looked at once.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oas_learnd::http::HttpLimits;
use oas_learnd::http::read::{AnswerHead, Body, Buffer, Decoded, Length};

#[derive(Debug, PartialEq)]
enum Seen {
    Head(AnswerHead),
    /// `true` if the body is complete when the connection ends here.
    Body(Vec<u8>, Decoded, bool),
    Refused,
}

fn read<'a>(parts: impl Iterator<Item = &'a [u8]>, room: usize, limits: &HttpLimits) -> Vec<Seen> {
    let mut buffer = Buffer::default();
    let mut seen = Vec::new();
    let mut body: Option<(Body, Length, Vec<u8>)> = None;
    let mut pushed = 0;
    'parts: for part in parts {
        buffer.push(part);
        pushed += part.len() as u64;
        loop {
            if let Some((decoder, length, data)) = &mut body {
                let before = data.len();
                let (used, decoded) = decoder.decode(buffer.rest(), room, data);
                buffer.consume(used);
                assert!(data.len() - before <= room.min(used));
                assert!(!matches!(length, Length::Known(size) if data.len() as u64 > *size));
                match decoded {
                    Decoded::More => break,
                    Decoded::Full => continue,
                    Decoded::End | Decoded::Broken => {}
                }
                let complete = decoder.ends_with_connection();
                assert_eq!(complete, decoded == Decoded::End);
                seen.push(Seen::Body(std::mem::take(data), decoded, complete));
                body = None;
                if decoded == Decoded::Broken {
                    break 'parts;
                }
            }
            match buffer.answer(limits) {
                Ok(None) => break,
                Ok(Some(head)) => {
                    assert!((100..=599).contains(&head.status));
                    seen.push(Seen::Head(head));
                    body = Some((Body::new(head.length, limits), head.length, Vec::new()));
                }
                Err(_) => {
                    seen.push(Seen::Refused);
                    break 'parts;
                }
            }
        }
    }
    if let Some((decoder, _, data)) = body {
        seen.push(Seen::Body(
            data,
            Decoded::More,
            decoder.ends_with_connection(),
        ));
    }
    assert!(buffer.looked_at() <= pushed);
    seen
}

/// Cuts `input` into parts with these sizes, which begin again at their end.
fn cut<'a>(input: &'a [u8], sizes: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut left = input;
    let mut sizes = sizes.iter().cycle();
    std::iter::from_fn(move || {
        if left.is_empty() {
            return None;
        }
        let size = sizes.next().map_or(1, |size| usize::from(*size));
        let (part, rest) = left.split_at(size.min(left.len()));
        left = rest;
        Some(part)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((count, rest)) = data.split_first() else {
        return;
    };
    let (sizes, input) = rest.split_at(usize::from(count % 16).min(rest.len()));
    // Sizes that are all 0 would never end.
    let sizes = if sizes.iter().all(|size| *size == 0) {
        &[]
    } else {
        sizes
    };
    let small = HttpLimits {
        head_bytes: 48,
        headers: 1,
        ..HttpLimits::DEFAULT
    };
    for limits in [HttpLimits::DEFAULT, small] {
        let whole = read([input].into_iter(), usize::MAX, &limits);
        assert_eq!(read(cut(input, sizes), usize::MAX, &limits), whole);
        assert_eq!(
            read(cut(input, &[1, 0]), 1 + usize::from(*count), &limits),
            whole
        );
    }
});
