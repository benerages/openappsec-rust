//! A short name for the content of a request, so that both ends of a run can say that they mean the
//! same one. The bytes that are hashed are in `docs/behaviour/observer.md`.

use sha2::{Digest as _, Sha256};

/// Hashes method, URI, headers and body, in this order.
#[derive(Clone, Debug)]
pub struct Digest {
    hash: Sha256,
    /// The number of headers so far, until the body begins.
    headers: Option<u32>,
}

impl Digest {
    /// `uri` is the one that was sent.
    pub fn new(method: &[u8], uri: &[u8]) -> Self {
        let mut digest = Self {
            hash: Sha256::new(),
            headers: Some(0),
        };
        digest.text(method);
        digest.text(uri);
        digest
    }

    /// The next header. Has no effect after `begin_body`.
    pub fn header(&mut self, name: &[u8], value: &[u8]) {
        let Some(headers) = &mut self.headers else {
            return;
        };
        *headers = headers.saturating_add(1);
        self.text(name);
        self.text(value);
    }

    /// No header follows. A second call has no effect.
    pub fn begin_body(&mut self) {
        if let Some(headers) = self.headers.take() {
            self.hash.update(headers.to_le_bytes());
        }
    }

    /// The next piece of the body. Calls `begin_body` if nobody did.
    pub fn body(&mut self, part: &[u8]) {
        self.begin_body();
        self.hash.update(part);
    }

    /// Calls `begin_body` if nobody did. The first 16 bytes of the hash.
    pub fn finish(mut self) -> [u8; 16] {
        self.begin_body();
        let mut first = [0; 16];
        for (to, from) in first.iter_mut().zip(self.hash.finalize()) {
            *to = from;
        }
        first
    }

    /// A length and as many bytes. A text of a message has at most 65,535.
    fn text(&mut self, text: &[u8]) {
        let len = u32::try_from(text.len()).unwrap_or(u32::MAX);
        self.hash.update(len.to_le_bytes());
        self.hash.update(text);
    }
}
