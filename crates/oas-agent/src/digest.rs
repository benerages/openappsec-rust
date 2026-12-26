//! A short name for the content of a request, so that both ends of a run can say that they mean the
//! same one. The bytes that are hashed are in `docs/behaviour/observer.md`.

use sha2::Sha256;

/// Hashes method, URI, headers and body, in this order.
#[derive(Clone, Debug)]
pub struct Digest {
    #[expect(dead_code)] // Stub: task 09
    hash: Sha256,
}

// Stub: task 09
impl Digest {
    /// `uri` is the one that was sent.
    pub fn new(_method: &[u8], _uri: &[u8]) -> Self {
        Self {
            hash: Sha256::default(),
        }
    }

    /// The next header. Has no effect after `begin_body`.
    pub fn header(&mut self, _name: &[u8], _value: &[u8]) {}

    /// No header follows. A second call has no effect.
    pub fn begin_body(&mut self) {}

    /// The next piece of the body. Calls `begin_body` if nobody did.
    pub fn body(&mut self, _part: &[u8]) {}

    /// Calls `begin_body` if nobody did. The first 16 bytes of the hash.
    pub fn finish(self) -> [u8; 16] {
        [0; 16]
    }
}
