//! Hands messages from one process to another through a ring in shared memory.
//!
//! One side writes and never waits, the other one reads. Neither trusts what the other one wrote:
//! every number is read once, checked and then used, and a message is copied before anybody looks
//! at it. The format is in `docs/behaviour/ring.md`.
//!
//! Every access to the shared memory itself is in `region.rs`.

mod descriptor;
mod handshake;
mod layout;
#[cfg(all(test, loom))]
mod loom_tests;
mod region;
mod ring;

pub use handshake::{HandshakeError, Hello, Status, accept, connect, refuse};
pub use layout::{Geometry, MAX_MESSAGE, SEGMENT, SEGMENTS};
pub use region::{Memory, OpenError, Region, Seals};
pub use ring::{Buffer, Corrupt, Reader, WriteError, Writer};
