//! Judges copies of requests beside the C++ agent and compares both verdicts. It decides nothing.
//!
//! The nginx module writes what it sends to the C++ agent, and the answers, into a ring of
//! `oas-ipc`. The messages are in `docs/behaviour/messages.md`, everything after them is in
//! `docs/behaviour/observer.md`.
//!
//! What belongs to the process itself is in `main.rs`.

mod class;
mod digest;
pub mod encode;
mod message;
pub mod sandbox;
mod session;

pub use class::{Class, Why};
pub use digest::Digest;
pub use message::{BadMessage, Counters, CppVerdict, Done, Headers, Message, Start, parse};
pub use session::{End, Seen, SessionLimits, Sessions, SharedBytes};
