//! What comes out when both verdicts of a request are compared.
//!
//! The table and the order of its rows are in `docs/behaviour/observer.md`.

use oas_decode::LimitKind;

/// Why a request was not compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A message is missing.
    Lost,
    /// URI and headers have too many bytes or there are too many headers.
    Head,
    /// Too many sessions were open.
    Sessions,
    /// The memory for all sessions was used up.
    Bytes,
    /// The messages do not follow each other as they must.
    Order,
    /// The session was open for too long.
    Expired,
    /// The C++ agent let the request go on, but its end did not come.
    NoEnd,
    /// The module had to wait before it could send something to the C++ agent.
    Waited,
    /// The engine did not examine everything because of this limit.
    Limit(LimitKind),
}

/// Every session gets exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    SameBlock,
    SamePass,
    OnlyCppBlocks,
    OnlyRustBlocks,
    /// The C++ agent accepted the request before its end.
    CppEarlyAccept,
    /// There was no final answer.
    CppNoAnswer,
    NotJudged(Why),
}

// Stub: task 10. The comparison is missing.
