//! Keeps the files of the agents, learns from them and suggests decisions, in one process.
//!
//! Three roles can run in it, together or apart:
//!
//! | Role | What it does | Modules |
//! |---|---|---|
//! | `storage` | keeps files and gives them back | `storage` |
//! | `sync` | learns from the files of a window when an agent asks for it | `sync` |
//! | `tuning` | stores events in the database and suggests decisions | `tuning` |
//!
//! Each role is a [`http::Role`], and so are `health` and `settings`. `http` reads the requests and
//! asks the roles in a fixed order. All work of a role blocks, so it runs on threads of its own and
//! never on those of the network.

pub mod config;
pub mod health;
pub mod http;
pub mod log;
pub mod options;
pub mod settings;
pub mod sources;
pub mod storage;
pub mod sync;
pub mod tuning;
