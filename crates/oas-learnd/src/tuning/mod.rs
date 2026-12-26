//! Stores events in the database and suggests decisions.

pub mod collapse;
pub mod csv;
pub mod db;
pub mod decide;
pub mod event;
pub mod files;
pub mod job;
pub mod level;
pub mod query;
pub mod routes;
pub mod schema;
pub mod texts;

use std::path::PathBuf;
use std::time::Duration;

use oas_learn_core::Limits;

/// When there are enough events for a suggestion.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Criteria {
    pub min_events: i64,
    /// In percent.
    pub min_ratio: f64,
}

impl Criteria {
    pub const DEFAULT: Self = Self {
        min_events: 50,
        min_ratio: 10.0,
    };
}

/// How to reach the database. There is no `Debug` because of the password.
#[derive(Clone)]
pub struct DatabaseSettings {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// A query that takes longer gets a line in the log.
    pub warning_time: Duration,
    /// The largest time of a query.
    pub query_time: Duration,
}

/// The settings of this role.
#[derive(Clone)]
pub struct TuningSettings {
    pub database: DatabaseSettings,
    /// The tenant of all agents that are managed locally.
    pub tenant: String,
    pub criteria: Criteria,
    /// Time between two runs.
    pub interval: Duration,
    /// How long an answer can take.
    pub time: Duration,
    /// The largest body with events, `OAS_LEARND_LIMIT_EVENTS_BYTES`.
    pub events_bytes: u64,
    /// For the files that this role reads.
    pub limits: Limits,
    /// The file with the policy of the agent.
    pub policy: PathBuf,
}
