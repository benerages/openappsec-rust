//! The storage over HTTP.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use super::local::Local;
use crate::http::{ContentType, Reply, ReplyBody, Request, Role, Route};

// Stub: learnd 11
pub struct StorageRole {}

/// `SERVER_TIMEOUT` and the limits of the storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageSettings {
    pub time: Duration,
    /// The largest file that can be written.
    pub put_bytes: u64,
}

impl StorageRole {
    // Stub: learnd 11
    #[must_use]
    pub fn new(_storage: Arc<Local>, _settings: StorageSettings) -> Self {
        Self {}
    }
}

// Stub: learnd 11
impl Role for StorageRole {
    fn route(&self, _request: &Request<'_>) -> Option<Route> {
        None
    }

    fn answer(&self, _route: Route, _request: &Request<'_>, _body: &mut dyn Read) -> Reply {
        Reply {
            status: 501,
            content_type: ContentType::None,
            body: ReplyBody::Empty,
        }
    }
}
