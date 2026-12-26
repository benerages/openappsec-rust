//! The storage over HTTP.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use super::local::Local;
use crate::http::{ContentType, Reply, ReplyBody, Request, Role, Route};

// Stub: learnd 11
pub struct StorageRole {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSettings {
    /// `SERVER_TIMEOUT`
    pub time: Duration,
    /// `ERRORS_CODE`, the first part of the numbers in the errors.
    pub errors_code: String,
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

    fn late(&self, _route: Route, _request: &Request<'_>) -> Reply {
        Reply {
            status: 501,
            content_type: ContentType::None,
            body: ReplyBody::Empty,
        }
    }
}
