//! `POST /api/sync` and the other ways of this role.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use super::SyncSettings;
use crate::http::{ContentType, Reply, ReplyBody, Request, Role, Route};
use crate::storage::Storage;

// Stub: learnd 12
pub struct SyncRole {}

impl SyncRole {
    // Stub: learnd 12
    /// `time` is `SERVER_TIMEOUT`, for the answers and not for the jobs. With `legacy` the role also
    /// has `GET /learning/asset_data`, which no program of ours uses. A job takes a place in `jobs`
    /// while it runs.
    #[must_use]
    pub fn new(
        _storage: Arc<dyn Storage>,
        _settings: SyncSettings,
        _time: Duration,
        _legacy: bool,
        _jobs: Arc<Semaphore>,
    ) -> Self {
        Self {}
    }

    // Stub: learnd 12
    /// Takes no new jobs and ends the running ones between two files.
    pub fn stop(&self) {}
}

// Stub: learnd 12
impl Role for SyncRole {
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
