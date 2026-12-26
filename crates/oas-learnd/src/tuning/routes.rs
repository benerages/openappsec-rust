//! The ways of this role: events, suggestions, decisions and numbers.

use std::io::Read;
use std::sync::Arc;

use tokio::sync::Semaphore;

use super::TuningSettings;
use crate::http::{ContentType, Reply, ReplyBody, Request, Role, Route};
use crate::storage::Storage;

// Stub: learnd 15
pub struct TuningRole {}

impl TuningRole {
    // Stub: learnd 15
    /// Also starts the runs by schedule, so it is called within a runtime of tokio. With `legacy`
    /// the role has `POST /api/update-policy-crd`, which no program of ours uses. A run takes a place
    /// in `jobs`.
    #[must_use]
    pub fn new(
        _storage: Arc<dyn Storage>,
        _settings: TuningSettings,
        _legacy: bool,
        _jobs: Arc<Semaphore>,
    ) -> Self {
        Self {}
    }

    // Stub: learnd 15
    /// Starts no new run and ends a running one between two assets.
    pub fn stop(&self) {}
}

// Stub: learnd 15
impl Role for TuningRole {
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
