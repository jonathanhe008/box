use std::sync::Arc;

use crate::{Invocations, Source, Tap, Workload};

/// The callers an [`Ingress`](crate::Ingress) holds at once unless
/// [`connection_limit`](IngressConfig::connection_limit) says otherwise.
const DEFAULT_CONNECTION_LIMIT: usize = 1024;

/// What an [`Ingress`](crate::Ingress) relays: callers from a source, to the workload.
#[derive(Debug)]
pub struct IngressConfig {
    pub(crate) source: Source,
    pub(crate) workload: Workload,
    pub(crate) connection_limit: usize,
    pub(crate) http: Option<Http>,
}

/// How an HTTP-mode relay names and reports the requests it carries.
#[derive(Clone)]
pub(crate) struct Http {
    pub(crate) invocations: Arc<Invocations>,
    pub(crate) tap: Option<Arc<dyn Tap>>,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Http")
            .field("tapped", &self.tap.is_some())
            .finish_non_exhaustive()
    }
}

impl IngressConfig {
    /// Relay each caller from `source` to `workload`.
    pub fn new(source: Source, workload: Workload) -> Self {
        Self {
            source,
            workload,
            connection_limit: DEFAULT_CONNECTION_LIMIT,
            http: None,
        }
    }

    /// Hold at most `limit` callers at once. A further caller waits in the source's queue until one
    /// closes.
    pub fn connection_limit(mut self, limit: usize) -> Self {
        self.connection_limit = limit.max(1);
        self
    }

    /// Read each connection as HTTP/1.1 while relaying its bytes unchanged: open an invocation in
    /// `invocations` per request, and tell `tap` what was read.
    pub fn http(mut self, invocations: Arc<Invocations>, tap: Option<Arc<dyn Tap>>) -> Self {
        self.http = Some(Http { invocations, tap });
        self
    }
}
