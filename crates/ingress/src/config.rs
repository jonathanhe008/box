use std::sync::Arc;

use crate::{Invocations, Source, Tap, Withheld, Workload};

/// The callers an [`Ingress`](crate::Ingress) holds at once unless
/// [`connection_limit`](IngressConfig::connection_limit) says otherwise.
const DEFAULT_CONNECTION_LIMIT: usize = 1024;

/// The request headers that frame or route a message, which a relay never withholds.
const UNWITHHELD: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

/// Whether a relay may withhold the header `name`: `false` for one that frames or routes the
/// request, which the agent must read, in any case.
pub fn may_withhold(name: &str) -> bool {
    !UNWITHHELD
        .iter()
        .any(|framing| framing.eq_ignore_ascii_case(name))
}

/// Whether `name` is an HTTP header name the box takes: 1 to 128 token characters.
pub fn is_header_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// What an [`Ingress`](crate::Ingress) relays: callers from a source, to the workload.
#[derive(Debug)]
pub struct IngressConfig {
    pub(crate) source: Source,
    pub(crate) workload: Workload,
    pub(crate) connection_limit: usize,
    pub(crate) http: Option<Http>,
    pub(crate) withhold: Option<Withhold>,
}

/// The request headers an HTTP-mode relay removes from each request head, and who receives them.
pub(crate) struct Withhold {
    /// The withheld names, in lowercase, each once.
    pub(crate) names: Vec<String>,
    pub(crate) to: Arc<dyn Withheld>,
}

impl std::fmt::Debug for Withhold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Withhold")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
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
            withhold: None,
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

    /// In HTTP mode, remove each request header `names` names, in any case, from every request
    /// head before the agent reads it, and hand the values to `to`; an empty list withholds
    /// nothing. [`Ingress::start`](crate::Ingress::start) refuses a list without HTTP mode, and
    /// one that names `host`, `content-length`, `transfer-encoding`, or `connection`.
    pub fn withhold(
        mut self,
        names: impl IntoIterator<Item = String>,
        to: Arc<dyn Withheld>,
    ) -> Self {
        let mut names: Vec<String> = names
            .into_iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        names.sort();
        names.dedup();
        self.withhold = (!names.is_empty()).then_some(Withhold { names, to });
        self
    }
}
