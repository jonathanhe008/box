/// The ingress relay could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IngressError {
    /// The source or the workload could not be prepared.
    #[error("preparing the ingress relay: {0}")]
    Prepare(#[from] std::io::Error),
    /// The namespace's PID 1 closed the channel, or sent something other than ready.
    #[error("the sandbox did not report that it is ready to take callers")]
    NotReady,
    /// A withhold list the relay cannot honor: one without HTTP mode, or one that names a header
    /// that frames or routes the request.
    #[error("the ingress relay cannot withhold headers: {0}")]
    Withhold(String),
}
