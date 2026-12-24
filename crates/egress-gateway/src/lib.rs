//! Outbound enforcement for the Strands box.

#![warn(missing_docs, unreachable_pub)]

/// The voice of this crate's stderr messages, which `diagnostics::diag!` reads.
// Only the TLS interception code prints.
#[cfg(feature = "tls-intercept")]
const DIAGNOSTIC_SOURCE: diagnostics::Source = diagnostics::Source::StrandsBox;

mod approval;
mod audit;
mod boundary;
mod capability;
#[cfg(feature = "tls-intercept")]
mod client;
mod context;
mod effect;
mod error;
mod intercept;
mod mcp;
mod protocol;
#[cfg(feature = "tls-intercept")]
mod proxy;
mod seams;
mod tap;
#[cfg(feature = "tls-intercept")]
mod transport;

pub use approval::{
    ApprovalGate, ApprovalTicket, ApprovalVerdict, ApprovalWait, Claim, HeldEffect,
};
pub use audit::{Decision as AuditDecision, EgressDecision, RequestId};
pub use boundary::{
    HeaderMap, InterceptedRequest, InterceptedResponse, Mutation, MutationTarget, Target,
};
pub use capability::{CapabilitySet, CredentialCapability, is_bindable_host, normalize_host};
#[cfg(feature = "tls-intercept")]
pub use context::KeyedDigest;
pub use context::{ContextCapability, ContextEdits, refused_context_header};
pub use effect::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, HttpPathContext, McpFrame,
    McpListReply, McpSource, ReplyObserver,
};
pub(crate) use error::PROXY_FAILURE_VALUE;
pub use error::{PROXY_ORIGIN_HEADER, PROXY_ORIGIN_VALUE, ProxyError, Result};
pub use mcp::{
    McpTarget, McpTargetIdentity, canonicalize_mcp_frame, canonicalize_resource_uri,
    mcp_denial_response, refuse_duplicate_mcp_keys,
};
pub use protocol::{
    BodyState, HttpProtocol, JsonEnvelope, Lookup, OperationDirectory, ProtocolView, RequestParts,
    simple_fold_eq,
};
pub use seams::{Emitter, StubEmitter};
pub use tap::{ExchangeObserver, ExchangeOutcome, ExchangeTap, TappedRequest};

#[cfg(feature = "tls-intercept")]
pub use intercept::{
    BackendDial, BodyDigestKey, HostRoots, MitmConfig, MitmHandle, MitmInterceptor, ResponseLimits,
};
