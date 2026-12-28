//! The Strands box's inbound relay.
//!
//! | Part | Role |
//! |---|---|
//! | [`Source`] | where callers arrive |
//! | [`Workload`] | the contained workload's port, and how it is reached |
//! | [`Ingress`] | the relay between the two |
//! | [`Invocations`] | the requests an HTTP-mode relay has open, named by box-authored ids |
//! | [`Tap`] | what an HTTP-mode relay reports about each request, without changing a byte |
//! | [`Withheld`] | who receives the request headers an HTTP-mode relay withholds from the agent |

#![warn(missing_docs, unreachable_pub)]

/// The voice of this crate's stderr messages, which `diagnostics::diag!` reads.
const DIAGNOSTIC_SOURCE: diagnostics::Source = diagnostics::Source::StrandsBox;

mod config;
mod error;
mod http;
mod invocation;
mod relay;
mod source;
mod tap;
mod workload;

pub use config::{IngressConfig, is_header_name, may_withhold};
pub use error::IngressError;
pub use invocation::Invocations;
pub use relay::Ingress;
pub use source::Source;
pub use tap::{Tap, Withheld};
pub use workload::Workload;
