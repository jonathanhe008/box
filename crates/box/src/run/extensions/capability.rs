//! What one capability module implements, what an `initialize` grants, and the errors a method
//! answers with.
//!
//! | Item | Role |
//! |---|---|
//! | [`Capability`] | one capability's methods, and its clean-up when an extension stops |
//! | [`negotiate`] | the capabilities one `initialize` is granted and refused |
//! | [`RpcError`] | a JSON-RPC error, with the protocol's codes in [`code`] |

use std::sync::Arc;

use serde_json::Value;

use super::session::Peer;

/// The JSON-RPC error codes of the extension protocol.
pub(crate) mod code {
    /// A line that is not JSON.
    pub(crate) const PARSE_ERROR: i64 = -32700;
    /// A message that is not a JSON-RPC 2.0 request, or one sent out of order.
    pub(crate) const INVALID_REQUEST: i64 = -32600;
    /// A method no capability of this box answers.
    pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
    /// Parameters the method refuses.
    pub(crate) const INVALID_PARAMS: i64 = -32602;
    /// A fault inside the box, not in the request.
    pub(crate) const INTERNAL_ERROR: i64 = -32603;
    /// A method of a capability that `initialize` did not grant.
    pub(crate) const NOT_GRANTED: i64 = -33001;
}

/// The reason `initialize` refuses a capability that no module of this box answers.
pub(crate) const NOT_SUPPORTED: &str = "not supported by this box";

/// The reason `initialize` refuses a capability the operator's `grant` leaves out.
pub(crate) const NOT_GRANTED_BY_OPERATOR: &str = "not granted by the operator";

/// One JSON-RPC error answer.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RpcError {
    pub(crate) code: i64,
    pub(crate) message: String,
    pub(crate) data: Option<Value>,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub(crate) fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }

    /// The `error` member of a response.
    pub(crate) fn to_value(&self) -> Value {
        let mut error = serde_json::json!({"code": self.code, "message": self.message});
        if let Some(data) = &self.data {
            error["data"] = data.clone();
        }
        error
    }
}

/// One capability of the extension protocol, to which the session routes each granted request that
/// it [`answers`](Capability::answers).
#[async_trait::async_trait]
pub(crate) trait Capability: Send + Sync + 'static {
    /// The name `initialize` lists, such as `feed`.
    fn name(&self) -> &'static str;

    /// Whether `method`, such as `feed/subscribe`, is one of this capability's.
    fn answers(&self, method: &str) -> bool;

    /// Answer one request from `peer`, which the session awaits before it reads the next line.
    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError>;

    /// `peer` stopped; drop whatever this capability holds for it that must not outlive it.
    fn stopped(&self, _peer: &Peer) {}
}

/// What one `initialize` is granted, and what it is refused with each reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) granted: Vec<String>,
    pub(crate) refused: Vec<(String, &'static str)>,
}

/// Grant each of `requested` that a module of this box `supports` and the operator's `grant`
/// (`None` for every capability) names, in the order requested, once each.
pub(crate) fn negotiate(
    requested: &[String],
    supports: impl Fn(&str) -> bool,
    operator: Option<&[String]>,
) -> Negotiated {
    let mut negotiated = Negotiated {
        granted: Vec::new(),
        refused: Vec::new(),
    };
    for capability in requested {
        let seen = negotiated.granted.contains(capability)
            || negotiated
                .refused
                .iter()
                .any(|(refused, _)| refused == capability);
        if seen {
            continue;
        }
        if !supports(capability) {
            negotiated.refused.push((capability.clone(), NOT_SUPPORTED));
        } else if operator.is_some_and(|granted| !granted.contains(capability)) {
            negotiated
                .refused
                .push((capability.clone(), NOT_GRANTED_BY_OPERATOR));
        } else {
            negotiated.granted.push(capability.clone());
        }
    }
    negotiated
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    /// The capability this build implements, then names it has no module for.
    const EVERY: [&str; 4] = ["feed", "policy", "ingress", "unknown"];

    #[test]
    fn only_a_supported_capability_is_granted_and_each_other_is_refused_by_name() {
        let negotiated = negotiate(&names(&EVERY), |name| name == "feed", None);
        assert_eq!(negotiated.granted, ["feed"]);
        assert_eq!(
            negotiated.refused,
            EVERY[1..]
                .iter()
                .map(|name| ((*name).to_string(), NOT_SUPPORTED))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_unknown_capability_is_refused_as_unsupported() {
        let negotiated = negotiate(&names(&["frobnicate", "feed"]), |name| name == "feed", None);
        assert_eq!(negotiated.granted, ["feed"]);
        assert_eq!(
            negotiated.refused,
            [("frobnicate".to_string(), NOT_SUPPORTED)]
        );
    }

    #[test]
    fn the_operators_grant_narrows_what_is_granted() {
        let operator = names(&["policy"]);
        let negotiated = negotiate(
            &names(&["feed", "policy"]),
            |name| name == "feed" || name == "policy",
            Some(&operator),
        );
        assert_eq!(negotiated.granted, ["policy"]);
        assert_eq!(
            negotiated.refused,
            [("feed".to_string(), NOT_GRANTED_BY_OPERATOR)]
        );
        // An empty grant grants nothing.
        let negotiated = negotiate(&names(&["feed"]), |_| true, Some(&[]));
        assert!(negotiated.granted.is_empty());
    }

    #[test]
    fn a_capability_requested_twice_is_answered_once() {
        let negotiated = negotiate(
            &names(&["feed", "feed", "policy", "policy"]),
            |name| name == "feed",
            None,
        );
        assert_eq!(negotiated.granted, ["feed"]);
        assert_eq!(negotiated.refused, [("policy".to_string(), NOT_SUPPORTED)]);
    }

    #[test]
    fn an_error_renders_its_code_message_and_data() {
        let mut error = RpcError::invalid_params("no id");
        assert_eq!(
            error.to_value(),
            serde_json::json!({"code": -32602, "message": "no id"})
        );
        error.data = Some(serde_json::json!({"findings": []}));
        assert_eq!(
            error.to_value()["data"],
            serde_json::json!({"findings": []})
        );
    }
}
