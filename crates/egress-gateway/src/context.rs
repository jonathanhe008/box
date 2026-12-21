//! Context headers: headers the box owns on egress routes, which a capability outside the gateway
//! sets, and which the workload can neither read nor supply itself.
//!
//! | Item | Role |
//! |---|---|
//! | [`ContextCapability`] | the context edits of one request, or why it is refused |
//! | [`ContextEdits`] | the headers to strip and set, the routes that matched, and a note for the decision |
//! | [`refused_context_header`] | the header names no context edit may touch |

use credentials::{DestinationPattern, Secret};

use crate::boundary::Target;
#[cfg(feature = "tls-intercept")]
use {crate::boundary::Mutation, credentials::ResponseRedactor, zeroize::Zeroizing};

/// What one request is edited with, read without waiting from what was set before it.
pub trait ContextCapability: Send + Sync + std::fmt::Debug {
    /// The edits for one request to `target`, the destination as the workload named it, which a
    /// route re-routes to `backend` when one is given: empty when no context applies. `Err` is the
    /// non-secret reason the request must not go out, such as a required header with no live
    /// value.
    fn on_request(&self, target: &Target, backend: Option<&Target>)
    -> Result<ContextEdits, String>;
}

/// The context edits of one request.
#[derive(Debug, Default)]
pub struct ContextEdits {
    /// Each header whose every copy the workload sent is removed, in lowercase.
    pub strips: Vec<String>,
    /// Each header set after the strips, in lowercase, with the value the box holds for it.
    pub sets: Vec<(String, Secret)>,
    /// The routes that matched the request. A set rides plaintext only to the mapped host loopback,
    /// and only when each of these names it exactly, with a port.
    pub routes: Vec<DestinationPattern>,
    /// What the allow decision records about the sets, such as the item each came from; never a
    /// value.
    pub note: Option<String>,
}

impl ContextEdits {
    /// Whether these edits set any header.
    pub fn sets_any(&self) -> bool {
        !self.sets.is_empty()
    }
}

/// The keyed digest a record carries in place of a context value: HMAC-SHA-256 under a key drawn
/// when it is made, so digests join within one run and fingerprint nothing across runs.
#[cfg(feature = "tls-intercept")]
pub struct KeyedDigest(ring::hmac::Key);

#[cfg(feature = "tls-intercept")]
impl KeyedDigest {
    /// A digest under a fresh key from the system's random source, which the TLS stack also
    /// draws from.
    pub fn new() -> Self {
        let key =
            ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
                .expect("the system random source");
        Self(key)
    }

    /// `value`'s digest, as `hmac-sha256:` and lowercase hex.
    pub fn of(&self, value: &str) -> String {
        let tag = ring::hmac::sign(&self.0, value.as_bytes());
        let hex: String = tag
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("hmac-sha256:{hex}")
    }
}

#[cfg(feature = "tls-intercept")]
impl Default for KeyedDigest {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "tls-intercept")]
impl std::fmt::Debug for KeyedDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("KeyedDigest([REDACTED])")
    }
}

/// The headers a hop or the message framing owns, which no context edit may touch.
const HOP_BY_HOP: [&str; 11] = [
    "connection",
    "content-length",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Why no context edit may touch the header `name`, or `None` when one may: `authorization`,
/// `proxy-authorization`, `host`, `cookie`, every `x-amz-*` and `x-strands-box-*` header, and the
/// hop-by-hop and framing headers. A header a credential places is refused by the capability's
/// owner, which knows the credential routes, and by the collision check of each request.
pub fn refused_context_header(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "cookie"
    ) {
        Some("carries a credential the box or the workload owns")
    } else if name == "host" {
        Some("names the destination")
    } else if name.starts_with("x-amz-") {
        Some("belongs to AWS request signing")
    } else if name.starts_with("x-strands-box-") {
        Some("belongs to the box")
    } else if HOP_BY_HOP.contains(&name.as_str()) {
        Some("belongs to the connection or the message framing")
    } else {
        None
    }
}

/// The context edits checked and in the form the request leg applies.
#[cfg(feature = "tls-intercept")]
pub(crate) struct Checked {
    /// The strips, then the sets.
    pub(crate) mutations: Vec<Mutation>,
    /// One scrubber per set value, for the response.
    pub(crate) redactors: Vec<ResponseRedactor>,
    pub(crate) routes: Vec<DestinationPattern>,
    pub(crate) note: Option<String>,
}

#[cfg(feature = "tls-intercept")]
impl Checked {
    pub(crate) fn sets_any(&self) -> bool {
        !self.redactors.is_empty()
    }
}

/// The edits `capability` gives one request to `target`, or why it must not go out. An edit of a
/// header [`refused_context_header`] names refuses the request whatever the capability meant, and
/// every header set is also stripped first, so no copy the workload sent survives beside it.
#[cfg(feature = "tls-intercept")]
pub(crate) fn context_edits(
    capability: &dyn ContextCapability,
    target: &Target,
    backend: Option<&Target>,
) -> Result<Checked, String> {
    let ContextEdits {
        mut strips,
        sets,
        routes,
        note,
    } = capability.on_request(target, backend)?;
    for name in strips.iter().chain(sets.iter().map(|(name, _)| name)) {
        if let Some(why) = refused_context_header(name) {
            return Err(format!(
                "context refused: a context edit named the header `{}`, which {why}",
                name.to_ascii_lowercase()
            ));
        }
    }
    for (name, _) in &sets {
        if !strips.iter().any(|strip| strip.eq_ignore_ascii_case(name)) {
            strips.push(name.clone());
        }
    }
    let mut mutations: Vec<Mutation> = strips
        .into_iter()
        .map(|name| Mutation::StripHeader { name })
        .collect();
    let mut redactors = Vec::with_capacity(sets.len());
    for (name, value) in sets {
        redactors.push(ResponseRedactor::for_header_value(&value));
        mutations.push(Mutation::SetHeader {
            name,
            value: Zeroizing::new(value.as_str().to_owned()),
        });
    }
    Ok(Checked {
        mutations,
        redactors,
        routes,
        note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_names_are_refused_in_any_case_and_others_pass() {
        for refused in [
            "Authorization",
            "proxy-authorization",
            "HOST",
            "cookie",
            "x-amz-date",
            "X-Amz-Security-Token",
            "x-strands-box-egress",
            "Connection",
            "transfer-encoding",
            "content-length",
            "upgrade",
            "te",
        ] {
            assert!(refused_context_header(refused).is_some(), "{refused}");
        }
        for accepted in ["txn-token", "x-amzn-trace-id", "x-amzfoo", "x-strands-boxy"] {
            assert_eq!(refused_context_header(accepted), None, "{accepted}");
        }
    }

    #[cfg(feature = "tls-intercept")]
    #[derive(Debug)]
    struct Setting(Vec<String>, Vec<(&'static str, &'static str)>);

    #[cfg(feature = "tls-intercept")]
    impl ContextCapability for Setting {
        fn on_request(
            &self,
            _target: &Target,
            _backend: Option<&Target>,
        ) -> Result<ContextEdits, String> {
            Ok(ContextEdits {
                strips: self.0.clone(),
                sets: self
                    .1
                    .iter()
                    .map(|(name, value)| {
                        let value =
                            Secret::new(Zeroizing::new((*value).to_string()), "context://t")
                                .expect("usable");
                        ((*name).to_string(), value)
                    })
                    .collect(),
                ..ContextEdits::default()
            })
        }
    }

    /// **A set is stripped first, and an edit of a reserved header refuses the request**, without
    /// the value in the reason; each set brings a scrubber of its value for the response.
    #[cfg(feature = "tls-intercept")]
    #[test]
    fn a_set_is_stripped_first_and_a_reserved_header_refuses_the_request() {
        let target = Target::new("h", 443);
        let checked = context_edits(
            &Setting(Vec::new(), vec![("txn-token", "context-value-9d1e")]),
            &target,
            None,
        )
        .expect("allowed");
        assert!(matches!(
            checked.mutations.as_slice(),
            [Mutation::StripHeader { name }, Mutation::SetHeader { name: set, .. }]
                if name == "txn-token" && set == "txn-token"
        ));
        assert_eq!(checked.redactors.len(), 1);
        assert!(checked.sets_any());
        for refused in [
            Setting(Vec::new(), vec![("Authorization", "context-value-9d1e")]),
            Setting(vec!["x-amz-date".to_string()], Vec::new()),
        ] {
            let reason = context_edits(&refused, &target, None)
                .err()
                .expect("refused");
            assert!(reason.starts_with("context refused:"), "{reason}");
            assert!(!reason.contains("context-value-9d1e"), "{reason}");
        }
    }
}
