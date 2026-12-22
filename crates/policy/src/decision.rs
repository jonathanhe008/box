//! Fail-closed policy verdicts.

mod message;

/// Policy identifier that determined a [`Decision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleId(String);

impl RuleId {
    /// Synthetic identifier used when no policy determined the verdict.
    pub const DEFAULT_DENY: &'static str = "<default-deny>";
    /// Synthetic identifier used while the complete policy bundle is pending.
    pub const POLICY_PENDING: &'static str = "<policy-pending>";
    /// Synthetic identifier used when a rule names an operation whose body Box could not read.
    pub const BODY_UNREADABLE: &'static str = "<body-unreadable>";

    /// A determining rule as the engine names it.
    pub(crate) fn from_engine(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn default_deny() -> Self {
        Self(Self::DEFAULT_DENY.to_string())
    }

    pub(crate) fn policy_pending() -> Self {
        Self(Self::POLICY_PENDING.to_string())
    }

    /// Return the policy identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl AsRef<str> for RuleId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Why a request was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenyReason {
    /// An explicit `forbid` matched.
    Forbidden,
    /// No `permit` matched.
    NoMatch,
    /// The complete authored policy bundle is not installed.
    PolicyPending,
    /// Request construction or policy evaluation failed.
    InternalFault,
    /// A rule names the request's declared operation, and Box could not read the operation's body.
    BodyUnreadable,
    /// Every `forbid` that determined a refinement denial carries `@approve`.
    ApprovalRequired,
    /// The approval of a held refinement ended without an approval.
    Approval(Box<ApprovalOutcome>),
}

/// What `@approve` and `@approve_ttl` state on one `forbid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approvable {
    /// The question an approver is asked, before its placeholders are filled.
    pub question: String,
    /// How long the call is held for an answer.
    pub ttl: std::time::Duration,
}

/// How one approval ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApprovalState {
    /// An approver allowed the held call.
    Approved,
    /// An approver denied the held call.
    Rejected,
    /// No answer arrived before the approval expired.
    Expired,
    /// No extension could answer the held call.
    Unavailable,
    /// The workload closed its connection before an answer arrived.
    Abandoned,
    /// The policy was replaced while the call was held.
    Superseded,
}

impl ApprovalState {
    /// The spelling the records use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
            Self::Abandoned => "abandoned",
            Self::Superseded => "superseded",
        }
    }
}

/// One approval of one held refinement, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalOutcome {
    /// The approval's id, as `approval/request` named it.
    pub id: String,
    /// How it ended.
    pub state: ApprovalState,
    /// Who answered, as the answering extension named them.
    pub approver: Option<String>,
}

/// Authorization verdict for one request.
#[derive(Clone, PartialEq, Eq)]
pub enum Decision {
    /// An explicit permit matched with no overriding forbid, a policy denial log-only mode let
    /// through, or a held refinement an approver allowed.
    Allow {
        /// Determining policy id.
        rule: RuleId,
        /// All determining policies from the authorization response.
        attribution: Vec<PolicyAttribution>,
        /// What the request named, as the decision log spells it.
        resource: String,
        /// The policy's denial that log-only mode let through, or `None` for a real permit.
        would_deny: Option<DenyReason>,
        /// The approval that lifted a held refinement's denial, or `None`.
        approval: Option<Box<ApprovalOutcome>>,
    },
    /// The request did not receive a clean allow.
    Deny {
        /// Denial class.
        reason: DenyReason,
        /// Determining policy id or the default-deny sentinel.
        rule: RuleId,
        /// All determining policies from the authorization response.
        attribution: Vec<PolicyAttribution>,
        /// What the request named, as the decision log spells it.
        resource: String,
    },
}

/// Owned identity and authored annotations for one determining policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAttribution {
    /// Opaque durable policy token.
    pub token: String,
    /// Synthetic policy identifier.
    pub rule: RuleId,
    /// Authored `@id`, including an empty value when present.
    pub annotation_id: Option<String>,
    /// Authored `@description`, including an empty value when present.
    pub description: Option<String>,
    /// The forbid source the policy came from, or `None` for the operator's own policy.
    pub source: Option<std::sync::Arc<crate::ForbidSource>>,
    /// The rule's `@approve` and `@approve_ttl`, when it carries them.
    pub approve: Option<Approvable>,
}

impl std::fmt::Debug for Decision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allow {
                rule,
                resource,
                would_deny,
                ..
            } => {
                let mut allow = formatter.debug_struct("Allow");
                allow.field("rule", rule).field("resource", resource);
                if let Some(reason) = would_deny {
                    allow.field("would_deny", reason);
                }
                allow.finish()
            }
            Self::Deny {
                reason,
                rule,
                resource,
                ..
            } => formatter
                .debug_struct("Deny")
                .field("reason", reason)
                .field("rule", rule)
                .field("resource", resource)
                .finish(),
        }
    }
}

impl Decision {
    /// All determining policies from the authorization response.
    pub fn attribution(&self) -> &[PolicyAttribution] {
        match self {
            Self::Allow { attribution, .. } | Self::Deny { attribution, .. } => attribution,
        }
    }

    /// What the request named, as the decision log spells it.
    pub fn resource(&self) -> &str {
        match self {
            Self::Allow { resource, .. } | Self::Deny { resource, .. } => resource,
        }
    }

    /// Whether this verdict lets the request go ahead, including a log-only denial.
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// The policy's denial that log-only mode let through, or `None` when the verdict was applied.
    pub fn would_deny(&self) -> Option<&DenyReason> {
        match self {
            Self::Allow { would_deny, .. } => would_deny.as_ref(),
            Self::Deny { .. } => None,
        }
    }

    /// The approval that ended this verdict, whether it lifted the denial or refused the call.
    pub fn approval(&self) -> Option<&ApprovalOutcome> {
        match self {
            Self::Allow {
                approval: Some(outcome),
                ..
            }
            | Self::Deny {
                reason: DenyReason::Approval(outcome),
                ..
            } => Some(outcome.as_ref()),
            _ => None,
        }
    }

    /// Whether this is a refinement denial that waits for an approver.
    pub(crate) fn requires_approval(&self) -> bool {
        matches!(
            self,
            Self::Deny {
                reason: DenyReason::ApprovalRequired,
                ..
            }
        )
    }

    /// Whether this `forbid` denial log-only mode let through would have waited for an approver.
    pub fn would_approve(&self) -> bool {
        match self {
            Self::Allow {
                would_deny: Some(DenyReason::Forbidden),
                attribution,
                ..
            } => all_approvable(attribution),
            _ => false,
        }
    }

    /// In log-only mode, a `forbid` or no-`permit` denial of a `recorded` request as `Allow` with
    /// `would_deny`; a log-only rule's let-through of a request that is not `recorded` as a denial;
    /// every other verdict unchanged. A body Box could not read still denies, as a pending or
    /// degraded call does: no rule decided it, so there is no policy denial to record.
    #[must_use]
    pub(crate) fn unenforced_when(self, log_only: bool, recorded: bool) -> Self {
        match self {
            Self::Deny {
                reason: reason @ (DenyReason::Forbidden | DenyReason::NoMatch),
                rule,
                attribution,
                resource,
            } if log_only && recorded => Self::Allow {
                rule,
                attribution,
                resource,
                would_deny: Some(reason),
                approval: None,
            },
            Self::Allow {
                rule,
                attribution,
                resource,
                would_deny: Some(DenyReason::Forbidden),
                ..
            } if !recorded => Self::Deny {
                reason: DenyReason::Forbidden,
                rule,
                attribution,
                resource,
            },
            other => other,
        }
    }

    /// A `forbid` denial whose determining rules all carry `@approve` as
    /// [`DenyReason::ApprovalRequired`], governed by its first rule; every other verdict unchanged.
    #[must_use]
    pub(crate) fn awaiting_approval(self) -> Self {
        match self {
            Self::Deny {
                reason: DenyReason::Forbidden,
                attribution,
                resource,
                ..
            } if all_approvable(&attribution) => Self::Deny {
                reason: DenyReason::ApprovalRequired,
                rule: attribution[0].rule.clone(),
                attribution,
                resource,
            },
            other => other,
        }
    }

    /// This held verdict once its approval ended as `outcome`: only an approval allows it.
    ///
    /// Only a [`DenyReason::ApprovalRequired`] denial changes, so an approval lifts no other verdict.
    #[must_use]
    pub(crate) fn resolved(self, outcome: ApprovalOutcome) -> Self {
        match self {
            Self::Deny {
                reason: DenyReason::ApprovalRequired,
                rule,
                attribution,
                resource,
            } => {
                if outcome.state == ApprovalState::Approved {
                    Self::Allow {
                        rule,
                        attribution,
                        resource,
                        would_deny: None,
                        approval: Some(Box::new(outcome)),
                    }
                } else {
                    Self::Deny {
                        reason: DenyReason::Approval(Box::new(outcome)),
                        rule,
                        attribution,
                        resource,
                    }
                }
            }
            other => other,
        }
    }

    /// The same verdict, naming `resource`.
    #[must_use]
    pub fn naming(self, resource: String) -> Self {
        match self {
            Self::Allow {
                rule,
                attribution,
                would_deny,
                approval,
                ..
            } => Self::Allow {
                rule,
                attribution,
                resource,
                would_deny,
                approval,
            },
            Self::Deny {
                reason,
                rule,
                attribution,
                ..
            } => Self::Deny {
                reason,
                rule,
                attribution,
                resource,
            },
        }
    }

    pub(crate) fn no_match() -> Self {
        Self::Deny {
            reason: DenyReason::NoMatch,
            rule: RuleId::default_deny(),
            attribution: Vec::new(),
            resource: String::new(),
        }
    }

    pub(crate) fn internal_fault() -> Self {
        Self::Deny {
            reason: DenyReason::InternalFault,
            rule: RuleId::default_deny(),
            attribution: Vec::new(),
            resource: String::new(),
        }
    }

    pub(crate) fn policy_pending() -> Self {
        Self::Deny {
            reason: DenyReason::PolicyPending,
            rule: RuleId::policy_pending(),
            attribution: Vec::new(),
            resource: String::new(),
        }
    }

    #[cfg(feature = "egress-adapter")]
    pub(crate) fn body_unreadable() -> Self {
        Self::Deny {
            reason: DenyReason::BodyUnreadable,
            rule: RuleId(RuleId::BODY_UNREADABLE.to_string()),
            attribution: Vec::new(),
            resource: String::new(),
        }
    }
}

/// Whether `forbids`, the rules that deny or would deny one call, are some and all carry `@approve`.
fn all_approvable(forbids: &[PolicyAttribution]) -> bool {
    !forbids.is_empty() && forbids.iter().all(|policy| policy.approve.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Log-only mode lets only a recorded policy denial through**: a body Box could not read
    /// still denies, as a pending or faulted call does.
    #[cfg(feature = "egress-adapter")]
    #[test]
    fn log_only_mode_does_not_let_an_unreadable_body_through() {
        for denied in [
            Decision::body_unreadable(),
            Decision::policy_pending(),
            Decision::internal_fault(),
        ] {
            assert!(
                !denied.clone().unenforced_when(true, true).is_allow(),
                "{denied:?}"
            );
        }
        assert!(forbidden().unenforced_when(true, true).is_allow());
    }

    fn forbidden() -> Decision {
        Decision::Deny {
            reason: DenyReason::Forbidden,
            rule: RuleId::default_deny(),
            attribution: Vec::new(),
            resource: String::new(),
        }
    }

    /// Only a recorded `forbid` or missing `permit` is let through, and only in log-only mode.
    #[test]
    fn only_a_recorded_policy_denial_is_let_through_and_only_in_log_only_mode() {
        for (denial, reason) in [
            (forbidden(), DenyReason::Forbidden),
            (Decision::no_match(), DenyReason::NoMatch),
        ] {
            assert_eq!(
                denial.clone().unenforced_when(true, true).would_deny(),
                Some(&reason)
            );
            assert_eq!(
                denial.clone().unenforced_when(false, true),
                denial,
                "enforce mode changes nothing"
            );
            assert_eq!(
                denial.clone().unenforced_when(true, false),
                denial,
                "a denial with no request id still denies"
            );
        }
        for held in [Decision::policy_pending(), Decision::internal_fault()] {
            assert_eq!(
                held.clone().unenforced_when(true, true),
                held,
                "a pending policy or a fault still denies"
            );
        }
    }

    /// A log-only rule's let-through stands only for a recorded request, in either box mode.
    #[test]
    fn a_log_only_rules_let_through_of_an_unrecorded_request_denies() {
        let Decision::Deny {
            rule, attribution, ..
        } = forbidden()
        else {
            panic!("forbidden() denies");
        };
        let let_through = Decision::Allow {
            rule,
            attribution,
            resource: String::new(),
            would_deny: Some(DenyReason::Forbidden),
            approval: None,
        };
        for log_only in [false, true] {
            assert_eq!(
                let_through.clone().unenforced_when(log_only, true),
                let_through,
                "a recorded let-through stands"
            );
            let refused = let_through.clone().unenforced_when(log_only, false);
            assert!(!refused.is_allow(), "an unrecorded let-through denies");
            assert_eq!(refused.would_deny(), None);
        }
    }

    fn rule(id: &str, approve: bool) -> PolicyAttribution {
        PolicyAttribution {
            token: format!("token-{id}"),
            rule: RuleId::from_engine(id.to_string()),
            annotation_id: Some(id.to_string()),
            description: None,
            source: None,
            approve: approve.then(|| Approvable {
                question: "ok?".to_string(),
                ttl: std::time::Duration::from_secs(120),
            }),
        }
    }

    fn forbidden_by(rules: Vec<PolicyAttribution>) -> Decision {
        Decision::Deny {
            reason: DenyReason::Forbidden,
            rule: rules[0].rule.clone(),
            attribution: rules,
            resource: String::new(),
        }
    }

    /// **A denial waits for an approver only when every determining forbid is approvable.**
    #[test]
    fn a_denial_waits_only_when_every_determining_forbid_is_approvable() {
        let waiting =
            forbidden_by(vec![rule("ask-a", true), rule("ask-b", true)]).awaiting_approval();
        assert!(waiting.requires_approval());
        let hard = forbidden_by(vec![rule("ask", true), rule("hard", false)]).awaiting_approval();
        assert_eq!(
            hard,
            forbidden_by(vec![rule("ask", true), rule("hard", false)])
        );
        assert!(
            !forbidden().awaiting_approval().requires_approval(),
            "no rule asks nothing"
        );
        assert!(!Decision::no_match().awaiting_approval().requires_approval());

        // Log-only lets the approvable denial through as a would-deny that would have asked.
        let trial = forbidden_by(vec![rule("ask", true)])
            .unenforced_when(true, true)
            .awaiting_approval();
        assert!(trial.is_allow());
        assert!(trial.would_approve());
        let refusing =
            forbidden_by(vec![rule("ask", true), rule("hard", false)]).unenforced_when(true, true);
        assert!(
            !refusing.would_approve(),
            "an un-annotated forbid would refuse"
        );
    }

    fn outcome(state: ApprovalState) -> ApprovalOutcome {
        ApprovalOutcome {
            id: "apr-1".to_string(),
            state,
            approver: Some("ana".to_string()),
        }
    }

    /// **An approval lifts only the denial that waited for it**, and every other ending refuses.
    #[test]
    fn an_approval_lifts_only_a_denial_that_waits_for_one() {
        let waiting = forbidden_by(vec![rule("ask", true)]).awaiting_approval();
        let approved = waiting.clone().resolved(outcome(ApprovalState::Approved));
        assert!(approved.is_allow());
        assert_eq!(
            approved.would_deny(),
            None,
            "an approval is not a let-through"
        );
        assert!(!approved.would_approve());
        assert_eq!(
            approved.approval().map(|outcome| outcome.state),
            Some(ApprovalState::Approved)
        );
        for state in [
            ApprovalState::Rejected,
            ApprovalState::Expired,
            ApprovalState::Unavailable,
            ApprovalState::Abandoned,
            ApprovalState::Superseded,
        ] {
            let refused = waiting.clone().resolved(outcome(state));
            assert!(!refused.is_allow(), "{state:?}");
            assert_eq!(refused.approval().map(|outcome| outcome.state), Some(state));
        }
        let hard = forbidden_by(vec![rule("hard", false)]);
        assert_eq!(
            hard.clone().resolved(outcome(ApprovalState::Approved)),
            hard,
            "an approval never lifts a hard forbid"
        );
    }
}
