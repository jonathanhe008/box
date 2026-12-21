//! Holding one outbound call for an approver.
//!
//! | Item | Role |
//! |---|---|
//! | [`Claim`] | an interceptor's answer: a permit, or a call held for an approver |
//! | [`HeldEffect`] | one held call, which its verdict resolves exactly once |
//! | [`ApprovalTicket`] | what the approver is asked about the held call |
//! | [`ApprovalVerdict`] | how the wait for an approver ended |
//! | [`ApprovalGate`] | where the gateway waits for that verdict |

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use crate::EffectPermit;

/// What an interceptor's [`claim`](crate::EffectInterceptor::claim) answers for one effect.
pub enum Claim {
    /// The effect may go ahead.
    Permit(Box<dyn EffectPermit>),
    /// The effect waits for an approver; nothing reaches the upstream until it is resolved.
    Held(Box<dyn HeldEffect>),
}

/// One call an interceptor holds for an approver, decided once; only its verdict resolves it.
pub trait HeldEffect: Send {
    /// What the approver is asked.
    fn ticket(&self) -> &ApprovalTicket;

    /// The permit an approval grants, or the refusal any other verdict ends in.
    fn resolve(self: Box<Self>, verdict: ApprovalVerdict) -> io::Result<Box<dyn EffectPermit>>;
}

/// What an approver is asked about one held call.
#[derive(Clone, PartialEq)]
pub struct ApprovalTicket {
    /// The approval's id, unique in this process.
    pub id: String,
    /// The action the held call names, such as `notes::Action::"delete"`.
    pub action: String,
    /// The resource the held call names, as the decision log spells it.
    pub resource: String,
    /// The rule that asks for the approval, by its `@id` or its engine identifier.
    pub rule_id: String,
    /// The question, with each placeholder filled by a quoted value of the workload's.
    pub question: String,
    /// The held call's input, as the rule reads it in `context.input`.
    pub input: serde_json::Value,
    /// How long the call is held for an answer.
    pub ttl: Duration,
}

impl std::fmt::Debug for ApprovalTicket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The input and the question it fills are the workload's request; they stay out of logs.
        formatter
            .debug_struct("ApprovalTicket")
            .field("id", &self.id)
            .field("action", &self.action)
            .field("rule_id", &self.rule_id)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

/// How the wait for an approver of one held call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalVerdict {
    /// An approver allowed the call.
    Approved {
        /// Who allowed it, as the answering extension named them.
        approver: String,
    },
    /// An approver denied the call.
    Rejected {
        /// Who denied it, as the answering extension named them.
        approver: String,
    },
    /// No answer arrived within the ticket's time to live.
    Expired,
    /// Nothing could answer the call.
    Unavailable,
    /// The workload closed its connection before an answer arrived.
    Abandoned,
}

/// The future one [`ApprovalGate::wait`] returns.
pub type ApprovalWait = Pin<Box<dyn Future<Output = ApprovalVerdict> + Send + 'static>>;

/// Where a gateway waits for the approver of one held call; the wait ends by the ticket's time to
/// live, and dropping it stops the asking.
pub trait ApprovalGate: Send + Sync {
    /// Ask for an approval of `ticket`, and resolve once it is answered or can no longer be.
    fn wait(&self, ticket: ApprovalTicket) -> ApprovalWait;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tickets_debug_leaves_out_its_input_and_question() {
        let ticket = ApprovalTicket {
            id: "apr-1".to_string(),
            action: "notes::Action::\"delete\"".to_string(),
            resource: "notes/delete".to_string(),
            rule_id: "ask-delete".to_string(),
            question: "Delete note \"secret-looking\"?".to_string(),
            input: serde_json::json!({"id": 7, "token": "secret-looking"}),
            ttl: Duration::from_secs(120),
        };
        let text = format!("{ticket:?}");
        assert!(!text.contains("secret-looking"), "{text}");
    }
}
