//! The `approval` capability: the box asks the extension granted it to answer a held call.
//!
//! | Item | Role |
//! |---|---|
//! | [`Approvals`] | each approval still waiting, by id, and the one place an answer resolves it |
//! | [`ApprovalHold`] | the gateway's view of [`Approvals`], as its `ApprovalGate` |

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Instant, SystemTime};

use egress_gateway::{ApprovalGate, ApprovalTicket, ApprovalVerdict, ApprovalWait};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::capability::{Capability, RpcError, code};
use super::session::Peer;
use super::{ControlSink, ExtensionHub};
use telemetry::{ControlOperation, ControlRecord};

/// The capability's name, which `initialize` grants.
pub(crate) const APPROVAL: &str = "approval";

/// The method that answers one approval.
const ANSWER: &str = "approval/answer";

/// The notification that asks for one approval.
const REQUEST: &str = "approval/request";

/// The JSON-RPC code of an answer the box refuses.
pub(crate) const ANSWER_REFUSED: i64 = -33003;

/// The longest approver name, in bytes.
const MAXIMUM_APPROVER_BYTES: usize = 256;

/// Every approval still waiting for an answer.
pub(crate) struct Approvals {
    hub: Weak<ExtensionHub>,
    /// The run's open invocations, which the run hands over once its registry exists.
    invocations: std::sync::OnceLock<Arc<ingress::Invocations>>,
    controls: ControlSink,
    pending: Mutex<HashMap<String, Pending>>,
    /// Set once the box stops, after which every approval ends unavailable.
    closed: AtomicBool,
}

/// Why an approval asked for while the box stops is refused.
const STOPPING: &str = "the box is stopping";

/// One approval still waiting.
struct Pending {
    answer: oneshot::Sender<ApprovalVerdict>,
    /// The extensions it was sent to, which alone may answer it.
    asked: BTreeSet<String>,
}

/// The parameters of `approval/answer`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerApproval {
    id: String,
    decision: Answer,
    approver: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Answer {
    Allow,
    Deny,
}

impl Approvals {
    /// The approvals of the run whose extensions `hub` holds, writing records to `controls`.
    pub(crate) fn new(hub: Weak<ExtensionHub>, controls: ControlSink) -> Self {
        Self {
            hub,
            invocations: std::sync::OnceLock::new(),
            controls,
            pending: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        }
    }

    /// Read the run's open `invocations` from now on.
    pub(crate) fn read_invocations(&self, invocations: Arc<ingress::Invocations>) {
        let _ = self.invocations.set(invocations);
    }

    /// End every approval still waiting as unavailable, and each one asked for later too, so a
    /// stopping box denies every held call and none goes ahead on a late answer.
    pub(crate) fn close(&self) {
        let Ok(mut pending) = self.pending.lock() else {
            self.closed.store(true, Ordering::SeqCst);
            return;
        };
        self.closed.store(true, Ordering::SeqCst);
        for (_, waiting) in pending.drain() {
            // A wait that already went away has nothing left to end.
            let _ = waiting.answer.send(ApprovalVerdict::Unavailable);
        }
    }

    /// Ask each extension granted `approval` about `ticket`, and wait for the first answer, the
    /// ticket's deadline, or the last asked extension to stop.
    async fn wait(self: Arc<Self>, ticket: ApprovalTicket) -> ApprovalVerdict {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + ticket.ttl;
        let expires_at = rfc3339(SystemTime::now() + ticket.ttl);
        let (answer, answered) = oneshot::channel();
        let hub = self.hub.upgrade();
        // Registered, with each extension it is about to be sent to, before it is sent, so an
        // answer that arrives at once finds it.
        let granted: BTreeSet<String> = hub
            .as_ref()
            .map(|hub| hub.granted_to(APPROVAL).into_iter().collect())
            .unwrap_or_default();
        // Checked under the lock `close` takes, so no wait begins once the box is stopping.
        let stopping = match self.pending.lock() {
            Ok(mut pending) if !self.closed.load(Ordering::SeqCst) => {
                pending.insert(
                    ticket.id.clone(),
                    Pending {
                        answer,
                        asked: granted,
                    },
                );
                false
            }
            _ => true,
        };
        if stopping {
            (self.controls)(ControlRecord::refused(
                ControlOperation::ApprovalRequested,
                &ticket.id,
                STOPPING,
            ));
            self.resolved(&ticket.id, &ApprovalVerdict::Unavailable, started, None);
            return ApprovalVerdict::Unavailable;
        }
        let mut removal = Removal {
            approvals: &self,
            id: &ticket.id,
            started,
            invocation: None,
            ended: false,
        };
        let mut params = json!({
            "id": ticket.id,
            "action": ticket.action,
            "resource": ticket.resource,
            "rule_id": ticket.rule_id,
            "question": ticket.question,
            "input": ticket.input,
            "expires_at": expires_at,
        });
        // The inbound request open as the call is held, from the ingress registry alone, when
        // exactly one is: the request, both of its records, and the call's final decision name it.
        let invocation = self.invocations.get().and_then(|open| open.only());
        if let Some(invocation) = &invocation {
            params["invocation"] = Value::String(invocation.clone());
        }
        removal.invocation.clone_from(&invocation);
        let asked = hub
            .map(|hub| hub.notify_granted(APPROVAL, REQUEST, &params))
            .unwrap_or_default();
        let detail = format!(
            "{} on {}; rule {}; expires {expires_at}",
            ticket.action, ticket.resource, ticket.rule_id
        );
        if asked.is_empty() {
            (self.controls)(stamped(
                ControlRecord::refused(
                    ControlOperation::ApprovalRequested,
                    &ticket.id,
                    "no running extension holds the approval capability",
                )
                .detailed(&detail),
                invocation.as_deref(),
            ));
            removal.ended = true;
            drop(removal);
            self.resolved(
                &ticket.id,
                &ApprovalVerdict::Unavailable,
                started,
                invocation.as_deref(),
            );
            return ApprovalVerdict::Unavailable;
        }
        // An extension whose queue was full never heard of it, so it may not answer it.
        if let Ok(mut pending) = self.pending.lock()
            && let Some(waiting) = pending.get_mut(&ticket.id)
        {
            waiting.asked.retain(|name| asked.contains(name));
        }
        (self.controls)(stamped(
            ControlRecord::completed(ControlOperation::ApprovalRequested, &ticket.id)
                .detailed(&format!("{detail}; asked {}", asked.join(", "))),
            invocation.as_deref(),
        ));
        let verdict = match tokio::time::timeout_at(deadline, answered).await {
            Ok(Ok(verdict)) => verdict,
            // Every asked extension stopped, or the box is stopping.
            Ok(Err(_)) => ApprovalVerdict::Unavailable,
            Err(_) => ApprovalVerdict::Expired,
        };
        removal.ended = true;
        drop(removal);
        self.resolved(&ticket.id, &verdict, started, invocation.as_deref());
        verdict
    }

    /// Record how approval `id`, asked while `invocation` was open, ended `started` ago.
    fn resolved(
        &self,
        id: &str,
        verdict: &ApprovalVerdict,
        started: Instant,
        invocation: Option<&str>,
    ) {
        let latency = format!("latency {} ms", started.elapsed().as_millis());
        let record = match verdict {
            ApprovalVerdict::Approved { approver } => {
                ControlRecord::completed(ControlOperation::ApprovalResolved, id)
                    .detailed(&format!("approved; approver {approver}; {latency}"))
            }
            ApprovalVerdict::Rejected { approver } => {
                ControlRecord::refused(ControlOperation::ApprovalResolved, id, "rejected")
                    .detailed(&format!("approver {approver}; {latency}"))
            }
            ApprovalVerdict::Expired => {
                ControlRecord::refused(ControlOperation::ApprovalResolved, id, "expired")
                    .detailed(&latency)
            }
            ApprovalVerdict::Abandoned => {
                ControlRecord::refused(ControlOperation::ApprovalResolved, id, "abandoned")
                    .detailed(&latency)
            }
            _ => ControlRecord::refused(ControlOperation::ApprovalResolved, id, "unavailable")
                .detailed(&latency),
        };
        (self.controls)(stamped(record, invocation));
    }

    /// Resolve approval `request.id` with `peer`'s answer, once, while it still waits.
    fn answer(&self, peer: &Peer, request: AnswerApproval) -> Result<Value, RpcError> {
        if request.approver.is_empty() || request.approver.len() > MAXIMUM_APPROVER_BYTES {
            return Err(RpcError::invalid_params(format!(
                "{ANSWER}: `approver` is 1 to {MAXIMUM_APPROVER_BYTES} bytes"
            )));
        }
        let refused = |reason: &str| {
            RpcError::new(
                ANSWER_REFUSED,
                format!("{ANSWER}: approval {:?} {reason}", request.id),
            )
        };
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| refused("cannot be answered: the approvals lock is poisoned"))?;
        // Only an extension the approval was sent to may answer it.
        if !pending
            .get(&request.id)
            .is_some_and(|waiting| waiting.asked.contains(peer.name()))
        {
            return Err(refused(
                "is unknown, already answered, or expired, or was not sent to this extension",
            ));
        }
        let waiting = pending
            .remove(&request.id)
            .ok_or_else(|| refused("is unknown"))?;
        drop(pending);
        let verdict = match request.decision {
            Answer::Allow => ApprovalVerdict::Approved {
                approver: request.approver,
            },
            Answer::Deny => ApprovalVerdict::Rejected {
                approver: request.approver,
            },
        };
        // A wait that went away between the lookup and here already ended without an approval.
        waiting
            .answer
            .send(verdict)
            .map_err(|_| refused("is no longer waiting"))?;
        Ok(json!({}))
    }

    /// How many approvals still wait, for tests.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.pending
            .lock()
            .map(|pending| pending.len())
            .unwrap_or(0)
    }
}

/// `record`, naming `invocation` when one was open.
fn stamped(record: ControlRecord, invocation: Option<&str>) -> ControlRecord {
    match invocation {
        Some(invocation) => record.in_invocation(invocation),
        None => record,
    }
}

/// `time` in RFC 3339, UTC, with nanoseconds.
fn rfc3339(time: SystemTime) -> String {
    let since = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = i64::try_from(since.as_secs()).unwrap_or(i64::MAX);
    let (year, month, day, hour, minute, second) =
        crate::run::broker::python::clock::civil_from_unix(seconds);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z",
        since.subsec_nanos()
    )
}

/// Takes one approval out of the waiting set when its wait ends, and records one the gateway
/// dropped first as withdrawn.
struct Removal<'a> {
    approvals: &'a Approvals,
    id: &'a str,
    started: Instant,
    invocation: Option<String>,
    ended: bool,
}

impl Drop for Removal<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.approvals.pending.lock() {
            pending.remove(self.id);
        }
        if !self.ended {
            let latency = format!("latency {} ms", self.started.elapsed().as_millis());
            (self.approvals.controls)(stamped(
                ControlRecord::refused(ControlOperation::ApprovalResolved, self.id, "withdrawn")
                    .detailed(&latency),
                self.invocation.as_deref(),
            ));
        }
    }
}

/// The gateway's view of [`Approvals`].
pub(crate) struct ApprovalHold(pub(crate) Arc<Approvals>);

impl ApprovalGate for ApprovalHold {
    fn wait(&self, ticket: ApprovalTicket) -> ApprovalWait {
        Box::pin(Arc::clone(&self.0).wait(ticket))
    }
}

#[async_trait::async_trait]
impl Capability for Approvals {
    fn name(&self) -> &'static str {
        APPROVAL
    }

    fn answers(&self, method: &str) -> bool {
        method.starts_with("approval/")
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        if method != ANSWER {
            return Err(RpcError::new(
                code::METHOD_NOT_FOUND,
                format!("the approval capability has no method `{method}`"),
            ));
        }
        let request: AnswerApproval = serde_json::from_value(params)
            .map_err(|error| RpcError::invalid_params(format!("{ANSWER}: {error}")))?;
        self.answer(peer, request)
    }

    /// `peer` can no longer answer: an approval only it was asked ends unavailable.
    fn stopped(&self, peer: &Peer) {
        let Ok(mut pending) = self.pending.lock() else {
            return;
        };
        let orphaned: Vec<String> = pending
            .iter_mut()
            .filter_map(|(id, waiting)| {
                (waiting.asked.remove(peer.name()) && waiting.asked.is_empty()).then(|| id.clone())
            })
            .collect();
        for id in orphaned {
            if let Some(waiting) = pending.remove(&id) {
                // A wait that already went away has nothing left to end.
                let _ = waiting.answer.send(ApprovalVerdict::Unavailable);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_states_utc_with_nanoseconds() {
        let time = SystemTime::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 5);
        assert_eq!(rfc3339(time), "2023-11-14T22:13:20.000000005Z");
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000000Z"
        );
    }
}
