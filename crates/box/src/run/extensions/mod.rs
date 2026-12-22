//! The extensions of one run: host programs that speak the extension protocol with the box, and
//! observe its decisions without changing one (docs/user/enterprise-extension.md).
//!
//! | Module | Owns |
//! |---|---|
//! | [`capability`] | the [`Capability`](capability::Capability) trait, `initialize` negotiation, and the JSON-RPC errors |
//! | [`session`] | one extension's process, control channel, handshake, and dispatch |
//! | [`data`] | fd 3: the bounded frame queues that never wait, and their writer |
//! | [`feed`] | the `feed` capability: decision and control frames |
//! | [`approval`] | the `approval` capability: held calls and the one answer each takes |
//! | [`ingress_tap`] | the `ingress` capability: each inbound HTTP request and its response head |
//! | [`context`] | the `context` capability: headers the box sets on egress routes, and the inbound headers withheld from the agent |
//! | [`egress_tap`] | the `egress` capability: each exchange the gateway relays to a tapped host |
//! | [`tap`] | what the two taps share: frame rendering, headers, and host patterns |
//! | [`programs`] | startup: the checked programs, their disclosure, and the left-out extensions |

pub(crate) mod approval;
pub(crate) mod capability;
pub(crate) mod context;
pub(crate) mod data;
pub(crate) mod egress_tap;
pub(crate) mod feed;
pub(crate) mod ingress_tap;
pub(crate) mod policy_sources;
pub(crate) mod programs;
pub(crate) mod session;
pub(crate) mod tap;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use telemetry::{ControlOperation, ControlRecord, ObservedRecord};

use crate::error::{BoxError, ExtensionError};
use capability::Capability;
use session::{Launch, Registry, Session};

pub(crate) use programs::ExtensionPrograms;

/// The longest an extension may take from its spawn to `initialized`.
pub(crate) const START_DEADLINE: Duration = Duration::from_secs(30);

/// The longest the box waits for an extension to exit once it is told to stop.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// The longest fd 3 may take to write what it holds when an extension stops.
const DATA_GRACE: Duration = Duration::from_secs(2);

/// The longest an extension that did not start may take to read why and exit before it is killed.
const REFUSAL_GRACE: Duration = Duration::from_secs(1);

/// Where the hub writes its control records: the run's collector, or a test's list.
pub(crate) type ControlSink = Arc<dyn Fn(ControlRecord) + Send + Sync>;

/// The extensions of one run, one per box, shared by everything that reaches them.
pub(crate) struct ExtensionHub {
    registry: Arc<Registry>,
    feed: Arc<feed::Feed>,
    policy: Arc<policy_sources::PolicyDoor>,
    approvals: Arc<approval::Approvals>,
    ingress: Arc<ingress_tap::IngressTap>,
    egress: Arc<egress_tap::EgressTap>,
    context: Arc<context::ContextDoor>,
    controls: ControlSink,
    sessions: Mutex<Vec<Arc<Session>>>,
    /// The task that watches each started extension, which a stop awaits.
    watchers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Set once the box stops its extensions, so a stop is reported once, as the box's own.
    stopping: AtomicBool,
}

impl ExtensionHub {
    /// The hub of the box `id` named `name`, with every capability this box implements, writing its
    /// control records to `controls`.
    pub(crate) fn new(id: &str, name: &str, run: &str, controls: ControlSink) -> Arc<Self> {
        let hub = Arc::new_cyclic(|hub| {
            let feed = Arc::new(feed::Feed::default());
            let policy = Arc::new(policy_sources::PolicyDoor::default());
            let approvals = Arc::new(approval::Approvals::new(
                std::sync::Weak::clone(hub),
                Arc::clone(&controls),
            ));
            let ingress = Arc::new(ingress_tap::IngressTap::new());
            let egress = Arc::new(egress_tap::EgressTap::new());
            let context = Arc::new(context::ContextDoor::new(
                context::KeyedDigest::new(),
                Arc::clone(&controls),
            ));
            let capabilities: Vec<Arc<dyn Capability>> = vec![
                Arc::clone(&feed) as Arc<dyn Capability>,
                Arc::clone(&policy) as Arc<dyn Capability>,
                Arc::clone(&approvals) as Arc<dyn Capability>,
                Arc::clone(&ingress) as Arc<dyn Capability>,
                Arc::clone(&egress) as Arc<dyn Capability>,
                Arc::clone(&context) as Arc<dyn Capability>,
            ];
            Self {
                registry: Arc::new(Registry {
                    box_info: json!({
                        "id": id,
                        "name": name,
                        "run": run,
                        "version": env!("CARGO_PKG_VERSION"),
                    }),
                    capabilities,
                }),
                feed,
                policy,
                approvals,
                ingress,
                egress,
                context,
                controls,
                sessions: Mutex::new(Vec::new()),
                watchers: Mutex::new(Vec::new()),
                stopping: AtomicBool::new(false),
            }
        });
        // The context hands withheld headers to the extension when it is granted `context`.
        let reach = Arc::downgrade(&hub);
        hub.context.hand_off_to(Box::new(move |params| {
            reach.upgrade().map_or(0, |hub| {
                hub.broadcast_to(context::CONTEXT, context::NEEDED, params)
            })
        }));
        hub
    }

    /// The hub of a run with extensions, writing its control records to `collector`, which gives
    /// the feed a copy of each decision and control record as it stores them.
    pub(crate) fn for_run(
        programs: &ExtensionPrograms,
        id: &str,
        name: &str,
        collector: &Arc<telemetry::Collector>,
    ) -> Result<Option<Arc<Self>>, BoxError> {
        if programs.is_empty() {
            return Ok(None);
        }
        let recording = Arc::clone(collector);
        let hub = Self::new(
            id,
            name,
            collector.run_id(),
            Arc::new(move |record| recording.control(record)),
        );
        let feed = Arc::clone(&hub.feed);
        let observing = collector.observe_records(Arc::new(move |record: &ObservedRecord<'_>| {
            feed.offer(record);
        }));
        if !observing {
            return Err(ExtensionError::Start {
                name: "feed".to_string(),
                reason: "another observer already holds the run's records".to_string(),
            }
            .into());
        }
        Ok(Some(hub))
    }

    /// Serve the `policy` capability over `sources` from now on.
    pub(crate) fn attach_policy(&self, sources: policy_sources::PolicySources) {
        self.policy.attach(sources);
    }

    /// Stop serving the `policy` capability, so the engine closes with the run that opened it.
    pub(crate) fn detach_policy(&self) {
        self.policy.detach();
    }

    /// The tap an HTTP ingress reports each request to.
    pub(crate) fn ingress_tap(&self) -> Arc<dyn ingress::Tap> {
        Arc::clone(&self.ingress) as Arc<dyn ingress::Tap>
    }

    /// The tap the egress gateway hands each exchange to a tapped host, stamping each from the
    /// run's `invocations`.
    pub(crate) fn exchange_tap(
        &self,
        invocations: Arc<ingress::Invocations>,
    ) -> Arc<dyn egress_gateway::ExchangeTap> {
        self.egress.read_invocations(invocations);
        Arc::clone(&self.egress) as Arc<dyn egress_gateway::ExchangeTap>
    }

    /// Where the gateway holds a call an `@approve` rule waits on, naming the one request of the
    /// run's `invocations` open as it is held.
    pub(crate) fn approval_gate(
        &self,
        invocations: Arc<ingress::Invocations>,
    ) -> Arc<dyn egress_gateway::ApprovalGate> {
        self.approvals.read_invocations(invocations);
        Arc::new(approval::ApprovalHold(Arc::clone(&self.approvals)))
    }

    /// The run's approvals, which the box closes before it stops its gateway.
    pub(crate) fn approvals(&self) -> Arc<approval::Approvals> {
        Arc::clone(&self.approvals)
    }

    /// The context headers the egress gateway sets on each request, choosing an invocation's value
    /// from the run's `invocations`.
    pub(crate) fn context(
        &self,
        invocations: Arc<ingress::Invocations>,
    ) -> Arc<dyn egress_gateway::ContextCapability> {
        self.context.read_invocations(invocations);
        Arc::clone(&self.context) as Arc<dyn egress_gateway::ContextCapability>
    }

    /// Where an HTTP ingress hands the headers it withholds from the agent.
    pub(crate) fn withheld(&self) -> Arc<dyn ingress::Withheld> {
        Arc::clone(&self.context) as Arc<dyn ingress::Withheld>
    }

    /// Refuse every context item that names one of `headers`, the headers a configured credential
    /// places, from before the extension starts.
    pub(crate) fn reserve_context_headers(&self, headers: impl IntoIterator<Item = String>) {
        self.context.reserve(headers);
    }

    /// Queue the notification `method` to each running extension granted `capability`, without
    /// waiting; answer how many took it.
    pub(crate) fn broadcast_to(&self, capability: &str, method: &str, params: &Value) -> usize {
        self.running()
            .iter()
            .filter(|session| session.peer().is_granted(capability))
            .filter(|session| session.peer().notify(method, params.clone()))
            .count()
    }

    /// Queue the notification `method` to each running extension granted `capability` without
    /// waiting; answer the name of each that took it.
    pub(crate) fn notify_granted(
        &self,
        capability: &str,
        method: &str,
        params: &Value,
    ) -> Vec<String> {
        self.running()
            .iter()
            .filter(|session| session.peer().is_granted(capability))
            .filter(|session| session.peer().notify(method, params.clone()))
            .map(|session| session.name.clone())
            .collect()
    }

    /// The name of each running extension granted `capability`.
    pub(crate) fn granted_to(&self, capability: &str) -> Vec<String> {
        self.running()
            .iter()
            .filter(|session| session.peer().is_granted(capability))
            .map(|session| session.name.clone())
            .collect()
    }

    /// Queue the notification `method` to each running extension without waiting; answer how
    /// many took it.
    pub(crate) fn broadcast(&self, method: &str, params: &Value) -> usize {
        self.running()
            .iter()
            .filter(|session| session.peer().notify(method, params.clone()))
            .count()
    }

    fn running(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .map(|sessions| sessions.clone())
            .unwrap_or_default()
    }

    /// Start the box's extension and wait for `initialized` until `deadline`, refusing the run when
    /// a required one does not start.
    pub(crate) async fn start(
        self: &Arc<Self>,
        launch: Launch,
        deadline: Duration,
    ) -> Result<(), BoxError> {
        let started = self.start_one(launch, deadline).await;
        // The workload starts next, so every header the box owns is declared by now.
        self.context.seal();
        started
    }

    async fn start_one(
        self: &Arc<Self>,
        launch: Launch,
        deadline: Duration,
    ) -> Result<(), BoxError> {
        let (session, reason) = match Session::spawn(&launch, Arc::clone(&self.registry)) {
            Ok(session) => match tokio::time::timeout(deadline, session.running()).await {
                Ok(Ok(())) => {
                    self.started(session);
                    return Ok(());
                }
                Ok(Err(reason)) => (Some(session), reason),
                Err(_) => (
                    Some(session),
                    format!("it did not send `initialized` within {deadline:?}"),
                ),
            },
            Err(reason) => (None, reason),
        };
        if let Some(session) = session {
            session.claim_report();
            // The extension may read the answer that says why, then exit on its own.
            session.peer().close_control();
            session
                .exited_by(tokio::time::Instant::now() + REFUSAL_GRACE)
                .await;
            session.finish(reason.clone());
            self.forget(&session);
            close_data(&session).await;
        }
        (self.controls)(ControlRecord::refused(
            ControlOperation::ExtensionStopped,
            &launch.name,
            &reason,
        ));
        if launch.required {
            return Err(ExtensionError::Start {
                name: launch.name,
                reason,
            }
            .into());
        }
        ::diagnostics::diag!(
            B0901,
            "[enterprise-extension.{}] did not start, and the box continues without it: {reason}",
            launch.name
        );
        Ok(())
    }

    /// Record that `session` started, and watch it for the rest of the run.
    fn started(self: &Arc<Self>, session: Arc<Session>) {
        let peer = session.peer();
        let granted = if peer.granted().is_empty() {
            "none".to_string()
        } else {
            peer.granted().join(", ")
        };
        let refused: Vec<String> = peer
            .refused()
            .iter()
            .map(|(capability, reason)| format!("{capability} ({reason})"))
            .collect();
        ::diagnostics::diag!(
            B0217,
            "[enterprise-extension.{}] started; granted: {granted}{}",
            session.name,
            if refused.is_empty() {
                String::new()
            } else {
                format!("; refused: {}", refused.join(", "))
            }
        );
        (self.controls)(
            ControlRecord::completed(ControlOperation::ExtensionStarted, &session.name)
                .digested(&session.program_sha256)
                .detailed(&format!("granted: {granted}")),
        );
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.push(Arc::clone(&session));
        }
        let hub = Arc::downgrade(self);
        let watcher = tokio::spawn(async move {
            let reason = session.stopped().await;
            let Some(hub) = hub.upgrade() else {
                return;
            };
            if hub.stopping.load(Ordering::SeqCst) || !session.claim_report() {
                return;
            }
            // An extension that broke the protocol may still run.
            session.finish(reason.clone());
            let losses = hub.forget(&session);
            close_data(&session).await;
            let reason = with_losses(reason, losses.total());
            ::diagnostics::diag!(
                B0901,
                "[enterprise-extension.{}] stopped while the box ran, and the box continues without it: \
                 {reason}",
                session.name
            );
            (hub.controls)(ControlRecord::refused(
                ControlOperation::ExtensionStopped,
                &session.name,
                &reason,
            ));
        });
        if let Ok(mut watchers) = self.watchers.lock() {
            watchers.push(watcher);
        }
    }

    /// Drop what each capability holds for `session`, and keep the loss counters of its
    /// subscriptions, which are final once its fd 3 is closed.
    fn forget(&self, session: &Session) -> feed::Losses {
        let losses = self.feed.losses_of(&session.name);
        for capability in &self.registry.capabilities {
            capability.stopped(session.peer());
        }
        losses
    }

    /// Stop the extension: `box/stopping`, stdin and fd 3 closed, then up to 5 s to exit before its
    /// process group is killed.
    pub(crate) async fn stop(&self) {
        // No held call goes ahead once the box stops.
        self.approvals.close();
        self.broadcast("box/stopping", &json!({}));
        self.stopping.store(true, Ordering::SeqCst);
        let sessions = self
            .sessions
            .lock()
            .map(|mut sessions| std::mem::take(&mut *sessions))
            .unwrap_or_default();
        // A session that stopped while the box ran was reported by its watcher.
        let sessions: Vec<Arc<Session>> = sessions
            .into_iter()
            .filter(|session| session.claim_report())
            .collect();
        let mut stopped = Vec::with_capacity(sessions.len());
        for session in &sessions {
            session.peer().close_control();
            let earlier = match session.phase() {
                session::Phase::Stopped(reason) => Some(reason),
                _ => None,
            };
            stopped.push((earlier, self.forget(session)));
        }
        let watchers = self
            .watchers
            .lock()
            .map(|mut watchers| std::mem::take(&mut *watchers))
            .unwrap_or_default();
        let closing: Vec<_> = sessions
            .iter()
            .map(|session| {
                let peer = Arc::clone(session.peer());
                tokio::task::spawn_blocking(move || peer.close_data(DATA_GRACE))
            })
            .collect();
        for closed in closing {
            let _ = closed.await;
        }
        let until = tokio::time::Instant::now() + STOP_GRACE;
        for (session, (earlier, losses)) in sessions.iter().zip(stopped) {
            let lost = losses.total();
            let exited = session.exited_by(until).await;
            session.finish("the box stopped");
            if !exited {
                session
                    .exited_by(tokio::time::Instant::now() + STOP_GRACE)
                    .await;
            }
            let detail = match (earlier, exited) {
                (Some(reason), _) => format!("the box stopped; {reason}"),
                (None, true) => "the box stopped".to_string(),
                (None, false) => format!(
                    "the box stopped; it was killed after {} s",
                    STOP_GRACE.as_secs()
                ),
            };
            (self.controls)(
                ControlRecord::completed(ControlOperation::ExtensionStopped, &session.name)
                    .detailed(&with_losses(detail, lost)),
            );
        }
        // A watcher that took the report of a stop just before this one writes its record now,
        // so every record precedes the drain that follows.
        for watcher in watchers {
            let _ = watcher.await;
        }
    }
}

/// End `session`'s fd 3 once it wrote what it holds, off the runtime's workers.
async fn close_data(session: &Session) {
    let peer = Arc::clone(session.peer());
    let _ = tokio::task::spawn_blocking(move || peer.close_data(DATA_GRACE)).await;
}

/// `text`, then how many frames were lost when there were any.
fn with_losses(text: String, lost: u64) -> String {
    if lost == 0 {
        text
    } else {
        format!("{text}; {lost} feed frames were lost")
    }
}

#[cfg(test)]
mod tests;
