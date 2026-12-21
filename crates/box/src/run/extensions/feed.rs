//! The `feed` capability: a copy of each decision and control record, as stored, filtered per
//! subscription, on the subscriber's fd 3.
//!
//! | Item | Role |
//! |---|---|
//! | [`Feed`] | the subscriptions of every extension, and the one place a record is offered to them |
//! | `Subscription` | one `feed/subscribe`: its kinds, its filter, and its bounded queue |

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::Deserialize;
use serde_json::Value;
use telemetry::{ControlOperation, DecisionRecord, ObservedRecord};

use super::capability::{Capability, RpcError};
use super::data::{DEFAULT_QUEUE_FRAMES, FrameQueue, MAXIMUM_QUEUE_FRAMES};
use super::session::Peer;

/// The method that opens a subscription.
const SUBSCRIBE: &str = "feed/subscribe";

/// The most subscriptions one extension may hold.
const MAXIMUM_SUBSCRIPTIONS: usize = 16;

/// The longest subscription id, in bytes.
const MAXIMUM_ID_BYTES: usize = 64;

/// The subscriptions of every extension of one run.
#[derive(Default)]
pub(crate) struct Feed {
    subscriptions: RwLock<Arc<Vec<Arc<Subscription>>>>,
    /// Whether any subscription exists, so a run with none pays one load per record.
    any: AtomicBool,
    /// The latest `policy_installed` record, which each new control subscription gets first, so
    /// an extension that starts after the policy opened learns its digest.
    installed: Mutex<Option<String>>,
}

/// One `feed/subscribe` of one extension.
struct Subscription {
    owner: String,
    /// The id as JSON, as each frame's `sub` repeats it.
    id: String,
    decisions: bool,
    controls: bool,
    filter: Filter,
    queue: FrameQueue,
}

/// The parameters of `feed/subscribe`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Subscribe {
    id: Value,
    kinds: Vec<Kind>,
    #[serde(default)]
    filter: Filter,
    #[serde(default)]
    queue: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Decision,
    Control,
}

/// Which decisions one subscription receives; an absent field admits every decision.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    verdict: Option<Verdict>,
    enforced: Option<bool>,
    action_prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Allow,
    Deny,
}

impl Filter {
    fn admits(&self, record: &DecisionRecord) -> bool {
        self.verdict
            .is_none_or(|verdict| (verdict == Verdict::Allow) == record.permitted())
            && self
                .enforced
                .is_none_or(|enforced| enforced == record.enforced())
            && self
                .action_prefix
                .as_deref()
                .is_none_or(|prefix| record.action().starts_with(prefix))
    }
}

impl Subscription {
    fn admits(&self, observed: &ObservedRecord<'_>) -> bool {
        match observed.decision() {
            Some(decision) => self.decisions && self.filter.admits(decision),
            None => self.controls,
        }
    }
}

impl Feed {
    fn snapshot(&self) -> Option<Arc<Vec<Arc<Subscription>>>> {
        if !self.any.load(Ordering::Acquire) {
            return None;
        }
        self.subscriptions.read().ok().map(|held| Arc::clone(&held))
    }

    /// Offer `observed` to each subscription that admits it, without waiting.
    pub(crate) fn offer(&self, observed: &ObservedRecord<'_>) {
        let mut rendered: Option<Option<String>> = None;
        if observed.control_operation() == Some(ControlOperation::PolicyInstalled) {
            let record = observed.otlp_json();
            if let (Some(text), Ok(mut installed)) = (&record, self.installed.lock()) {
                *installed = Some(text.clone());
            }
            rendered = Some(record);
        }
        let Some(subscriptions) = self.snapshot() else {
            return;
        };
        for subscription in subscriptions.iter() {
            if !subscription.admits(observed) {
                continue;
            }
            match rendered.get_or_insert_with(|| observed.otlp_json()) {
                Some(record) => {
                    subscription
                        .queue
                        .offer(|seq, lost| frame(&subscription.id, seq, lost, record));
                }
                None => subscription.queue.lose(),
            }
        }
    }

    fn subscribe(&self, peer: &Peer, params: Value) -> Result<Value, RpcError> {
        let request: Subscribe = serde_json::from_value(params)
            .map_err(|error| RpcError::invalid_params(format!("{SUBSCRIBE}: {error}")))?;
        let id = match &request.id {
            Value::String(text) if !text.is_empty() && text.len() <= MAXIMUM_ID_BYTES => {
                request.id.to_string()
            }
            Value::Number(number) if number.is_u64() || number.is_i64() => number.to_string(),
            _ => {
                return Err(RpcError::invalid_params(format!(
                    "{SUBSCRIBE}: `id` is a string of 1 to {MAXIMUM_ID_BYTES} bytes, or an integer"
                )));
            }
        };
        if request.kinds.is_empty() {
            return Err(RpcError::invalid_params(format!(
                "{SUBSCRIBE}: `kinds` names at least one of `decision` and `control`"
            )));
        }
        let frames = match request.queue {
            None => DEFAULT_QUEUE_FRAMES,
            Some(frames) if (1..=MAXIMUM_QUEUE_FRAMES as u64).contains(&frames) => {
                usize::try_from(frames).unwrap_or(DEFAULT_QUEUE_FRAMES)
            }
            Some(_) => {
                return Err(RpcError::invalid_params(format!(
                    "{SUBSCRIBE}: `queue` is from 1 to {MAXIMUM_QUEUE_FRAMES} frames"
                )));
            }
        };
        let mut held = self
            .subscriptions
            .write()
            .map_err(|_| RpcError::invalid_params(format!("{SUBSCRIBE}: the feed is closed")))?;
        let own: Vec<_> = held
            .iter()
            .filter(|held| held.owner == peer.name())
            .collect();
        if own.iter().any(|subscription| subscription.id == id) {
            return Err(RpcError::invalid_params(format!(
                "{SUBSCRIBE}: the subscription {id} already exists"
            )));
        }
        if own.len() >= MAXIMUM_SUBSCRIPTIONS {
            return Err(RpcError::invalid_params(format!(
                "{SUBSCRIBE}: an extension holds at most {MAXIMUM_SUBSCRIPTIONS} subscriptions"
            )));
        }
        let mut next = held.as_ref().clone();
        let subscription = Subscription {
            owner: peer.name().to_string(),
            id,
            decisions: request.kinds.contains(&Kind::Decision),
            controls: request.kinds.contains(&Kind::Control),
            filter: request.filter,
            queue: peer.queue(frames),
        };
        let installed = self.installed.lock().ok().and_then(|held| held.clone());
        if let (true, Some(record)) = (subscription.controls, installed) {
            subscription
                .queue
                .offer(|seq, lost| frame(&subscription.id, seq, lost, &record));
        }
        next.push(Arc::new(subscription));
        *held = Arc::new(next);
        self.any.store(true, Ordering::Release);
        Ok(serde_json::json!({}))
    }

    /// The frames each subscription of `owner` dropped, by subscription id.
    #[cfg(test)]
    pub(crate) fn lost_by(&self, owner: &str) -> Vec<(String, u64)> {
        self.subscriptions
            .read()
            .map(|held| {
                held.iter()
                    .filter(|subscription| subscription.owner == owner)
                    .map(|subscription| (subscription.id.clone(), subscription.queue.lost()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The loss counters of each subscription of `owner`, which keep counting after the
    /// subscriptions are dropped, until fd 3 is closed.
    pub(crate) fn losses_of(&self, owner: &str) -> Losses {
        Losses(
            self.subscriptions
                .read()
                .map(|held| {
                    held.iter()
                        .filter(|subscription| subscription.owner == owner)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
        )
    }
}

/// The subscriptions of one extension, held to read their losses once its fd 3 is closed.
pub(crate) struct Losses(Vec<Arc<Subscription>>);

impl Losses {
    /// The frames these subscriptions dropped, also each one the writer could not write.
    pub(crate) fn total(&self) -> u64 {
        self.0
            .iter()
            .map(|subscription| subscription.queue.lost())
            .sum()
    }
}

#[async_trait::async_trait]
impl Capability for Feed {
    fn name(&self) -> &'static str {
        "feed"
    }

    fn answers(&self, method: &str) -> bool {
        method.starts_with("feed/")
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        if method == SUBSCRIBE {
            return self.subscribe(peer, params);
        }
        Err(RpcError::new(
            super::capability::code::METHOD_NOT_FOUND,
            format!("the feed capability has no method `{method}`"),
        ))
    }

    fn stopped(&self, peer: &Peer) {
        if let Ok(mut held) = self.subscriptions.write() {
            let kept: Vec<_> = held
                .iter()
                .filter(|subscription| subscription.owner != peer.name())
                .cloned()
                .collect();
            self.any.store(!kept.is_empty(), Ordering::Release);
            *held = Arc::new(kept);
        }
    }
}

/// One frame line: `{"sub":…,"seq":…,"lost":…,"record":<the OTLP/JSON log record>}`.
fn frame(id: &str, seq: u64, lost: u64, record: &str) -> Vec<u8> {
    format!("{{\"sub\":{id},\"seq\":{seq},\"lost\":{lost},\"record\":{record}}}\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::time::Duration;

    use telemetry::{
        Collector, ControlOperation, ControlRecord, DecisionCause, Target, TargetKind,
        TelemetryConfig,
    };

    use super::*;

    fn deny(action: &str, resource: &str) -> DecisionRecord {
        DecisionRecord::deny(
            &format!("Box::Action::\"{action}\""),
            resource,
            "<default-deny>",
            "no permit matched",
        )
        .caused_by(DecisionCause::NoMatch)
    }

    fn permit(action: &str) -> DecisionRecord {
        DecisionRecord::permit(&format!("Box::Action::\"{action}\""), "/w/a", "read-ok")
            .caused_by(DecisionCause::Permitted)
            .determined_by([telemetry::DeterminingPolicy::new("read-ok")])
    }

    /// A collector with no target, whose every record `feed` observes.
    fn collector(feed: &Arc<Feed>) -> Collector {
        let collector = telemetry::open(TelemetryConfig::for_box("demo")).expect("open");
        let observing = Arc::clone(feed);
        assert!(
            collector.observe_records(Arc::new(move |record: &ObservedRecord<'_>| {
                observing.offer(record);
            }))
        );
        collector
    }

    /// The lines a peer's fd 3 received once its channel closes, read while it closes.
    fn frames(peer: &Peer, reader: std::os::unix::net::UnixStream) -> Vec<Value> {
        let reading = std::thread::spawn(move || {
            BufReader::new(reader)
                .lines()
                .map(|line| serde_json::from_str(&line.expect("a line")).expect("a JSON frame"))
                .collect::<Vec<Value>>()
        });
        peer.close_data(Duration::from_secs(5));
        reading.join().expect("the reader thread")
    }

    /// The value of the attribute `key` of the OTLP/JSON `record`.
    fn attribute<'a>(record: &'a Value, key: &str) -> &'a Value {
        record["attributes"]
            .as_array()
            .and_then(|attributes| attributes.iter().find(|pair| pair["key"] == key))
            .map_or(&Value::Null, |pair| &pair["value"])
    }

    /// **A control subscription opened after the policy was installed gets that record first**,
    /// so an extension learns the digest of the policy that serves; a decision subscription does
    /// not, and a later control record follows it.
    #[tokio::test]
    async fn a_control_subscription_gets_the_installed_policy_first() {
        let feed = Arc::new(Feed::default());
        let collector = collector(&feed);
        collector.control(ControlRecord::completed(
            ControlOperation::PolicyInstalled,
            "policy.dw",
        ));
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(&peer, serde_json::json!({"id": "c", "kinds": ["control"]}))
            .expect("subscribed");
        feed.subscribe(&peer, serde_json::json!({"id": "d", "kinds": ["decision"]}))
            .expect("subscribed");
        collector.control(ControlRecord::completed(
            ControlOperation::BoxStopped,
            "demo",
        ));
        let frames = frames(&peer, reader);
        let operations: Vec<(&Value, &Value)> = frames
            .iter()
            .map(|frame| {
                (
                    &frame["sub"],
                    &attribute(&frame["record"], "strands.box.control.operation")["stringValue"],
                )
            })
            .collect();
        assert_eq!(
            operations,
            [
                (
                    &serde_json::json!("c"),
                    &serde_json::json!("policy_installed")
                ),
                (&serde_json::json!("c"), &serde_json::json!("box_stopped")),
            ]
        );
    }

    /// **A frame carries the record as the box stores it, and only the four frame fields**: a
    /// decision's verdict and action are its OTLP attributes.
    #[tokio::test]
    async fn a_frame_is_sub_seq_lost_and_the_stored_record() {
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(
            &peer,
            serde_json::json!({"id": "all", "kinds": ["decision"]}),
        )
        .expect("subscribed");
        let collector = collector(&feed);
        collector.record(deny("shell:exec", "cat"));
        collector.record(permit("fs:read"));
        collector.drained().await;

        let frames = frames(&peer, reader);
        assert_eq!(frames.len(), 2, "{frames:?}");
        let first = frames[0].as_object().expect("an object");
        let mut keys: Vec<&str> = first.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["lost", "record", "seq", "sub"]);
        assert_eq!(first["sub"], "all");
        assert_eq!(
            (first["seq"].as_u64(), first["lost"].as_u64()),
            (Some(1), Some(0))
        );
        let record = &first["record"];
        assert_eq!(record["eventName"], "strands.box.policy.decision");
        assert_eq!(record["severityText"], "deny");
        assert_eq!(
            attribute(record, "strands.box.policy.action")["stringValue"],
            "shell:exec"
        );
        assert_eq!(frames[1]["seq"], 2);
        assert_eq!(frames[1]["record"]["severityText"], "permit");
    }

    #[tokio::test]
    async fn each_filter_admits_only_what_it_names() {
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        for (id, filter) in [
            ("denials", serde_json::json!({"verdict": "deny"})),
            ("permits", serde_json::json!({"verdict": "allow"})),
            ("fs", serde_json::json!({"action_prefix": "fs:"})),
            ("unenforced", serde_json::json!({"enforced": false})),
        ] {
            feed.subscribe(
                &peer,
                serde_json::json!({"id": id, "kinds": ["decision"], "filter": filter}),
            )
            .expect("subscribed");
        }
        let collector = collector(&feed);
        collector.record(deny("shell:exec", "cat"));
        collector.record(permit("fs:read"));
        collector.record(deny("fs:write", "/w/b").not_enforced());
        collector.drained().await;

        let frames = frames(&peer, reader);
        let received = |id: &str| -> Vec<String> {
            frames
                .iter()
                .filter(|frame| frame["sub"] == id)
                .map(|frame| {
                    attribute(&frame["record"], "strands.box.policy.action")["stringValue"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect()
        };
        assert_eq!(received("denials"), ["shell:exec", "fs:write"]);
        assert_eq!(received("permits"), ["fs:read"]);
        assert_eq!(received("fs"), ["fs:read", "fs:write"]);
        assert_eq!(received("unenforced"), ["fs:write"]);
    }

    #[tokio::test]
    async fn a_control_subscription_receives_control_records_and_no_decision() {
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(&peer, serde_json::json!({"id": 7, "kinds": ["control"]}))
            .expect("subscribed");
        let collector = collector(&feed);
        collector.record(deny("shell:exec", "cat"));
        collector.control(
            ControlRecord::completed(ControlOperation::ExtensionStarted, "audit")
                .digested("sha256:00"),
        );
        collector.drained().await;
        let frames = frames(&peer, reader);
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(
            frames[0]["sub"], 7,
            "an integer id is repeated as an integer"
        );
        let record = &frames[0]["record"];
        assert_eq!(
            attribute(record, "strands.box.control.operation")["stringValue"],
            "extension_started"
        );
        assert_eq!(
            attribute(record, "strands.box.control.digest")["stringValue"],
            "sha256:00"
        );
    }

    #[test]
    fn a_subscription_the_feed_refuses_names_its_fault() {
        let feed = Feed::default();
        let (peer, _reader) = Peer::for_tests("audit");
        for (params, fault) in [
            (
                serde_json::json!({"kinds": ["decision"]}),
                "missing field `id`",
            ),
            (
                serde_json::json!({"id": "a", "kinds": []}),
                "at least one of",
            ),
            (
                serde_json::json!({"id": "a", "kinds": ["spans"]}),
                "unknown variant `spans`",
            ),
            (
                serde_json::json!({"id": "", "kinds": ["decision"]}),
                "`id` is a string",
            ),
            (
                serde_json::json!({"id": [1], "kinds": ["decision"]}),
                "`id` is a string",
            ),
            (
                serde_json::json!({"id": "a", "kinds": ["decision"], "queue": 0}),
                "`queue` is from 1",
            ),
            (
                serde_json::json!({"id": "a", "kinds": ["decision"], "filter": {"mode": "x"}}),
                "unknown field `mode`",
            ),
            (
                serde_json::json!({"id": "a", "kinds": ["decision"], "filter": {"verdict": "maybe"}}),
                "unknown variant `maybe`",
            ),
        ] {
            let refusal = feed.subscribe(&peer, params.clone()).expect_err("refused");
            assert_eq!(refusal.code, super::super::capability::code::INVALID_PARAMS);
            assert!(
                refusal.message.contains(fault),
                "{params}: {}",
                refusal.message
            );
        }
        feed.subscribe(&peer, serde_json::json!({"id": "a", "kinds": ["decision"]}))
            .expect("subscribed");
        let duplicate = feed
            .subscribe(&peer, serde_json::json!({"id": "a", "kinds": ["control"]}))
            .expect_err("a second subscription with the same id");
        assert!(
            duplicate.message.contains("already exists"),
            "{duplicate:?}"
        );
    }

    #[tokio::test]
    async fn a_stopped_extensions_subscriptions_receive_nothing_more() {
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(&peer, serde_json::json!({"id": "a", "kinds": ["decision"]}))
            .expect("subscribed");
        feed.stopped(&peer);
        assert!(feed.snapshot().is_none(), "no subscription is left");
        let collector = collector(&feed);
        collector.record(deny("shell:exec", "cat"));
        collector.drained().await;
        assert!(frames(&peer, reader).is_empty());
    }

    /// **A full queue never delays a decision**: recording with a subscription whose reader never
    /// reads returns at once, and the next frame that arrives counts each one dropped.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_subscriber_that_never_reads_never_delays_a_record() {
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(
            &peer,
            serde_json::json!({"id": "a", "kinds": ["decision"], "queue": 1}),
        )
        .expect("subscribed");
        let collector = Arc::new(collector(&feed));
        let recording = Arc::clone(&collector);
        // The records run on their own thread, so a record that waits fails the test, not hangs it.
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for index in 0..20_000 {
                recording.record(deny("net:connect", &format!("host-{index}:443")));
            }
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("a record waited on the stalled reader");
        collector.drained().await;
        let lost = feed.lost_by("audit");
        assert_eq!(lost.len(), 1);
        assert!(lost[0].1 > 0, "a queue of one drops frames: {lost:?}");
        let frames = frames(&peer, reader);
        // Each frame's `seq` minus its `lost` is its place among the frames that arrived.
        for (place, frame) in frames.iter().enumerate() {
            let (seq, dropped) = (
                frame["seq"].as_u64().unwrap(),
                frame["lost"].as_u64().unwrap(),
            );
            assert_eq!(seq - dropped, place as u64 + 1, "{frame}");
        }
        assert_eq!(
            frames.len() as u64 + lost[0].1,
            20_000,
            "every decision either arrived or was counted"
        );
    }

    /// The control records the targets take need no target for the feed: a target that takes only
    /// denials still leaves every control record observable.
    #[tokio::test]
    async fn the_feed_sees_records_no_target_takes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("denied.jsonl");
        let feed = Arc::new(Feed::default());
        let (peer, reader) = Peer::for_tests("audit");
        feed.subscribe(
            &peer,
            serde_json::json!({"id": "c", "kinds": ["control", "decision"]}),
        )
        .expect("subscribed");
        let collector = telemetry::open(
            TelemetryConfig::for_box("demo").with_target(
                Target::new(TargetKind::File, path.to_string_lossy().to_string())
                    .receiving(vec![telemetry::Signal::PolicyDenied]),
            ),
        )
        .expect("open");
        let observing = Arc::clone(&feed);
        assert!(
            collector.observe_records(Arc::new(move |record: &ObservedRecord<'_>| {
                observing.offer(record);
            }))
        );
        collector.control(ControlRecord::completed(
            ControlOperation::BoxStarted,
            "demo",
        ));
        collector.record(permit("fs:read"));
        collector.drained().await;
        assert_eq!(frames(&peer, reader).len(), 2);
    }
}
