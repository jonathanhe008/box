//! The `egress` capability: a copy of each exchange the egress gateway relays to a host an
//! extension tapped, on its fd 3.
//!
//! | Frame | Fields |
//! |---|---|
//! | `egress.request` | `exchange`, `host`, `port`, `method`, `path`, `headers`, `body_b64`, `truncated` |
//! | `egress.response` | `exchange`, `status`, `headers` |
//! | `egress.data` | `exchange`, `offset`, `b64` |
//! | `egress.end` | `exchange`, `outcome` |

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::capability::{Capability, RpcError};
use super::data::{FrameQueue, MAXIMUM_QUEUE_FRAMES};
use super::session::Peer;
use super::tap::{
    FRAME_BODY_BYTES, FRAME_OVERHEAD_BYTES, base64, base64_length, frame, header_object,
};

/// The method that opens or replaces the tap.
const TAP: &str = "egress/tap";

/// The most host patterns one tap names.
const MAXIMUM_HOSTS: usize = 64;

/// The taps of every extension of one run.
pub(crate) struct EgressTap {
    taps: RwLock<Arc<Vec<Arc<Subscriber>>>>,
    any: AtomicBool,
    /// The run's open invocations, which the run hands over once its registry exists.
    invocations: OnceLock<Arc<ingress::Invocations>>,
    exchanges: AtomicU64,
}

impl std::fmt::Debug for EgressTap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EgressTap")
            .field("any", &self.any.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// One extension's tap.
struct Subscriber {
    owner: String,
    hosts: Vec<credentials::DestinationPattern>,
    queue: Arc<FrameQueue>,
}

impl Subscriber {
    fn taps(&self, host: &str, port: u16) -> bool {
        let destination = credentials::Destination {
            host,
            port,
            path: "",
        };
        self.hosts
            .iter()
            .any(|pattern| pattern.matches(&destination))
    }
}

/// The destination pattern `text` names, as an `[egress.<name>]` route's `destinations` entry
/// reads it, or why a tap can't name it: a tap names hosts, so neither a path nor `*` alone.
fn tapped_host(text: &str) -> Result<credentials::DestinationPattern, String> {
    if text.contains('/') {
        return Err(format!("{text:?} names a path; a tap names hosts"));
    }
    let pattern = credentials::DestinationPattern::parse(text)
        .map_err(|error| format!("{text:?}: {error}"))?;
    if pattern.matches_every_host() {
        return Err(format!("{text:?} names every host; a tap names hosts"));
    }
    Ok(pattern)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    hosts: Vec<String>,
}

/// What every frame of one exchange carries.
#[derive(Serialize)]
struct Exchange {
    exchange: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    invocation: Option<String>,
}

#[derive(Serialize)]
struct Request<'a> {
    #[serde(flatten)]
    exchange: &'a Exchange,
    host: &'a str,
    port: u16,
    method: &'a str,
    path: &'a str,
    headers: &'a Map<String, Value>,
    body_b64: &'a str,
    truncated: bool,
}

#[derive(Serialize)]
struct Response<'a> {
    #[serde(flatten)]
    exchange: &'a Exchange,
    status: u16,
    headers: Map<String, Value>,
}

#[derive(Serialize)]
struct Data<'a> {
    #[serde(flatten)]
    exchange: &'a Exchange,
    offset: u64,
    b64: String,
}

#[derive(Serialize)]
struct End<'a> {
    #[serde(flatten)]
    exchange: &'a Exchange,
    outcome: &'static str,
}

impl EgressTap {
    pub(crate) fn new() -> Self {
        Self {
            taps: RwLock::new(Arc::new(Vec::new())),
            any: AtomicBool::new(false),
            invocations: OnceLock::new(),
            exchanges: AtomicU64::new(0),
        }
    }

    /// Stamp each exchange from the run's `invocations`; a second registry is ignored.
    pub(crate) fn read_invocations(&self, invocations: Arc<ingress::Invocations>) {
        let _ = self.invocations.set(invocations);
    }

    fn snapshot(&self) -> Option<Arc<Vec<Arc<Subscriber>>>> {
        if !self.any.load(Ordering::Acquire) {
            return None;
        }
        self.taps.read().ok().map(|held| Arc::clone(&held))
    }

    fn tap(&self, peer: &Peer, params: Value) -> Result<Value, RpcError> {
        let Params { hosts } = serde_json::from_value(params)
            .map_err(|error| RpcError::invalid_params(format!("{TAP}: {error}")))?;
        if hosts.is_empty() || hosts.len() > MAXIMUM_HOSTS {
            return Err(RpcError::invalid_params(format!(
                "{TAP}: `hosts` names 1 to {MAXIMUM_HOSTS} host patterns"
            )));
        }
        let hosts = hosts
            .iter()
            .map(|host| tapped_host(host))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|reason| RpcError::invalid_params(format!("{TAP}: {reason}")))?;
        let mut held = self
            .taps
            .write()
            .map_err(|_| RpcError::invalid_params(format!("{TAP}: the tap is closed")))?;
        // A second call replaces the hosts and keeps the queue.
        let queue = held
            .iter()
            .find(|tap| tap.owner == peer.name())
            .map_or_else(
                || Arc::new(peer.queue(MAXIMUM_QUEUE_FRAMES)),
                |tap| Arc::clone(&tap.queue),
            );
        let mut next: Vec<_> = held
            .iter()
            .filter(|tap| tap.owner != peer.name())
            .cloned()
            .collect();
        next.push(Arc::new(Subscriber {
            owner: peer.name().to_string(),
            hosts,
            queue,
        }));
        *held = Arc::new(next);
        self.any.store(true, Ordering::Release);
        Ok(serde_json::json!({}))
    }
}

#[async_trait::async_trait]
impl Capability for EgressTap {
    fn name(&self) -> &'static str {
        "egress"
    }

    fn answers(&self, method: &str) -> bool {
        method.starts_with("egress/")
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        if method == TAP {
            return self.tap(peer, params);
        }
        Err(RpcError::new(
            super::capability::code::METHOD_NOT_FOUND,
            format!("the egress capability has no method `{method}`"),
        ))
    }

    fn stopped(&self, peer: &Peer) {
        if let Ok(mut held) = self.taps.write() {
            let kept: Vec<_> = held
                .iter()
                .filter(|tap| tap.owner != peer.name())
                .cloned()
                .collect();
            self.any.store(!kept.is_empty(), Ordering::Release);
            *held = Arc::new(kept);
        }
    }
}

impl egress_gateway::ExchangeTap for EgressTap {
    fn taps(&self, host: &str, port: u16) -> bool {
        self.snapshot()
            .is_some_and(|taps| taps.iter().any(|tap| tap.taps(host, port)))
    }

    fn request(
        &self,
        request: &egress_gateway::TappedRequest<'_>,
    ) -> Option<Box<dyn egress_gateway::ExchangeObserver>> {
        let queues: Vec<Arc<FrameQueue>> = self
            .snapshot()?
            .iter()
            .filter(|tap| tap.taps(request.host, request.port))
            .map(|tap| Arc::clone(&tap.queue))
            .collect();
        if queues.is_empty() {
            return None;
        }
        let exchange = Exchange {
            exchange: format!("ex-{}", self.exchanges.fetch_add(1, Ordering::Relaxed) + 1),
            invocation: self.invocations.get().and_then(|open| open.only()),
        };
        let sized = base64_length(request.body.len()) + FRAME_OVERHEAD_BYTES;
        // The body is encoded once, when a queue first has room for it.
        let mut body: Option<String> = None;
        let headers = header_object(request.headers);
        for queue in &queues {
            queue.offer_sized(sized, |seq, lost| {
                let body_b64 = body.get_or_insert_with(|| base64(request.body));
                let copy = Request {
                    exchange: &exchange,
                    host: request.host,
                    port: request.port,
                    method: request.method,
                    path: request.path,
                    headers: &headers,
                    body_b64,
                    truncated: request.truncated,
                };
                frame("egress.request", seq, lost, &copy)
            });
        }
        Some(Box::new(Observer { queues, exchange }))
    }
}

/// One tapped exchange's response.
struct Observer {
    queues: Vec<Arc<FrameQueue>>,
    exchange: Exchange,
}

impl egress_gateway::ExchangeObserver for Observer {
    fn response(&mut self, status: u16, headers: &[(String, String)]) {
        let response = Response {
            exchange: &self.exchange,
            status,
            headers: header_object(headers),
        };
        for queue in &self.queues {
            queue.offer(|seq, lost| frame("egress.response", seq, lost, &response));
        }
    }

    fn data(&mut self, offset: u64, bytes: &[u8]) {
        let mut at = offset;
        for piece in bytes.chunks(FRAME_BODY_BYTES) {
            let sized = base64_length(piece.len()) + FRAME_OVERHEAD_BYTES;
            for queue in &self.queues {
                queue.offer_sized(sized, |seq, lost| {
                    let data = Data {
                        exchange: &self.exchange,
                        offset: at,
                        b64: base64(piece),
                    };
                    frame("egress.data", seq, lost, &data)
                });
            }
            at += piece.len() as u64;
        }
    }

    fn end(self: Box<Self>, outcome: egress_gateway::ExchangeOutcome) {
        let end = End {
            exchange: &self.exchange,
            outcome: spelled(outcome),
        };
        for queue in &self.queues {
            queue.offer(|seq, lost| frame("egress.end", seq, lost, &end));
        }
    }
}

/// `outcome` as an `egress.end` frame spells it.
fn spelled(outcome: egress_gateway::ExchangeOutcome) -> &'static str {
    match outcome {
        egress_gateway::ExchangeOutcome::Completed => "completed",
        egress_gateway::ExchangeOutcome::Failed => "failed",
        egress_gateway::ExchangeOutcome::Refused => "refused",
        // An outcome a later gateway adds ends the exchange as one the workload did not receive.
        _ => "abandoned",
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::time::Duration;

    use egress_gateway::ExchangeTap as _;

    use super::*;

    fn frames(peer: &Peer, reader: std::os::unix::net::UnixStream) -> Vec<Value> {
        let reading = std::thread::spawn(move || {
            BufReader::new(reader)
                .lines()
                .map(|line| serde_json::from_str(&line.expect("a line")).expect("a frame"))
                .collect::<Vec<Value>>()
        });
        peer.close_data(Duration::from_secs(5));
        reading.join().expect("the reader thread")
    }

    fn request<'a>(
        host: &'a str,
        headers: &'a [(String, String)],
    ) -> egress_gateway::TappedRequest<'a> {
        egress_gateway::TappedRequest {
            host,
            port: 443,
            method: "POST",
            path: "/v1/stream",
            headers,
            body: br#"{"messages":[]}"#,
            truncated: false,
        }
    }

    #[tokio::test]
    async fn an_exchange_to_a_tapped_host_arrives_in_order_and_names_its_invocation() {
        let invocations = Arc::new(ingress::Invocations::new());
        let tap = EgressTap::new();
        tap.read_invocations(Arc::clone(&invocations));
        let (peer, reader) = Peer::for_tests("audit");
        assert!(!tap.taps("us.models.example.com", 443));
        tap.call(
            &peer,
            TAP,
            serde_json::json!({"hosts": ["*.models.example.com"]}),
        )
        .await
        .expect("tapped");
        assert!(tap.taps("us.models.example.com", 443));
        assert!(
            !tap.taps("us.models.example.com", 8443),
            "a pattern without a port names 443 and 80, as a route does"
        );
        assert!(!tap.taps("sts.example.com", 443));
        assert!(
            !tap.taps("models.example.com", 443),
            "a suffix excludes its apex"
        );
        assert!(
            tap.request(&request("sts.example.com", &[])).is_none(),
            "an untapped host is not observed"
        );

        let one = invocations.open_for_tests();
        let headers = vec![("content-type".to_string(), "application/json".to_string())];
        let mut observer = tap
            .request(&request("us.models.example.com", &headers))
            .expect("observed");
        let two = invocations.open_for_tests();
        observer.response(200, &[("x-request-id".to_string(), "r-1".to_string())]);
        observer.data(0, b"first");
        observer.data(5, b"second");
        observer.end(egress_gateway::ExchangeOutcome::Completed);
        let mut several = tap
            .request(&request("eu.models.example.com", &[]))
            .expect("observed");
        several.data(0, &vec![b'z'; FRAME_BODY_BYTES + 1]);
        several.end(egress_gateway::ExchangeOutcome::Abandoned);
        invocations.close_for_tests(&one);
        invocations.close_for_tests(&two);

        let frames = frames(&peer, reader);
        let kinds: Vec<&str> = frames.iter().map(|f| f["type"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "egress.request",
                "egress.response",
                "egress.data",
                "egress.data",
                "egress.end",
                "egress.request",
                "egress.data",
                "egress.data",
                "egress.end",
            ]
        );
        let seqs: Vec<u64> = frames.iter().map(|f| f["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, (1..=9).collect::<Vec<_>>());
        assert_eq!(
            frames[0],
            serde_json::json!({
                "type": "egress.request", "seq": 1, "lost": 0, "exchange": "ex-1",
                "invocation": one, "host": "us.models.example.com", "port": 443,
                "method": "POST", "path": "/v1/stream",
                "headers": {"content-type": "application/json"},
                "body_b64": base64(br#"{"messages":[]}"#), "truncated": false,
            })
        );
        for frame in &frames[1..5] {
            assert_eq!(frame["exchange"], "ex-1");
            assert_eq!(
                frame["invocation"],
                one.as_str(),
                "the stamp is the one taken as the request left"
            );
        }
        assert_eq!(frames[1]["status"], 200);
        assert_eq!(frames[1]["headers"]["x-request-id"], "r-1");
        assert_eq!(
            (frames[2]["offset"].as_u64(), frames[3]["offset"].as_u64()),
            (Some(0), Some(5))
        );
        assert_eq!(frames[4]["outcome"], "completed");
        let second = &frames[5];
        assert_eq!(second["exchange"], "ex-2");
        assert!(
            second.get("invocation").is_none(),
            "two were open, so none is named"
        );
        assert_eq!(frames[7]["offset"], FRAME_BODY_BYTES as u64);
        assert_eq!(frames[8]["outcome"], "abandoned");
    }

    /// **A reader that never reads never delays an exchange**: a response far larger than the
    /// tap's queue passes at once, the frames that don't fit are dropped, and the end that arrives
    /// once the reader reads counts them.
    #[tokio::test]
    async fn a_stalled_reader_never_delays_an_exchange_and_its_losses_are_counted() {
        let tap = Arc::new(EgressTap::new());
        let (peer, reader) = Peer::for_tests("audit");
        tap.call(
            &peer,
            TAP,
            serde_json::json!({"hosts": ["models.example.com"]}),
        )
        .await
        .expect("tapped");
        const CHUNKS: u64 = 3_000;
        let relaying = Arc::clone(&tap);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut observer = relaying
                .request(&request("models.example.com", &[]))
                .expect("observed");
            let chunk = vec![b'z'; FRAME_BODY_BYTES];
            for index in 0..CHUNKS {
                observer.data(index * chunk.len() as u64, &chunk);
            }
            let _ = done.send(observer);
        });
        let observer = finished
            .recv_timeout(Duration::from_secs(20))
            .expect("the gateway's calls never wait on the reader");
        // The reader reads now; the end is offered once the queue has room again.
        let reading = std::thread::spawn(move || {
            BufReader::new(reader)
                .lines()
                .map(|line| serde_json::from_str::<Value>(&line.expect("a line")).expect("a frame"))
                .collect::<Vec<Value>>()
        });
        let mut observer = Some(observer);
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while let Some(held) = observer.take() {
            let queue = Arc::clone(&tap.snapshot().expect("a tap")[0].queue);
            let before = queue.lost();
            held.end(egress_gateway::ExchangeOutcome::Completed);
            if queue.lost() == before {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the queue never drained"
            );
            // The end was dropped; the next exchange's end tries again.
            observer = tap.request(&request("models.example.com", &[]));
        }
        peer.close_data(Duration::from_secs(5));
        let frames = reading.join().expect("the reader");
        let data = frames.iter().filter(|f| f["type"] == "egress.data").count() as u64;
        assert!(data < CHUNKS, "a 64 MiB queue cannot hold 141 MiB: {data}");
        let last = frames.last().expect("frames");
        assert_eq!(last["type"], "egress.end", "{last}");
        let seq = last["seq"].as_u64().expect("seq");
        assert_eq!(
            seq - last["lost"].as_u64().expect("lost"),
            frames.len() as u64,
            "every frame before the end either arrived or was counted"
        );
    }

    /// **A tap names hosts as a route's `destinations` does**: a wildcard anywhere but a whole
    /// leading label is refused, as are a path, `*` alone, and a bad port, and a second call
    /// replaces the hosts.
    #[tokio::test]
    async fn a_tap_names_valid_host_patterns_and_a_second_call_replaces_them() {
        let tap = EgressTap::new();
        let (peer, _reader) = Peer::for_tests("audit");
        for params in [
            serde_json::json!({}),
            serde_json::json!({"hosts": []}),
            serde_json::json!({"hosts": ["models.*.example.com"]}),
            serde_json::json!({"hosts": ["models-*.example.com"]}),
            serde_json::json!({"hosts": ["*"]}),
            serde_json::json!({"hosts": ["a/b"]}),
            serde_json::json!({"hosts": ["a:port"]}),
            serde_json::json!({"hosts": [""]}),
            serde_json::json!({"hosts": ["a"], "extra": 1}),
        ] {
            let refused = tap
                .call(&peer, TAP, params.clone())
                .await
                .expect_err("refused");
            assert_eq!(
                refused.code,
                super::super::capability::code::INVALID_PARAMS,
                "{params}"
            );
        }
        assert!(!tap.taps("a", 443), "a refused call taps nothing");
        let hosts = |count: usize| -> Vec<String> {
            (0..count)
                .map(|index| format!("h{index}.example.com"))
                .collect()
        };
        let refused = tap
            .call(
                &peer,
                TAP,
                serde_json::json!({ "hosts": hosts(MAXIMUM_HOSTS + 1) }),
            )
            .await
            .expect_err("one host too many");
        assert!(refused.message.contains("1 to 64"), "{}", refused.message);
        tap.call(
            &peer,
            TAP,
            serde_json::json!({ "hosts": hosts(MAXIMUM_HOSTS) }),
        )
        .await
        .expect("64 hosts");
        tap.call(&peer, TAP, serde_json::json!({"hosts": ["A.example.com"]}))
            .await
            .expect("tapped");
        assert!(tap.taps("a.example.com", 443));
        tap.call(
            &peer,
            TAP,
            serde_json::json!({"hosts": ["b.example.com:8443"]}),
        )
        .await
        .expect("replaced");
        assert!(!tap.taps("a.example.com", 443) && tap.taps("b.example.com", 8443));
        tap.stopped(&peer);
        assert!(
            !tap.taps("b.example.com", 8443),
            "a stopped extension taps nothing"
        );
    }
}
