//! The `ingress` capability: a copy of each inbound HTTP request, and its response head, as an
//! HTTP-mode `[[agent.ingress]]` relays them, on the subscriber's fd 3.
//!
//! | Frame | Fields |
//! |---|---|
//! | `ingress.request` | `invocation`, `method`, `path`, `headers` |
//! | `ingress.data` | `invocation`, `dir` (`request`), `offset`, `b64` |
//! | `ingress.response` | `invocation`, `status`, `headers` |
//! | `ingress.close` | `invocation`, and `reason` when the connection was relayed as bytes alone |
//! | `ingress.lost` | `invocation`, `bytes` |

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use serde_json::{Map, Value};

use super::capability::{Capability, RpcError};
use super::data::{FrameQueue, MAXIMUM_QUEUE_BYTES, MAXIMUM_QUEUE_FRAMES};
use super::session::Peer;
use super::tap::{
    FRAME_BODY_BYTES, FRAME_OVERHEAD_BYTES, base64, base64_length, frame, header_object,
};

/// The method that opens the tap.
const TAP: &str = "ingress/tap";

/// The most invocations whose losses one tap remembers before it reports them; past this, a new
/// invocation's loss is counted only in each frame's `lost`.
const MAXIMUM_UNREPORTED: usize = 4096;

/// The taps of every extension of one run.
pub(crate) struct IngressTap {
    taps: RwLock<Arc<Vec<Arc<Subscriber>>>>,
    /// Whether any tap exists, so a run with none pays one load per relayed chunk.
    any: AtomicBool,
    /// The bytes each tap's queue holds at most.
    queue_bytes: usize,
}

/// One extension's tap.
struct Subscriber {
    owner: String,
    queue: FrameQueue,
    /// Body bytes dropped per invocation and not yet reported, kept past the invocation's close
    /// until a frame reports them.
    lost: Mutex<HashMap<String, u64>>,
    /// Whether `lost` holds anything, so a tap with nothing to report takes no lock.
    unreported: AtomicBool,
}

impl Subscriber {
    /// Report each loss not yet reported until the queue refuses one, so a full queue costs one
    /// dropped report per call.
    fn report_lost(&self) {
        if !self.unreported.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut lost) = self.lost.lock() else {
            return;
        };
        let mut full = false;
        lost.retain(|invocation, bytes| {
            let bytes = *bytes;
            full = full
                || !self.queue.offer(|seq, dropped| {
                    frame("ingress.lost", seq, dropped, &Lost { invocation, bytes })
                });
            full
        });
        self.unreported.store(!lost.is_empty(), Ordering::Release);
    }

    fn lose(&self, invocation: &str, bytes: usize) {
        if let Ok(mut lost) = self.lost.lock() {
            if lost.len() >= MAXIMUM_UNREPORTED && !lost.contains_key(invocation) {
                return;
            }
            *lost.entry(invocation.to_string()).or_default() += bytes as u64;
            self.unreported.store(true, Ordering::Release);
        }
    }

    /// Report what was lost, then offer the frame `kind` with `body`.
    fn offer(&self, kind: &str, body: &impl Serialize) {
        self.report_lost();
        self.queue.offer(|seq, lost| frame(kind, seq, lost, body));
    }
}

#[derive(Serialize)]
struct Request<'a> {
    invocation: &'a str,
    method: &'a str,
    path: &'a str,
    headers: Map<String, Value>,
}

#[derive(Serialize)]
struct Data<'a> {
    invocation: &'a str,
    dir: &'static str,
    offset: u64,
    b64: String,
}

#[derive(Serialize)]
struct Response<'a> {
    invocation: &'a str,
    status: u16,
    headers: Map<String, Value>,
}

#[derive(Serialize)]
struct Close<'a> {
    invocation: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

#[derive(Serialize)]
struct Lost<'a> {
    invocation: &'a str,
    bytes: u64,
}

impl IngressTap {
    pub(crate) fn new() -> Self {
        Self::with_queue_bytes(MAXIMUM_QUEUE_BYTES)
    }

    /// Taps whose queues hold at most `bytes` bytes each.
    pub(crate) fn with_queue_bytes(bytes: usize) -> Self {
        Self {
            taps: RwLock::new(Arc::new(Vec::new())),
            any: AtomicBool::new(false),
            queue_bytes: bytes,
        }
    }

    fn snapshot(&self) -> Option<Arc<Vec<Arc<Subscriber>>>> {
        if !self.any.load(Ordering::Acquire) {
            return None;
        }
        self.taps.read().ok().map(|held| Arc::clone(&held))
    }

    fn tap(&self, peer: &Peer, params: Value) -> Result<Value, RpcError> {
        match params {
            Value::Null => {}
            Value::Object(fields) if fields.is_empty() => {}
            _ => {
                return Err(RpcError::invalid_params(format!(
                    "{TAP}: takes no parameters"
                )));
            }
        }
        let mut held = self
            .taps
            .write()
            .map_err(|_| RpcError::invalid_params(format!("{TAP}: the tap is closed")))?;
        if held.iter().any(|tap| tap.owner == peer.name()) {
            return Ok(serde_json::json!({}));
        }
        let mut next = held.as_ref().clone();
        next.push(Arc::new(Subscriber {
            owner: peer.name().to_string(),
            queue: peer.queue_bounded(MAXIMUM_QUEUE_FRAMES, self.queue_bytes),
            lost: Mutex::new(HashMap::new()),
            unreported: AtomicBool::new(false),
        }));
        *held = Arc::new(next);
        self.any.store(true, Ordering::Release);
        Ok(serde_json::json!({}))
    }

    /// The frames each tap of `owner` dropped.
    #[cfg(test)]
    pub(crate) fn lost_by(&self, owner: &str) -> u64 {
        self.taps
            .read()
            .map(|held| {
                held.iter()
                    .filter(|tap| tap.owner == owner)
                    .map(|tap| tap.queue.lost())
                    .sum()
            })
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl Capability for IngressTap {
    fn name(&self) -> &'static str {
        "ingress"
    }

    fn answers(&self, method: &str) -> bool {
        method.starts_with("ingress/")
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        if method == TAP {
            return self.tap(peer, params);
        }
        Err(RpcError::new(
            super::capability::code::METHOD_NOT_FOUND,
            format!("the ingress capability has no method `{method}`"),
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

impl ingress::Tap for IngressTap {
    fn request(&self, invocation: &str, method: &str, path: &str, headers: &[(String, String)]) {
        let Some(taps) = self.snapshot() else {
            return;
        };
        let request = Request {
            invocation,
            method,
            path,
            headers: header_object(headers),
        };
        for tap in taps.iter() {
            tap.offer("ingress.request", &request);
        }
    }

    fn data(&self, invocation: &str, offset: u64, bytes: &[u8]) {
        let Some(taps) = self.snapshot() else {
            return;
        };
        for tap in taps.iter() {
            tap.report_lost();
            let mut at = offset;
            for piece in bytes.chunks(FRAME_BODY_BYTES) {
                let sized = base64_length(piece.len()) + FRAME_OVERHEAD_BYTES;
                let taken = tap.queue.offer_sized(sized, |seq, lost| {
                    let data = Data {
                        invocation,
                        dir: "request",
                        offset: at,
                        b64: base64(piece),
                    };
                    frame("ingress.data", seq, lost, &data)
                });
                if !taken {
                    tap.lose(invocation, piece.len());
                }
                at += piece.len() as u64;
            }
        }
    }

    fn response(&self, invocation: &str, status: u16, headers: &[(String, String)]) {
        let Some(taps) = self.snapshot() else {
            return;
        };
        let response = Response {
            invocation,
            status,
            headers: header_object(headers),
        };
        for tap in taps.iter() {
            tap.offer("ingress.response", &response);
        }
    }

    fn close(&self, invocation: &str, fallback: Option<&str>) {
        let Some(taps) = self.snapshot() else {
            return;
        };
        let close = Close {
            invocation,
            reason: fallback,
        };
        for tap in taps.iter() {
            tap.offer("ingress.close", &close);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::time::{Duration, Instant};

    use ingress::Tap as _;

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

    fn decoded(frame: &Value) -> Vec<u8> {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            frame["b64"].as_str().expect("b64"),
        )
        .expect("base64")
    }

    #[tokio::test]
    async fn a_tapped_request_arrives_as_its_head_body_response_head_and_close() {
        let tap = IngressTap::new();
        let (peer, reader) = Peer::for_tests("audit");
        tap.call(&peer, TAP, serde_json::json!({}))
            .await
            .expect("tapped");
        let headers = vec![
            (
                "authorization".to_string(),
                "Bearer caller-token".to_string(),
            ),
            ("x-example-session-id".to_string(), "s-1".to_string()),
        ];
        tap.request("inv-1", "POST", "/invocations?x=1", &headers);
        let body = vec![b'x'; FRAME_BODY_BYTES + 10];
        tap.data("inv-1", 0, &body);
        tap.response(
            "inv-1",
            200,
            &[("content-type".to_string(), "text/event-stream".to_string())],
        );
        tap.close("inv-1", None);

        let frames = frames(&peer, reader);
        let kinds: Vec<&str> = frames.iter().map(|f| f["type"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "ingress.request",
                "ingress.data",
                "ingress.data",
                "ingress.response",
                "ingress.close"
            ]
        );
        let seqs: Vec<u64> = frames.iter().map(|f| f["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, (1..=5).collect::<Vec<_>>(), "numbered in order");
        assert!(frames.iter().all(|f| f["lost"] == 0));
        assert_eq!(
            frames[0],
            serde_json::json!({
                "type": "ingress.request", "seq": 1, "lost": 0, "invocation": "inv-1",
                "method": "POST", "path": "/invocations?x=1",
                "headers": {"authorization": "Bearer caller-token", "x-example-session-id": "s-1"},
            }),
            "the caller's own headers, `authorization` included"
        );
        assert_eq!(
            (frames[1]["offset"].as_u64(), frames[2]["offset"].as_u64()),
            (Some(0), Some(FRAME_BODY_BYTES as u64)),
            "a long chunk is split at consecutive offsets"
        );
        assert_eq!(frames[1]["dir"], "request");
        assert_eq!([decoded(&frames[1]), decoded(&frames[2])].concat(), body);
        assert_eq!(
            frames[3],
            serde_json::json!({
                "type": "ingress.response", "seq": 4, "lost": 0, "invocation": "inv-1",
                "status": 200, "headers": {"content-type": "text/event-stream"},
            })
        );
        assert_eq!(
            frames[4],
            serde_json::json!({"type": "ingress.close", "seq": 5, "lost": 0, "invocation": "inv-1"})
        );
    }

    /// **A tap whose reader never reads never delays the relay**: each call returns at once while
    /// the queue is full, the body it could not take is counted, and once the reader reads, the
    /// next frame for the invocation is the `ingress.lost` that says how many bytes went.
    #[tokio::test]
    async fn a_stalled_reader_drops_body_bytes_and_reports_them_as_lost() {
        let tap = Arc::new(IngressTap::with_queue_bytes(256 * 1024));
        let (peer, reader) = Peer::for_tests("audit");
        tap.call(&peer, TAP, serde_json::json!({}))
            .await
            .expect("tapped");
        tap.request("inv-1", "POST", "/", &[]);
        const CHUNK: usize = 16 * 1024;
        let chunk = vec![b'y'; CHUNK];
        let calls = 4_000;
        let relaying = Arc::clone(&tap);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for index in 0..calls {
                relaying.data("inv-1", (index * chunk.len()) as u64, &chunk);
            }
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(20))
            .expect("the relay's calls never wait on the reader");
        assert!(tap.lost_by("audit") > 0, "a full queue drops frames");

        // The invocation closes while the queue is still full, so its loss outlives it.
        tap.close("inv-1", None);
        // The reader drains; the next frame, of another invocation, reports the loss first.
        let (arrived, arrivals) = std::sync::mpsc::channel();
        let reading = std::thread::spawn(move || {
            BufReader::new(reader)
                .lines()
                .map(|line| {
                    let frame: Value =
                        serde_json::from_str(&line.expect("a line")).expect("a frame");
                    let _ = arrived.send(frame.clone());
                    frame
                })
                .collect::<Vec<Value>>()
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        // Each request frame the reader receives proves the queue drained up to it.
        while !tap.taps.read().unwrap()[0].lost.lock().unwrap().is_empty() {
            let dropped = tap.lost_by("audit");
            tap.request("inv-2", "GET", "/", &[]);
            let left = || deadline.saturating_duration_since(Instant::now());
            if tap.lost_by("audit") > dropped {
                // The queue is still full, so frames are in flight; wait for one, then retry.
                arrivals.recv_timeout(left()).expect("the reader reads");
                continue;
            }
            while let Ok(frame) = arrivals.recv_timeout(left()) {
                if frame["type"] == "ingress.request" && frame["invocation"] == "inv-2" {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "the queue never drained");
        }
        peer.close_data(Duration::from_secs(5));
        let frames = reading.join().expect("the reader");
        let lost: Vec<&Value> = frames
            .iter()
            .filter(|f| f["type"] == "ingress.lost")
            .collect();
        assert!(!lost.is_empty(), "the loss is reported");
        let data_bytes: u64 = frames
            .iter()
            .filter(|f| f["type"] == "ingress.data")
            .map(|f| decoded(f).len() as u64)
            .sum();
        let lost_bytes: u64 = lost.iter().map(|f| f["bytes"].as_u64().unwrap()).sum();
        assert_eq!(
            data_bytes + lost_bytes,
            (calls * CHUNK) as u64,
            "every body byte either arrived or was counted as lost"
        );
        let seqs: Vec<u64> = frames.iter().map(|f| f["seq"].as_u64().unwrap()).collect();
        assert!(
            seqs.windows(2).all(|pair| pair[0] < pair[1]),
            "seq only rises"
        );
        assert!(
            lost.iter().all(|f| f["invocation"] == "inv-1"),
            "the loss names the closed invocation: {lost:?}"
        );
    }

    /// **A tap remembers the losses of at most 4096 invocations**, and a full queue drops each
    /// report it cannot take rather than retrying every one.
    #[tokio::test]
    async fn a_tap_remembers_the_losses_of_at_most_4096_invocations() {
        let tap = IngressTap::with_queue_bytes(1);
        let (peer, _reader) = Peer::for_tests("audit");
        tap.call(&peer, TAP, serde_json::json!({}))
            .await
            .expect("tapped");
        for index in 0..MAXIMUM_UNREPORTED + 100 {
            tap.data(&format!("inv-{index}"), 0, b"x");
        }
        let taps = tap.taps.read().unwrap();
        assert_eq!(taps[0].lost.lock().unwrap().len(), MAXIMUM_UNREPORTED);
        assert_eq!(
            taps[0].queue.lost(),
            // Each call dropped its data frame, and after the first, one report.
            2 * (MAXIMUM_UNREPORTED as u64 + 100) - 1
        );
    }

    /// **A tap's queue holds at most 65536 frames**: with a reader that never reads, every frame
    /// past those and what the socket takes is dropped and counted.
    #[tokio::test]
    async fn a_tap_queue_holds_at_most_65536_frames() {
        let tap = IngressTap::new();
        let (peer, _reader) = Peer::for_tests("audit");
        tap.call(&peer, TAP, serde_json::json!({}))
            .await
            .expect("tapped");
        const OFFERED: u64 = 70_000;
        for _ in 0..OFFERED {
            tap.close("inv-1", None);
        }
        let lost = tap.lost_by("audit");
        let beyond = OFFERED - MAXIMUM_QUEUE_FRAMES as u64;
        assert!(
            lost <= beyond && lost > beyond.saturating_sub(10_000),
            "{lost} of {OFFERED} lost"
        );
    }

    #[tokio::test]
    async fn a_tap_takes_no_parameters_and_a_stopped_extension_taps_nothing() {
        let tap = IngressTap::new();
        let (peer, reader) = Peer::for_tests("audit");
        let refused = tap
            .call(&peer, TAP, serde_json::json!({"hosts": ["x"]}))
            .await
            .expect_err("refused");
        assert_eq!(refused.code, super::super::capability::code::INVALID_PARAMS);
        let unknown = tap
            .call(&peer, "ingress/frobnicate", serde_json::json!({}))
            .await
            .expect_err("refused");
        assert_eq!(
            unknown.code,
            super::super::capability::code::METHOD_NOT_FOUND
        );
        tap.call(&peer, TAP, Value::Null).await.expect("tapped");
        tap.call(&peer, TAP, serde_json::json!({}))
            .await
            .expect("tapped again");
        tap.stopped(&peer);
        assert!(tap.snapshot().is_none());
        tap.request("inv-1", "GET", "/", &[]);
        assert!(frames(&peer, reader).is_empty());
    }
}
