//! Upstream connection reuse, end to end: sequential intercepted requests to one upstream share a
//! connection, and each request still gets its own decisions.

mod harness;

use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use egress_gateway::{
    ApprovalGate, ApprovalTicket, ApprovalVerdict, ApprovalWait, CapabilitySet, Claim,
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, HeldEffect, MitmConfig,
    MitmHandle, MitmInterceptor,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConnection, StreamOwned};

use harness::WorkloadClient;

/// How the upstream ends each exchange.
#[derive(Clone, Copy)]
enum Ending {
    /// Answer with a framed body and wait for the next request.
    KeepAlive,
    /// Answer with `Connection: close`, then close.
    SaysClose,
    /// Answer as if keeping the connection, then close it anyway.
    ClosesSilently,
    /// Keep the connection, but close it once no request arrives for this long.
    ClosesWhenIdle(Duration),
}

/// A TLS upstream that counts the connections it accepts, the requests it reads, and the
/// connections its peer closed, and keeps the path of each request it reads.
struct CountingUpstream {
    port: u16,
    ca_pem: String,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    closed_by_peer: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
}

impl CountingUpstream {
    fn start(host: &str, ending: Ending) -> Self {
        let certified =
            rcgen::generate_simple_self_signed(vec![host.to_string(), "localhost".to_string()])
                .unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connections, requests, closed_by_peer) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let paths = Arc::new(Mutex::new(Vec::new()));
        let counters = (
            connections.clone(),
            requests.clone(),
            closed_by_peer.clone(),
            paths.clone(),
        );
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                counters.0.fetch_add(1, Ordering::SeqCst);
                let (config, requests, closed, paths) = (
                    config.clone(),
                    counters.1.clone(),
                    counters.2.clone(),
                    counters.3.clone(),
                );
                if let Ending::ClosesWhenIdle(idle) = ending {
                    tcp.set_read_timeout(Some(idle)).unwrap();
                }
                std::thread::spawn(move || {
                    let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
                    loop {
                        let Some(head) = read_head(&mut tls) else {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        };
                        requests.fetch_add(1, Ordering::SeqCst);
                        let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                        paths.lock().unwrap().push(path.clone());
                        let close = matches!(ending, Ending::SaysClose);
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{}\r\n{path}",
                            path.len(),
                            if close { "Connection: close\r\n" } else { "" },
                        );
                        if tls.write_all(response.as_bytes()).is_err() || tls.flush().is_err() {
                            return;
                        }
                        if !matches!(ending, Ending::KeepAlive | Ending::ClosesWhenIdle(_)) {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            port,
            ca_pem: certified.cert.pem(),
            connections,
            requests,
            closed_by_peer,
            paths,
        }
    }

    fn connections(&self) -> usize {
        std::thread::sleep(Duration::from_millis(50));
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        std::thread::sleep(Duration::from_millis(50));
        self.requests.load(Ordering::SeqCst)
    }
}

/// One request head, or `None` once the peer closes. The gateway sends bodyless requests here.
fn read_head<S: Read>(stream: &mut S) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// A policy that permits everything except what a test switches off, and records each decision
/// and each connect outcome. A request to the held path waits for an approver who allows it after
/// the given delay.
#[derive(Default)]
struct Recording {
    decisions: Mutex<Vec<&'static str>>,
    connect_outcomes: Arc<Mutex<Vec<EffectOutcome>>>,
    refuse_connect: AtomicBool,
    refused_path: Mutex<Option<&'static str>>,
    held: Mutex<Option<(&'static str, Duration)>>,
    holds: AtomicUsize,
}

/// One held request, allowed by any approval.
struct HeldRequest(ApprovalTicket);

impl HeldEffect for HeldRequest {
    fn ticket(&self) -> &ApprovalTicket {
        &self.0
    }

    fn resolve(self: Box<Self>, verdict: ApprovalVerdict) -> io::Result<Box<dyn EffectPermit>> {
        match verdict {
            ApprovalVerdict::Approved { .. } => Ok(Box::new(Permit(None))),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not approved",
            )),
        }
    }
}

/// An approver who allows each held request after a delay.
struct ApprovesAfter(Duration);

impl ApprovalGate for ApprovesAfter {
    fn wait(&self, _ticket: ApprovalTicket) -> ApprovalWait {
        let delay = self.0;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            ApprovalVerdict::Approved {
                approver: "ana".to_string(),
            }
        })
    }
}

impl Recording {
    fn count(&self, kind: &str) -> usize {
        self.decisions
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| **seen == kind)
            .count()
    }
}

struct Permit(Option<Arc<Mutex<Vec<EffectOutcome>>>>);

impl EffectPermit for Permit {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        if let Some(outcomes) = &self.0 {
            outcomes.lock().unwrap().push(outcome);
        }
        Ok(())
    }
    fn mark_indeterminate(self: Box<Self>) {}
}

impl EffectInterceptor for Recording {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let refused = || Err(io::Error::new(io::ErrorKind::PermissionDenied, "refused"));
        let kind = match attempt {
            EffectAttempt::Resolve { .. } => "resolve",
            EffectAttempt::Connect { .. } => "connect",
            EffectAttempt::HttpRequest { .. } => "request",
            EffectAttempt::ResponseRelease { .. } => "release",
            _ => "other",
        };
        self.decisions.lock().unwrap().push(kind);
        match attempt {
            EffectAttempt::Connect { .. } if self.refuse_connect.load(Ordering::SeqCst) => {
                refused()
            }
            EffectAttempt::Connect { .. } => {
                Ok(Box::new(Permit(Some(self.connect_outcomes.clone()))))
            }
            EffectAttempt::HttpRequest { path, .. }
                if *self.refused_path.lock().unwrap() == Some(*path) =>
            {
                refused()
            }
            _ => Ok(Box::new(Permit(None))),
        }
    }

    fn claim(&self, attempt: &EffectAttempt<'_>) -> io::Result<Claim> {
        if let EffectAttempt::HttpRequest { path, .. } = attempt
            && let Some((held, _)) = *self.held.lock().unwrap()
            && *path == held
        {
            self.decisions.lock().unwrap().push("request");
            self.holds.fetch_add(1, Ordering::SeqCst);
            return Ok(Claim::Held(Box::new(HeldRequest(ApprovalTicket {
                id: "apr-reuse".to_string(),
                action: r#"api::Action::"call""#.to_string(),
                resource: held.to_string(),
                rule_id: "ask-call".to_string(),
                question: "Call?".to_string(),
                input: serde_json::json!({}),
                ttl: Duration::from_secs(30),
            }))));
        }
        self.intercept(attempt).map(Claim::Permit)
    }

    fn approval_gate(&self) -> Option<Arc<dyn ApprovalGate>> {
        let (_, delay) = (*self.held.lock().unwrap())?;
        Some(Arc::new(ApprovesAfter(delay)))
    }
}

fn start_gateway(host: &str, upstream: &CountingUpstream, policy: Arc<Recording>) -> MitmHandle {
    let config = MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem.clone()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    };
    MitmInterceptor::start(config, CapabilitySet::default(), policy).unwrap()
}

/// One workload request on its own CONNECT, as a one-shot client makes it; the status and body.
fn request(handle: &MitmHandle, host: &str, upstream: &CountingUpstream, path: &str) -> String {
    let mut client = WorkloadClient::connect(handle.port().unwrap(), host, upstream.port);
    client.send_request("GET", path, &[], b"");
    let response = client.read_response();
    // Let the gateway finish the exchange it just answered before the next one starts.
    std::thread::sleep(Duration::from_millis(50));
    response
}

#[test]
fn sequential_requests_share_one_upstream_connection_with_their_own_decisions() {
    let host = "api.reuse.test";
    let upstream = CountingUpstream::start(host, Ending::KeepAlive);
    let policy = Arc::new(Recording::default());
    let handle = start_gateway(host, &upstream, policy.clone());
    for n in 0..3 {
        let response = request(&handle, host, &upstream, &format!("/call-{n}"));
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with(&format!("/call-{n}")),
            "each request reads its own reply: {response}"
        );
    }
    assert_eq!(upstream.requests(), 3);
    assert_eq!(
        upstream.connections(),
        1,
        "one upstream connection served all three"
    );
    for kind in ["resolve", "connect", "request", "release"] {
        assert_eq!(policy.count(kind), 3, "every request is decided: {kind}");
    }
    let outcomes = policy.connect_outcomes.lock().unwrap().clone();
    assert_eq!(outcomes.len(), 3);
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, EffectOutcome::Connected(_))),
        "every request records its connect: {outcomes:?}"
    );
}

#[test]
fn a_request_refused_at_net_connect_never_touches_the_kept_connection() {
    let host = "api.reuse-connect.test";
    let upstream = CountingUpstream::start(host, Ending::KeepAlive);
    let policy = Arc::new(Recording::default());
    let handle = start_gateway(host, &upstream, policy.clone());
    assert!(request(&handle, host, &upstream, "/one").starts_with("HTTP/1.1 200"));

    policy.refuse_connect.store(true, Ordering::SeqCst);
    let mut client = WorkloadClient::connect_raw(handle.port().unwrap());
    let reply = client.raw_connect(host, upstream.port);
    assert!(reply.contains("403"), "{reply}");
    policy.refuse_connect.store(false, Ordering::SeqCst);

    assert!(request(&handle, host, &upstream, "/three").starts_with("HTTP/1.1 200"));
    assert_eq!(upstream.requests(), 2);
    assert_eq!(
        upstream.connections(),
        1,
        "the refused request left the kept connection for the next one"
    );
}

#[test]
fn a_request_refused_at_http_request_writes_nothing_upstream() {
    let host = "api.reuse-request.test";
    let upstream = CountingUpstream::start(host, Ending::KeepAlive);
    let policy = Arc::new(Recording::default());
    let handle = start_gateway(host, &upstream, policy.clone());
    assert!(request(&handle, host, &upstream, "/one").starts_with("HTTP/1.1 200"));

    *policy.refused_path.lock().unwrap() = Some("/forbidden");
    let refused = request(&handle, host, &upstream, "/forbidden");
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    assert!(request(&handle, host, &upstream, "/three").starts_with("HTTP/1.1 200"));

    assert_eq!(
        upstream.requests(),
        2,
        "the refused request sent no bytes upstream"
    );
    // The refused request took the kept connection after its connect permit and closed it unused.
    assert_eq!(upstream.connections(), 2);
}

#[test]
fn an_upstream_that_says_close_is_not_reused() {
    let host = "api.reuse-close.test";
    let upstream = CountingUpstream::start(host, Ending::SaysClose);
    let handle = start_gateway(host, &upstream, Arc::new(Recording::default()));
    for path in ["/one", "/two"] {
        assert!(request(&handle, host, &upstream, path).starts_with("HTTP/1.1 200"));
    }
    assert_eq!(upstream.connections(), 2);
}

/// An upstream that closes a connection it seemed to keep is noticed before the next request is
/// written, which dials afresh rather than failing.
#[test]
fn a_kept_connection_the_upstream_closed_is_replaced_not_used() {
    let host = "api.reuse-gone.test";
    let upstream = CountingUpstream::start(host, Ending::ClosesSilently);
    let handle = start_gateway(host, &upstream, Arc::new(Recording::default()));
    for path in ["/one", "/two", "/three"] {
        let response = request(&handle, host, &upstream, path);
        assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
    }
    assert_eq!(upstream.requests(), 3);
    assert_eq!(upstream.connections(), 3);
}

/// A request held for an approver longer than the upstream keeps an idle connection goes through
/// once allowed: the kept connection it took before the hold is dropped, and the request is sent
/// once, on a new connection to the same permitted address, with its decisions unchanged.
#[test]
fn a_hold_longer_than_the_upstreams_idle_close_still_sends_the_request_once() {
    let host = "api.reuse-held.test";
    let upstream =
        CountingUpstream::start(host, Ending::ClosesWhenIdle(Duration::from_millis(300)));
    let policy = Arc::new(Recording::default());
    *policy.held.lock().unwrap() = Some(("/held", Duration::from_millis(1200)));
    let handle = start_gateway(host, &upstream, policy.clone());
    assert!(request(&handle, host, &upstream, "/one").starts_with("HTTP/1.1 200"));

    // `/held` takes the connection `/one` left, well inside its idle time; the upstream closes it
    // during the hold.
    let response = request(&handle, host, &upstream, "/held");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("/held"), "{response}");

    assert_eq!(policy.holds.load(Ordering::SeqCst), 1);
    assert_eq!(
        *upstream.paths.lock().unwrap(),
        ["/one", "/held"],
        "the held request reached the upstream exactly once"
    );
    assert_eq!(
        upstream.connections(),
        2,
        "the kept connection, then one new connection for the released request"
    );
    for kind in ["resolve", "connect", "request", "release"] {
        assert_eq!(
            policy.count(kind),
            2,
            "every request is decided once: {kind}"
        );
    }
    let outcomes = policy.connect_outcomes.lock().unwrap().clone();
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, EffectOutcome::Connected(_))),
        "{outcomes:?}"
    );
}

#[test]
fn shutdown_closes_kept_connections() {
    let host = "api.reuse-shutdown.test";
    let upstream = CountingUpstream::start(host, Ending::KeepAlive);
    let handle = start_gateway(host, &upstream, Arc::new(Recording::default()));
    assert!(request(&handle, host, &upstream, "/one").starts_with("HTTP/1.1 200"));
    assert_eq!(
        upstream.closed_by_peer.load(Ordering::SeqCst),
        0,
        "the connection is kept"
    );
    drop(handle);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while upstream.closed_by_peer.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the kept connection outlived the gateway"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
