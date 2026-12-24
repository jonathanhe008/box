//! A request the authority holds for an approver: the gateway waits on its connection's own task,
//! then resolves the held call once with the verdict.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egress_gateway::{
    ApprovalGate, ApprovalTicket, ApprovalVerdict, ApprovalWait, CapabilitySet, Claim,
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, ExchangeObserver,
    ExchangeOutcome, ExchangeTap, HeldEffect, MitmConfig, MitmInterceptor, TappedRequest,
};

use harness::{TlsUpstream, WorkloadClient};

struct Quiet;

impl EffectPermit for Quiet {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

fn ticket_for(ttl: Duration) -> ApprovalTicket {
    ApprovalTicket {
        id: "apr-test".to_string(),
        action: r#"notes::Action::"delete""#.to_string(),
        resource: "notes/delete".to_string(),
        rule_id: "ask-delete".to_string(),
        question: "Delete?".to_string(),
        input: serde_json::json!({}),
        ttl,
    }
}

/// An authority that holds each request to `/held` for an approver, and admits every other one.
struct Holding {
    gate: Option<Arc<dyn ApprovalGate>>,
    ttl: Duration,
    held: AtomicUsize,
    resolved: Arc<Mutex<Vec<ApprovalVerdict>>>,
}

impl Holding {
    fn new(gate: Option<Arc<dyn ApprovalGate>>) -> Arc<Self> {
        Self::holding_for(gate, Duration::from_secs(30))
    }

    fn holding_for(gate: Option<Arc<dyn ApprovalGate>>, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            gate,
            ttl,
            held: AtomicUsize::new(0),
            resolved: Arc::new(Mutex::new(Vec::new())),
        })
    }
}

/// One held `/held` call, which records the verdict it is resolved with.
struct Held {
    ticket: ApprovalTicket,
    resolved: Arc<Mutex<Vec<ApprovalVerdict>>>,
}

impl HeldEffect for Held {
    fn ticket(&self) -> &ApprovalTicket {
        &self.ticket
    }

    fn resolve(self: Box<Self>, verdict: ApprovalVerdict) -> io::Result<Box<dyn EffectPermit>> {
        self.resolved.lock().unwrap().push(verdict.clone());
        match verdict {
            ApprovalVerdict::Approved { .. } => Ok(Box::new(Quiet)),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approval refused",
            )),
        }
    }
}

impl EffectInterceptor for Holding {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        match self.claim(attempt)? {
            Claim::Permit(permit) => Ok(permit),
            Claim::Held(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "held for an approver",
            )),
        }
    }

    fn claim(&self, attempt: &EffectAttempt<'_>) -> io::Result<Claim> {
        if let EffectAttempt::HttpRequest { path, .. } = attempt
            && *path == "/held"
        {
            self.held.fetch_add(1, Ordering::SeqCst);
            return Ok(Claim::Held(Box::new(Held {
                ticket: ticket_for(self.ttl),
                resolved: Arc::clone(&self.resolved),
            })));
        }
        Ok(Claim::Permit(Box::new(Quiet)))
    }

    fn approval_gate(&self) -> Option<Arc<dyn ApprovalGate>> {
        self.gate.clone()
    }
}

/// A gate that answers each wait with `verdict` after `delay`.
struct Answering {
    verdict: ApprovalVerdict,
    delay: Duration,
    waits: AtomicUsize,
}

impl ApprovalGate for Answering {
    fn wait(&self, _ticket: ApprovalTicket) -> ApprovalWait {
        self.waits.fetch_add(1, Ordering::SeqCst);
        let (verdict, delay) = (self.verdict.clone(), self.delay);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            verdict
        })
    }
}

fn answering(verdict: ApprovalVerdict, delay: Duration) -> Arc<Answering> {
    Arc::new(Answering {
        verdict,
        delay,
        waits: AtomicUsize::new(0),
    })
}

fn config(host: &str, upstream: &TlsUpstream) -> MitmConfig {
    MitmConfig {
        upstream_ca_pems: vec![upstream.ca_pem()],
        dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
        ..MitmConfig::default()
    }
}

fn start(host: &str, upstream: &TlsUpstream, holding: Arc<Holding>) -> egress_gateway::MitmHandle {
    MitmInterceptor::start(config(host, upstream), CapabilitySet::new(vec![]), holding).unwrap()
}

fn status(
    handle: &egress_gateway::MitmHandle,
    host: &str,
    upstream: &TlsUpstream,
    path: &str,
) -> u16 {
    let mut client = WorkloadClient::connect(handle.port().expect("TCP"), host, upstream.port());
    client.set_read_timeout(Duration::from_secs(10));
    client.send_request("GET", path, &[], b"");
    client.read_status()
}

/// **An approved request proceeds exactly once**, after the wait, and nothing reaches the upstream
/// before it.
#[test]
fn an_approved_request_reaches_the_upstream_exactly_once() {
    let host = "held-approved.test";
    let upstream = TlsUpstream::start(host);
    let gate = answering(
        ApprovalVerdict::Approved {
            approver: "ana".to_string(),
        },
        Duration::from_millis(300),
    );
    let holding = Holding::new(Some(gate.clone()));
    let handle = start(host, &upstream, Arc::clone(&holding));
    let started = Instant::now();
    assert_eq!(status(&handle, host, &upstream, "/held"), 200);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the call waited"
    );
    assert_eq!(upstream.request_count(), 1);
    assert_eq!(gate.waits.load(Ordering::SeqCst), 1);
    assert_eq!(holding.held.load(Ordering::SeqCst), 1);
    assert_eq!(holding.resolved.lock().unwrap().len(), 1, "one resolution");
}

/// **A hold longer than the upstream exchange deadline does not use it up**: the deadline covers
/// the exchange after the approval, not the wait for one.
#[test]
fn a_hold_longer_than_the_upstream_deadline_still_completes() {
    let host = "held-long.test";
    let upstream = TlsUpstream::start(host);
    let holding = Holding::new(Some(answering(
        ApprovalVerdict::Approved {
            approver: "ana".to_string(),
        },
        Duration::from_millis(1500),
    )));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_read_deadline: Duration::from_millis(500),
            ..config(host, &upstream)
        },
        CapabilitySet::new(vec![]),
        Arc::clone(&holding) as Arc<dyn EffectInterceptor>,
    )
    .unwrap();
    assert_eq!(status(&handle, host, &upstream, "/held"), 200);
    assert_eq!(upstream.request_count(), 1);
}

/// **A rejection, an expiry, and a missing approver each refuse**, and nothing reaches the upstream.
#[test]
fn every_other_verdict_refuses_and_nothing_reaches_the_upstream() {
    for verdict in [
        ApprovalVerdict::Rejected {
            approver: "ana".to_string(),
        },
        ApprovalVerdict::Expired,
        ApprovalVerdict::Unavailable,
    ] {
        let host = "held-refused.test";
        let upstream = TlsUpstream::start(host);
        let holding = Holding::new(Some(answering(verdict.clone(), Duration::ZERO)));
        let handle = start(host, &upstream, Arc::clone(&holding));
        assert_eq!(
            status(&handle, host, &upstream, "/held"),
            403,
            "{verdict:?}"
        );
        assert_eq!(upstream.request_count(), 0, "{verdict:?}");
        assert_eq!(*holding.resolved.lock().unwrap(), vec![verdict]);
    }
}

/// **With no gate, a held request is refused at once as unavailable.**
#[test]
fn with_no_gate_a_held_request_is_refused_at_once() {
    let host = "held-ungated.test";
    let upstream = TlsUpstream::start(host);
    let holding = Holding::new(None);
    let handle = start(host, &upstream, Arc::clone(&holding));
    let started = Instant::now();
    assert_eq!(status(&handle, host, &upstream, "/held"), 403);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        *holding.resolved.lock().unwrap(),
        vec![ApprovalVerdict::Unavailable]
    );
    assert_eq!(upstream.request_count(), 0);
}

/// An exchange tap of every host that names each request handed to it.
#[derive(Debug, Default)]
struct CountingTap {
    requests: Mutex<Vec<String>>,
}

struct Silent;

impl ExchangeObserver for Silent {
    fn response(&mut self, _status: u16, _headers: &[(String, String)]) {}

    fn data(&mut self, _offset: u64, _bytes: &[u8]) {}

    fn end(self: Box<Self>, _outcome: ExchangeOutcome) {}
}

impl ExchangeTap for CountingTap {
    fn taps(&self, _host: &str, _port: u16) -> bool {
        true
    }

    fn request(&self, request: &TappedRequest<'_>) -> Option<Box<dyn ExchangeObserver>> {
        self.requests.lock().unwrap().push(request.path.to_string());
        Some(Box::new(Silent))
    }
}

/// **A held request is tapped once, after its approval, and a refused one never is.**
#[test]
fn a_held_request_is_tapped_once_when_approved_and_never_when_refused() {
    for (verdict, status_code, copies) in [
        (
            ApprovalVerdict::Approved {
                approver: "ana".to_string(),
            },
            200,
            1,
        ),
        (
            ApprovalVerdict::Rejected {
                approver: "ana".to_string(),
            },
            403,
            0,
        ),
    ] {
        let host = "held-tapped.test";
        let upstream = TlsUpstream::start(host);
        let holding = Holding::new(Some(answering(verdict.clone(), Duration::ZERO)));
        let tap = Arc::new(CountingTap::default());
        let handle = MitmInterceptor::start(
            MitmConfig {
                exchange_tap: Some(Arc::clone(&tap) as Arc<dyn ExchangeTap>),
                ..config(host, &upstream)
            },
            CapabilitySet::new(vec![]),
            Arc::clone(&holding) as Arc<dyn EffectInterceptor>,
        )
        .unwrap();
        assert_eq!(
            status(&handle, host, &upstream, "/held"),
            status_code,
            "{verdict:?}"
        );
        drop(handle);
        assert_eq!(holding.held.load(Ordering::SeqCst), 1, "{verdict:?}");
        assert_eq!(holding.resolved.lock().unwrap().len(), 1, "{verdict:?}");
        let copied = tap.requests.lock().unwrap().clone();
        assert_eq!(copied.len(), copies, "{verdict:?}: {copied:?}");
        assert_eq!(upstream.request_count(), copies, "{verdict:?}");
    }
}

/// A gate that never answers until released, and counts the waits it was asked for.
struct Stalled {
    released: Arc<AtomicBool>,
    waits: AtomicUsize,
}

impl ApprovalGate for Stalled {
    fn wait(&self, _ticket: ApprovalTicket) -> ApprovalWait {
        self.waits.fetch_add(1, Ordering::SeqCst);
        let released = Arc::clone(&self.released);
        Box::pin(async move {
            while !released.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            ApprovalVerdict::Expired
        })
    }
}

/// **A stalled approver delays only the held request**: another request decides at once.
#[test]
fn a_stalled_approver_never_delays_a_request_that_is_not_held() {
    let host = "held-stalled.test";
    let upstream = TlsUpstream::start(host);
    let released = Arc::new(AtomicBool::new(false));
    let holding = Holding::new(Some(Arc::new(Stalled {
        released: Arc::clone(&released),
        waits: AtomicUsize::new(0),
    })));
    let handle = Arc::new(start(host, &upstream, Arc::clone(&holding)));
    let port = upstream.port();
    let waiting = {
        let handle = Arc::clone(&handle);
        let host = host.to_string();
        std::thread::spawn(move || {
            let mut client = WorkloadClient::connect(handle.port().unwrap(), &host, port);
            client.set_read_timeout(Duration::from_secs(30));
            client.send_request("GET", "/held", &[], b"");
            client.read_status()
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while holding.held.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the held request arrives");
        std::thread::yield_now();
    }
    let started = Instant::now();
    assert_eq!(status(&handle, host, &upstream, "/free"), 200);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a request that is not held decides at once"
    );
    released.store(true, Ordering::SeqCst);
    assert_eq!(waiting.join().unwrap(), 403);
    assert_eq!(upstream.request_count(), 1, "only the free request");
}

/// **Held calls never take every connection**: with 8 connections, two calls wait for an
/// approver, a third is refused unasked as unavailable, and a call no rule holds still goes ahead.
#[test]
fn past_a_quarter_of_the_connections_a_held_call_is_refused_unasked() {
    let host = "held-capped.test";
    let upstream = TlsUpstream::start(host);
    let released = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(Stalled {
        released: Arc::clone(&released),
        waits: AtomicUsize::new(0),
    });
    let holding = Holding::new(Some(Arc::clone(&gate) as Arc<dyn ApprovalGate>));
    let handle = Arc::new(
        MitmInterceptor::start(
            MitmConfig {
                max_connections: 8,
                ..config(host, &upstream)
            },
            CapabilitySet::new(vec![]),
            Arc::clone(&holding) as Arc<dyn EffectInterceptor>,
        )
        .unwrap(),
    );
    let port = upstream.port();
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let handle = Arc::clone(&handle);
            let host = host.to_string();
            std::thread::spawn(move || {
                let mut client = WorkloadClient::connect(handle.port().unwrap(), &host, port);
                client.set_read_timeout(Duration::from_secs(30));
                client.send_request("GET", "/held", &[], b"");
                client.read_status()
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while gate.waits.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < deadline, "two held calls wait");
        std::thread::sleep(Duration::from_millis(5));
    }
    let started = Instant::now();
    assert_eq!(status(&handle, host, &upstream, "/held"), 403);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the third held call is refused at once"
    );
    assert_eq!(gate.waits.load(Ordering::SeqCst), 2, "and nobody is asked");
    assert_eq!(
        *holding.resolved.lock().unwrap(),
        vec![ApprovalVerdict::Unavailable]
    );
    assert_eq!(status(&handle, host, &upstream, "/free"), 200);
    released.store(true, Ordering::SeqCst);
    for waiting in waiting {
        assert_eq!(waiting.join().unwrap(), 403);
    }
    // Each slot is given back: a held call waits again.
    released.store(false, Ordering::SeqCst);
    let again = {
        let handle = Arc::clone(&handle);
        let host = host.to_string();
        std::thread::spawn(move || status(&handle, &host, &upstream, "/held"))
    };
    while gate.waits.load(Ordering::SeqCst) < 3 {
        assert!(
            Instant::now() < deadline + Duration::from_secs(10),
            "a freed slot holds again"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    released.store(true, Ordering::SeqCst);
    assert_eq!(again.join().unwrap(), 403);
}

/// **A workload that leaves during a hold abandons it**: a later approval sends nothing upstream.
#[test]
fn a_call_whose_workload_left_is_abandoned_and_never_sent() {
    let host = "held-gone.test";
    let upstream = TlsUpstream::start(host);
    let gate = answering(
        ApprovalVerdict::Approved {
            approver: "ana".to_string(),
        },
        Duration::from_millis(800),
    );
    let holding = Holding::new(Some(gate.clone()));
    let handle = start(host, &upstream, Arc::clone(&holding));
    {
        let mut client =
            WorkloadClient::connect(handle.port().expect("TCP"), host, upstream.port());
        client.send_request("GET", "/held", &[], b"");
        let deadline = Instant::now() + Duration::from_secs(10);
        while gate.waits.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the call is held");
            std::thread::sleep(Duration::from_millis(5));
        }
        // The client gives up and closes its connection.
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while holding.resolved.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the hold ends");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Past the approver's answer, nothing went upstream.
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(
        *holding.resolved.lock().unwrap(),
        vec![ApprovalVerdict::Abandoned]
    );
    assert_eq!(upstream.request_count(), 0);
}

/// **The gateway ends a hold at its time to live**, even when the gate answers later.
#[test]
fn a_gate_that_answers_past_the_time_to_live_is_expired() {
    let host = "held-late.test";
    let upstream = TlsUpstream::start(host);
    let gate = answering(
        ApprovalVerdict::Approved {
            approver: "ana".to_string(),
        },
        Duration::from_secs(3),
    );
    let holding = Holding::holding_for(Some(gate), Duration::from_millis(300));
    let handle = start(host, &upstream, Arc::clone(&holding));
    assert_eq!(status(&handle, host, &upstream, "/held"), 403);
    assert_eq!(
        *holding.resolved.lock().unwrap(),
        vec![ApprovalVerdict::Expired]
    );
    assert_eq!(upstream.request_count(), 0);
}
