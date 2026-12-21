//! The protocol view through the real gateway: read before a credential attaches, read as an
//! envelope only on the route that declares one, and refused when ambiguous.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use credentials::{
    Backend, DestinationPattern, InjectMode, Locator, RouteSpec, Vault, VaultConfig,
};
use egress_gateway::{
    BodyDigestKey, BodyState, CapabilitySet, CredentialCapability, EffectAttempt,
    EffectInterceptor, EffectOutcome, EffectPermit, HttpProtocol, JsonEnvelope, MitmConfig,
    MitmInterceptor, ProtocolView, ResponseLimits,
};

use harness::{TlsUpstream, WorkloadClient};

/// Allows every effect and keeps a copy of each request's protocol view.
struct ViewRecorder {
    views: Arc<Mutex<Vec<ProtocolView>>>,
}

impl EffectInterceptor for ViewRecorder {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if let EffectAttempt::HttpRequest { protocol, .. } = attempt {
            let view = protocol.expect("an HTTP request that is no handshake has a view");
            self.views.lock().unwrap().push(view.clone());
        }
        Ok(Box::new(Allowed))
    }
}

struct Allowed;

impl EffectPermit for Allowed {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

fn env_locator(secret: &str) -> Locator {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "PROTOCOL_VIEW_SECRET_{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: the name is unique to this call, so no other test reads or writes it.
    unsafe { std::env::set_var(&name, secret) };
    Locator::parse_uri(&format!("env://{name}")).unwrap()
}

/// The key the gateway digests request bodies with in these tests.
const DIGEST_KEY: [u8; 32] = [0x42; 32];

/// The envelope of a route whose in-process tools send `Operation`, `Service`, and `Input`.
fn orders_envelope() -> JsonEnvelope {
    JsonEnvelope {
        operation: "Operation".to_string(),
        service: Some("Service".to_string()),
        input: Some("Input".to_string()),
    }
}

#[test]
fn the_view_reads_a_declared_envelope_before_a_credential_attaches() {
    const SECRET: &str = "sk_live_protocol_view_secret";
    let host = "orders.acme.example";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let destination = DestinationPattern::parse(&format!("{host}:{port}")).unwrap();
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination.clone(),
            env_locator(SECRET),
            InjectMode::header("Bearer {}".to_string(), None).unwrap(),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        destination.clone(),
        Arc::new(opened.into_vault()),
    )]);
    let views = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_ca_pems: vec![upstream.ca_pem()],
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            envelopes: vec![(destination, orders_envelope())],
            body_digest_key: Some(BodyDigestKey::new(&DIGEST_KEY)),
            ..MitmConfig::default()
        },
        controls,
        Arc::new(ViewRecorder {
            views: Arc::clone(&views),
        }),
    )
    .unwrap();
    let proxy = handle.port().unwrap();

    // Exactly what an in-process tool sends: a JSON envelope, and no `X-Amz-Target`.
    let body = br#"{"Operation":"com.example#CancelOrder","Service":"com.example#Orders","Input":{"orderId":"ORD-1"}}"#;
    let authorization = format!("Bearer {phantom}");
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request(
        "POST",
        "/",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &authorization),
        ],
        body,
    );
    assert_eq!(client.read_status(), 200);
    assert_eq!(
        upstream.last_request().header("authorization").as_deref(),
        Some(format!("Bearer {SECRET}").as_str()),
        "the credential reached the upstream"
    );

    let seen = views.lock().unwrap().clone();
    let [view] = seen.as_slice() else {
        panic!("one request, one view: {seen:?}");
    };
    assert_eq!(view.protocol(), HttpProtocol::JsonEnvelope);
    assert_eq!(view.service(), Some("Orders"));
    assert_eq!(view.operation(), Some("CancelOrder"));
    assert_eq!(view.body_state(), BodyState::Parsed);
    let keyed = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &DIGEST_KEY),
        body,
    );
    assert_eq!(
        view.body_digest().map(<[u8; 32]>::as_slice),
        Some(keyed.as_ref()),
        "the digest is the keyed digest of the body the workload sent"
    );
    assert_ne!(
        view.body_digest().map(<[u8; 32]>::as_slice),
        Some(ring::digest::digest(&ring::digest::SHA256, body).as_ref()),
        "a guessed body can't be tested against the record without the key"
    );
    assert_eq!(
        format!("{:?}", BodyDigestKey::new(&DIGEST_KEY)),
        "BodyDigestKey(<redacted>)"
    );
    assert!(!format!("{view:?}").contains(SECRET));

    // An envelope that a target contradicts is refused before any request effect.
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request("POST", "/", &[("X-Amz-Target", "Orders.GetOrder")], body);
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(
        response.contains("ambiguous protocol framing"),
        "{response}"
    );
    assert_eq!(
        views.lock().unwrap().len(),
        1,
        "the ambiguous request raised no request effect"
    );

    // So is a coded body, or one that is not a JSON object, on the envelope route.
    for (headers, sent) in [
        (
            &[("Content-Encoding", "gzip")][..],
            &b"\x1f\x8b\x08\x00"[..],
        ),
        (
            &[("Content-Type", "application/json")],
            br#"[{"Operation":"x"}]"#,
        ),
    ] {
        let mut client = WorkloadClient::connect(proxy, host, port);
        client.send_request("POST", "/", headers, sent);
        let response = client.read_response();
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        assert!(
            response.contains("ambiguous protocol framing"),
            "{response}"
        );
    }
    assert_eq!(views.lock().unwrap().len(), 1, "no request effect");
}

/// **The view reads the request before a credential attaches**: the query credential reaches the
/// upstream, and the view names the workload's `Action` and holds neither the secret nor the
/// placeholder.
#[test]
fn the_view_names_what_the_workload_sent_and_not_the_credential() {
    const SECRET: &str = "sk_live_query_param_secret";
    let host = "queue.acme.example";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let destination = DestinationPattern::parse(&format!("{host}:{port}")).unwrap();
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant").route(
        RouteSpec::opaque(
            destination.clone(),
            env_locator(SECRET),
            InjectMode::query_param("api_key").unwrap(),
        ),
    ))
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let controls = CapabilitySet::new(vec![CredentialCapability::new(
        destination,
        Arc::new(opened.into_vault()),
    )]);
    let views = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_ca_pems: vec![upstream.ca_pem()],
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            ..MitmConfig::default()
        },
        controls,
        Arc::new(ViewRecorder {
            views: Arc::clone(&views),
        }),
    )
    .unwrap();
    let mut client = WorkloadClient::connect(handle.port().unwrap(), host, port);
    client.send_request(
        "GET",
        &format!("/?Action=ListQueues&api_key={phantom}"),
        &[],
        b"",
    );
    assert_eq!(client.read_status(), 200);
    assert!(
        upstream.last_request().raw.contains(SECRET),
        "the credential reached the upstream"
    );
    let seen = views.lock().unwrap().clone();
    let [view] = seen.as_slice() else {
        panic!("one request, one view: {seen:?}");
    };
    assert_eq!(view.protocol(), HttpProtocol::AwsQuery);
    assert_eq!(view.operation(), Some("ListQueues"));
    let shown = format!("{view:?}");
    assert!(
        !shown.contains(SECRET) && !shown.contains(&phantom),
        "{shown}"
    );
}

/// A path, its headers, its body, and the protocol, operation, and body state the view reads.
type Case<'a> = (
    &'a str,
    Vec<(&'a str, &'a str)>,
    &'a [u8],
    HttpProtocol,
    Option<&'a str>,
    BodyState,
);

/// **Each AWS protocol is named through the real gateway, and only two calls are refused.** The
/// interceptor allows every effect, as log-only mode does, so the one `400` is the gateway's own:
/// it comes before policy, so log-only mode keeps it. A compressed form body passes.
#[test]
fn the_gateway_names_each_protocol_and_refuses_only_two_calls_before_policy() {
    let host = "api.acme.example";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let views = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_ca_pems: vec![upstream.ca_pem()],
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            body_digest_key: Some(BodyDigestKey::new(&DIGEST_KEY)),
            ..MitmConfig::default()
        },
        CapabilitySet::new(Vec::new()),
        Arc::new(ViewRecorder {
            views: Arc::clone(&views),
        }),
    )
    .unwrap();
    let proxy = handle.port().unwrap();
    let send = |path: &str, headers: &[(&str, &str)], body: &[u8]| {
        let mut client = WorkloadClient::connect(proxy, host, port);
        client.send_request("POST", path, headers, body);
        client.read_response()
    };
    let form = ("Content-Type", "application/x-www-form-urlencoded");
    let cbor_map = [0xa1, 0x61, b'a', 0x01];
    let cases: [Case<'_>; 5] = [
        (
            "/",
            vec![("X-Amz-Target", "DynamoDB_20120810.DeleteTable")],
            br#"{"TableName":"t"}"#,
            HttpProtocol::AwsJson,
            Some("DeleteTable"),
            BodyState::Parsed,
        ),
        (
            "/service/Orders/operation/GetOrder",
            vec![("Smithy-Protocol", "rpc-v2-cbor")],
            &cbor_map,
            HttpProtocol::SmithyRpcCbor,
            Some("GetOrder"),
            BodyState::Parsed,
        ),
        (
            "/",
            vec![form],
            b"Action=DeleteQueue&QueueUrl=q",
            HttpProtocol::AwsQuery,
            Some("DeleteQueue"),
            BodyState::Untyped,
        ),
        (
            "/chat",
            vec![("Content-Type", "application/json")],
            br#"{"model":"m"}"#,
            HttpProtocol::Unknown,
            None,
            BodyState::Untyped,
        ),
        (
            "/",
            vec![form, ("Content-Encoding", "gzip")],
            b"\x1f\x8b\x08\x00",
            HttpProtocol::Unknown,
            None,
            BodyState::Encoded,
        ),
    ];
    for (index, (path, headers, body, protocol, operation, body_state)) in
        cases.into_iter().enumerate()
    {
        let response = send(path, &headers, body);
        assert!(response.starts_with("HTTP/1.1 200 "), "{path}: {response}");
        let view = views.lock().unwrap()[index].clone();
        assert_eq!(view.protocol(), protocol, "{path}");
        assert_eq!(view.operation(), operation, "{path}");
        assert_eq!(view.body_state(), body_state, "{path}");
        // Only a named call's body is digested.
        assert_eq!(view.body_digest().is_some(), operation.is_some(), "{path}");
    }

    let response = send(
        "/?Action=CancelOrder",
        &[("X-Amz-Target", "Orders.GetOrder")],
        b"{}",
    );
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(
        response.contains("ambiguous protocol framing"),
        "{response}"
    );
    assert_eq!(
        views.lock().unwrap().len(),
        5,
        "the refusal came before policy"
    );
}

#[test]
fn an_envelope_is_read_only_on_its_route_and_its_body_never_streams() {
    let host = "orders.acme.example";
    let upstream = TlsUpstream::start(host);
    let port = upstream.port();
    let views = Arc::new(Mutex::new(Vec::new()));
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_ca_pems: vec![upstream.ca_pem()],
            dns_overrides: vec![(host.to_string(), "127.0.0.1".parse().unwrap())],
            envelopes: vec![(
                DestinationPattern::parse(&format!("{host}:{port}/orders")).unwrap(),
                orders_envelope(),
            )],
            response_limits: ResponseLimits {
                max_body_bytes: 256,
            },
            ..MitmConfig::default()
        },
        CapabilitySet::new(Vec::new()),
        Arc::new(ViewRecorder {
            views: Arc::clone(&views),
        }),
    )
    .unwrap();
    let proxy = handle.port().unwrap();
    let body = br#"{"Operation":"CancelOrder","Service":"Orders"}"#;

    // Another path of the same host declares no envelope, so its body is never read as one.
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request("POST", "/carts/1", &[], body);
    assert_eq!(client.read_status(), 200);
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request("POST", "/orders/1", &[], body);
    assert_eq!(client.read_status(), 200);
    let seen = views.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].protocol(), HttpProtocol::Unknown);
    assert_eq!(seen[0].operation(), None);
    assert_eq!(seen[1].protocol(), HttpProtocol::JsonEnvelope);
    assert_eq!(seen[1].operation(), Some("CancelOrder"));

    // A body over the read limit streams elsewhere, unread, but not on the envelope's route.
    let large = vec![b' '; 1024];
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request("POST", "/carts/1", &[], &large);
    assert_eq!(client.read_status(), 200);
    assert_eq!(
        views.lock().unwrap()[2].body_state(),
        BodyState::TooLarge,
        "a streamed body is not read"
    );
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request("POST", "/orders/1", &[], &large);
    let response = client.read_response();
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    assert!(response.contains("JSON envelope"), "{response}");
    // A form body streams too, as before, and names no `Action` the query could contradict.
    let mut client = WorkloadClient::connect(proxy, host, port);
    client.send_request(
        "POST",
        "/carts/1?Action=ListQueues",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &large,
    );
    assert_eq!(client.read_status(), 200);
    let seen = views.lock().unwrap().clone();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[3].operation(), None);
    assert_eq!(seen[3].body_state(), BodyState::TooLarge);
}
