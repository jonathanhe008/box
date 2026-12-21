//! The call an HTTP request makes, as `http:request` reads it: in the request context, and in the
//! history a temporal rule reads.

use std::path::PathBuf;

use policy::{Delivery, GovernedBox, HttpView, Outcome, Policy, PolicyEngine, Principal, Request};

/// The view of an envelope request that names `operation` of the acme order service.
fn envelope(operation: &str) -> HttpView<'_> {
    HttpView {
        protocol: egress_gateway::HttpProtocol::JsonEnvelope,
        service: Some("Orders"),
        operation: Some(operation),
        body_state: egress_gateway::BodyState::Parsed,
    }
}

fn request(view: HttpView<'_>) -> Request<'_> {
    Request::Http {
        host: "orders.acme.example",
        port: 443,
        method: "POST",
        path: "/",
        body_bytes: 64,
        intercepted: true,
        websocket: false,
        view,
    }
}

fn delivered(view: HttpView<'_>) -> Outcome<'_> {
    Outcome::Http {
        host: "orders.acme.example",
        port: 443,
        method: "POST",
        path: "/",
        delivery: Delivery::Completed { bytes: 64 },
        status: Some(200),
        intercepted: true,
        websocket: false,
        view,
    }
}

fn open(text: &str) -> (PolicyEngine, tempfile::TempDir) {
    let history = tempfile::tempdir().expect("history directory");
    let policy = PolicyEngine::open(
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: text.to_string(),
        }],
        &history.path().join("dogwood.redb"),
    )
    .expect("the policy loads");
    (policy, history)
}

/// **A rule refuses one operation by name**, while another operation to the same host and path
/// passes, and a request that names no operation fails the guard.
#[test]
fn a_rule_reads_the_protocol_service_operation_and_body_state() {
    let (policy, _history) = open(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("no-cancel")
        forbid (principal, action == Box::Action::"http:request", resource)
        when {
            context.input.protocol == "json-envelope" && context.input.body_state == "parsed" &&
            context.input has service && context.input.service == "Orders" &&
            context.input has operation && context.input.operation == "CancelOrder"
        };
        "#,
    );
    let decide = |view| {
        policy
            .decide(
                &GovernedBox::assigned("orders"),
                &Principal::agent(),
                &request(view),
            )
            .0
            .is_allow()
    };
    assert!(!decide(envelope("CancelOrder")));
    assert!(decide(envelope("GetOrder")));
    assert!(decide(HttpView {
        body_state: egress_gateway::BodyState::Malformed,
        ..envelope("CancelOrder")
    }));
    assert!(decide(HttpView {
        service: Some("Carts"),
        ..envelope("CancelOrder")
    }));
    assert!(decide(HttpView::UNKNOWN), "a request that names nothing");
}

/// **A permit-list holds for every request to a host**, as `actions.md` teaches: a request whose
/// call Box can't name matches no permit, where a lone `forbid` would let it through.
#[test]
fn a_permit_list_of_operations_refuses_a_call_box_cannot_name() {
    let (policy, _history) = open(
        r#"
        @id("orders.calls")
        permit (principal, action == Box::Action::"http:request", resource)
        when {
            context.input.host == "orders.acme.example" &&
            context.input has operation &&
            ["GetOrder", "ListOrders"].contains(context.input.operation)
        };
        "#,
    );
    let decide = |view| {
        policy
            .decide(
                &GovernedBox::assigned("orders"),
                &Principal::agent(),
                &request(view),
            )
            .0
            .is_allow()
    };
    assert!(decide(envelope("GetOrder")));
    assert!(!decide(envelope("CancelOrder")));
    assert!(!decide(envelope("getorder")), "names compare exactly");
    assert!(
        !decide(HttpView::UNKNOWN),
        "an unnamed call matches no permit"
    );
    assert!(!decide(HttpView {
        operation: None,
        body_state: egress_gateway::BodyState::Encoded,
        ..envelope("GetOrder")
    }));
}

/// **History carries the call**, so a temporal rule counts one operation of one service: once a
/// `CancelOrder` exchange is recorded, the next request is refused, and a `GetOrder` exchange
/// counts for nothing.
#[test]
fn a_temporal_rule_counts_one_operation_from_its_recorded_responses() {
    let (policy, _history) = open(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("one-cancel-an-hour")
        forbid (principal, action == Box::Action::"http:request", resource)
        when temporal {
            formerly within 1h (
                Box::Action::"http:request"::response{
                    input.protocol: "json-envelope",
                    input.service: "Orders",
                    input.operation: "CancelOrder",
                    input.body_state: "parsed"
                }
            )
        };
        "#,
    );
    let governed = GovernedBox::assigned("orders");
    let agent = Principal::agent();
    let exchange = |operation: &str| {
        let (decision, request_id) =
            policy.decide(&governed, &agent, &request(envelope(operation)));
        assert!(decision.is_allow(), "{operation}: {decision:?}");
        policy
            .record(
                &governed,
                &agent,
                &request_id.expect("the request records"),
                &delivered(envelope(operation)),
            )
            .expect("the outcome records");
    };
    exchange("GetOrder");
    exchange("GetOrder");
    exchange("CancelOrder");
    let (decision, _) = policy.decide(&governed, &agent, &request(envelope("GetOrder")));
    assert!(
        !decision.is_allow(),
        "a recorded CancelOrder response is in history: {decision:?}"
    );
}
