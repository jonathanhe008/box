//! Per-operation actions typed from a Smithy model: each operation of a declared service is its
//! own action, with `context.input.body` typed from its input.

#![cfg(feature = "egress-adapter")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use egress_gateway::{
    ApprovalVerdict, Claim, EffectAttempt, EffectInterceptor, EffectOutcome, HeaderMap, HeldEffect,
    JsonEnvelope, ProtocolView, RequestParts,
};
use policy::{
    ApprovalState, Decision, DecisionObserver, DenyReason, EgressPolicyInterceptor, GovernedBox,
    Operator, Policy, PolicyEngine, Principal,
};

const ACME: &str = include_str!("fixtures/acme-orders.smithy.json");

/// The route the acme model is declared on.
const ORDERS: &str = "orders";

/// The coarse grant, a forbid on one operation, and a forbid on another's typed body.
const RULES: &str = r#"
@id("egress")
permit (principal, action == Box::Action::"http:request", resource);

@id("orders.no-cancel")
forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource);

@id("orders.own-only")
forbid (principal, action == com_example_Orders::Action::"GetOrder", resource)
when { context.input has body && context.input.body has orderId &&
       context.input.body.orderId like "ORD-OTHER-*" };
"#;

type Seen = Arc<Mutex<Vec<(String, Decision, Option<bool>)>>>;

/// Keeps every verdict, and whether a declared operation is read-only.
struct Recorder(Seen);

impl DecisionObserver for Recorder {
    fn observed(&self, action: &str, _resource: &str, decision: &Decision) {
        self.0
            .lock()
            .unwrap()
            .push((action.to_string(), decision.clone(), None));
    }

    fn observed_operation(
        &self,
        action: &str,
        _resource: &str,
        decision: &Decision,
        read_only: bool,
    ) {
        self.0
            .lock()
            .unwrap()
            .push((action.to_string(), decision.clone(), Some(read_only)));
    }
}

struct Fixture {
    interceptor: Arc<dyn EffectInterceptor>,
    seen: Seen,
    history: tempfile::TempDir,
}

fn acme(rules: &str, log_only: bool) -> Fixture {
    acme_model(ACME, rules, log_only)
}

fn acme_model(model: &str, rules: &str, log_only: bool) -> Fixture {
    let history = tempfile::tempdir().expect("history directory");
    let seen = Seen::default();
    let policy = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: rules.to_string(),
        }],
        &history.path().join("dogwood.redb"),
    )
    .expect("the policy opens before its operations are declared")
    .observed_by(Arc::new(Recorder(Arc::clone(&seen))));
    let policy = if log_only { policy.log_only() } else { policy };
    policy
        .declare_smithy_model(model, &[ORDERS.to_string()], &[])
        .expect("the model declares");
    Fixture {
        interceptor: EgressPolicyInterceptor::into_handle(
            Arc::new(policy),
            Principal::agent(),
            GovernedBox::assigned("acme"),
        ),
        seen,
        history,
    }
}

impl Fixture {
    /// Send one request through the policy door, as the gateway presents it.
    fn send(
        &self,
        headers: &[(&str, &str)],
        body: &[u8],
        envelope: Option<&JsonEnvelope>,
    ) -> Result<(), String> {
        self.send_to(("POST", "/", ""), headers, body, envelope)
    }

    fn send_to(
        &self,
        request: (&str, &str, &str),
        headers: &[(&str, &str)],
        body: &[u8],
        envelope: Option<&JsonEnvelope>,
    ) -> Result<(), String> {
        self.send_on(ORDERS, request, headers, body, envelope)
    }

    /// Send one request to a destination of `route`.
    fn send_on(
        &self,
        route: &str,
        request: (&str, &str, &str),
        headers: &[(&str, &str)],
        body: &[u8],
        envelope: Option<&JsonEnvelope>,
    ) -> Result<(), String> {
        self.attempt_on(
            route,
            request,
            headers,
            body,
            envelope,
            |attempt| match self.interceptor.intercept(attempt) {
                Ok(permit) => {
                    permit
                        .record_outcome(EffectOutcome::Replied {
                            accepted_bytes: body.len(),
                            status: 200,
                        })
                        .expect("the outcome records");
                    Ok(())
                }
                Err(error) => Err(error.to_string()),
            },
        )
    }

    /// `act` on the attempt one request to a destination of `route` is, as the gateway presents it.
    fn attempt_on<R>(
        &self,
        route: &str,
        (method, path, query): (&str, &str, &str),
        headers: &[(&str, &str)],
        body: &[u8],
        envelope: Option<&JsonEnvelope>,
        act: impl FnOnce(&EffectAttempt<'_>) -> R,
    ) -> R {
        let headers = HeaderMap::from_pairs(
            headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string())),
        );
        let routes = [route.to_string()];
        let directory = self.interceptor.operations(&routes).expect("a catalog");
        let view = ProtocolView::classify_declared(
            RequestParts {
                method,
                path,
                query,
                headers: &headers,
                body,
                unread_body: false,
            },
            envelope,
            Some(&*directory),
        );
        let attempt = EffectAttempt::HttpRequest {
            host: "orders.acme.example",
            port: 443,
            method,
            path,
            body_bytes: body.len(),
            intercepted: true,
            websocket: false,
            mcp: None,
            mcp_source: None,
            protocol: Some(&view),
        };
        act(&attempt)
    }

    fn target(&self, operation: &str, body: &[u8]) -> Result<(), String> {
        let target = format!("Orders.{operation}");
        self.send(&[("X-Amz-Target", &target)], body, None)
    }

    /// Claim one `X-Amz-Target` call of `operation`, as a gateway that holds calls for an approver
    /// does.
    fn claim_target(&self, operation: &str, body: &[u8]) -> std::io::Result<Claim> {
        let target = format!("Orders.{operation}");
        self.attempt_on(
            ORDERS,
            ("POST", "/", ""),
            &[("X-Amz-Target", &target)],
            body,
            None,
            |attempt| self.interceptor.claim(attempt),
        )
    }

    /// The call `claim_target` holds.
    fn held_target(&self, operation: &str, body: &[u8]) -> Box<dyn HeldEffect> {
        match self.claim_target(operation, body) {
            Ok(Claim::Held(held)) => held,
            Ok(Claim::Permit(_)) => panic!("the approvable {operation} is admitted unheld"),
            Err(error) => panic!("the approvable {operation} is refused: {error}"),
        }
    }

    /// How many verdicts of a declared operation's action were reported.
    fn operations_seen(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, read_only)| read_only.is_some())
            .count()
    }

    fn last_operation(&self) -> (String, Decision, bool) {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|(action, decision, read_only)| {
                read_only.map(|read_only| (action.clone(), decision.clone(), read_only))
            })
            .expect("an operation was observed")
    }
}

#[test]
fn a_forbid_on_one_operation_refuses_it_while_another_on_the_same_host_and_path_passes() {
    let fixture = acme(RULES, false);
    let denied = fixture
        .target("CancelOrder", br#"{"orderId":"ORD-1"}"#)
        .expect_err("CancelOrder is forbidden by its action");
    assert!(denied.contains("per-operation gate"), "{denied}");
    let (action, decision, read_only) = fixture.last_operation();
    assert_eq!(action, r#"com_example_Orders::Action::"CancelOrder""#);
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
    assert!(!read_only);

    fixture
        .target("GetOrder", br#"{"orderId":"ORD-1"}"#)
        .expect("GetOrder of an own order passes");
    let (_, decision, read_only) = fixture.last_operation();
    assert!(decision.is_allow());
    assert!(read_only, "@readonly");
}

#[test]
fn a_forbid_on_a_typed_body_field_refuses_only_the_bodies_it_names() {
    let fixture = acme(RULES, false);
    fixture
        .target("GetOrder", br#"{"orderId":"ORD-1"}"#)
        .expect("an own order");
    fixture
        .target("GetOrder", br#"{"orderId":"ORD-OTHER-2"}"#)
        .expect_err("another's order");
    let (_, decision, _) = fixture.last_operation();
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
}

/// **Not default-deny**: an operation no rule names rides the `http:request` permit, typed or not,
/// readable or not.
#[test]
fn an_operation_no_rule_names_rides_the_coarse_permit() {
    let fixture = acme(RULES, false);
    fixture
        .send(
            &[
                ("X-Amz-Target", "Orders.ListCategoryTree"),
                ("Content-Encoding", "gzip"),
            ],
            b"\x1f\x8b",
            None,
        )
        .expect("an untyped operation no rule names passes");
    let only_cancel = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource);
        "#,
        false,
    );
    only_cancel
        .send(
            &[
                ("X-Amz-Target", "Orders.GetOrder"),
                ("Content-Encoding", "gzip"),
            ],
            b"\x1f\x8b",
            None,
        )
        .expect("a typed operation no rule names passes with any body");
}

/// **A body a naming rule needs but Box can't read is refused**, in log-only mode too: no rule
/// decided it, so it is no recorded policy denial for log-only mode to let through.
#[test]
fn an_unreadable_body_of_a_named_operation_is_refused_as_body_unreadable() {
    let fixture = acme(RULES, false);
    let refused = fixture
        .send(
            &[
                ("X-Amz-Target", "Orders.GetOrder"),
                ("Content-Encoding", "gzip"),
            ],
            b"\x1f\x8b",
            None,
        )
        .expect_err("a rule names GetOrder and Box can't read its body");
    assert!(refused.contains("body-unreadable"), "{refused}");
    let (_, decision, _) = fixture.last_operation();
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::BodyUnreadable,
            ..
        }
    ));
    fixture
        .target("GetOrder", b"")
        .expect("an empty body is a known one");

    let trial = acme(RULES, true);
    trial
        .send(
            &[
                ("X-Amz-Target", "Orders.GetOrder"),
                ("Content-Encoding", "gzip"),
            ],
            b"\x1f\x8b",
            None,
        )
        .expect_err("log-only mode still refuses a body Box can't read");
    let (_, decision, _) = trial.last_operation();
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::BodyUnreadable,
            ..
        }
    ));
}

/// `body_unreadable` stands only for a permit the body could have changed: a forbid that decided
/// without the body keeps its own reason. In log-only mode that forbid lets the call through, so
/// the body Box can't read refuses it.
#[test]
fn body_unreadable_replaces_only_a_permit() {
    let rules = RULES;
    let gzip = |operation: &str| {
        let target = format!("Orders.{operation}");
        [
            ("X-Amz-Target", target),
            ("Content-Encoding", "gzip".to_string()),
        ]
    };
    let send = |fixture: &Fixture, operation: &str| {
        let headers = gzip(operation);
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        fixture.send(&headers, b"\x1f\x8b", None)
    };

    let fixture = acme(rules, false);
    send(&fixture, "CancelOrder").expect_err("CancelOrder is forbidden");
    let (_, decision, _) = fixture.last_operation();
    assert!(
        matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ),
        "the forbid keeps its reason: {decision:?}"
    );

    let trial = acme(rules, true);
    let refused = send(&trial, "CancelOrder").expect_err("the body Box can't read refuses it");
    assert!(refused.contains("body-unreadable"), "{refused}");
}

/// A model that does not read is refused, and the services declared before it stay declared.
#[test]
fn a_refused_model_keeps_the_services_declared_before_it() {
    let history = tempfile::tempdir().expect("history directory");
    let policy = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: RULES.to_string(),
        }],
        &history.path().join("dogwood.redb"),
    )
    .expect("the policy opens");
    let routes = [ORDERS.to_string()];
    policy
        .declare_smithy_model(ACME, &routes, &[])
        .expect("the model declares");
    for refused in ["{}", r#"{"smithy":"3.0","shapes":{}}"#, "not json"] {
        let error = policy
            .declare_smithy_model(refused, &routes, &[])
            .expect_err("a model that does not read");
        assert!(
            error.to_string().contains("the Smithy model is refused"),
            "{error}"
        );
    }
    let fixture = Fixture {
        interceptor: EgressPolicyInterceptor::into_handle(
            Arc::new(policy),
            Principal::agent(),
            GovernedBox::assigned("acme"),
        ),
        seen: Seen::default(),
        history,
    };
    fixture
        .target("CancelOrder", br#"{"orderId":"ORD-1"}"#)
        .expect_err("CancelOrder is still its own action");
}

/// **On an envelope route the typed body is the input member**, and the envelope must name the
/// model's service; a positional input of a typed operation can't be read.
#[test]
fn an_envelope_route_types_its_input_member() {
    let fixture = acme(RULES, false);
    let envelope = JsonEnvelope {
        operation: "Operation".to_string(),
        service: Some("Service".to_string()),
        input: Some("Input".to_string()),
    };
    let call = |operation: &str, input: &str| {
        format!(
            r#"{{"Operation":"com.example#{operation}","Service":"com.example#Orders","Input":{input}}}"#
        )
    };
    fixture
        .send(
            &[],
            call("GetOrder", r#"{"orderId":"ORD-1"}"#).as_bytes(),
            Some(&envelope),
        )
        .expect("an own order");
    fixture
        .send(
            &[],
            call("GetOrder", r#"{"orderId":"ORD-OTHER-2"}"#).as_bytes(),
            Some(&envelope),
        )
        .expect_err("another's order, read from the input member");
    fixture
        .send(&[], call("CancelOrder", "{}").as_bytes(), Some(&envelope))
        .expect_err("the forbidden operation");
    let refused = fixture
        .send(
            &[],
            call("GetOrder", r#"["ORD-OTHER-2"]"#).as_bytes(),
            Some(&envelope),
        )
        .expect_err("a positional input a rule needs can't be read");
    assert!(refused.contains("body-unreadable"), "{refused}");

    // On a route the model covers, a service member the model doesn't declare could still reach
    // one of its operations on a lenient server, so a rule on them refuses it.
    let elsewhere = br#"{"Operation":"CancelOrder","Service":"com.other#Carts","Input":{}}"#;
    let refused = fixture
        .send(&[], elsewhere, Some(&envelope))
        .expect_err("an undeclared service on a covered route is unreadable");
    assert!(refused.contains("body-unreadable"), "{refused}");
    fixture
        .send_on("carts", ("POST", "/", ""), &[], elsewhere, Some(&envelope))
        .expect("off the model's routes it is no operation of the model");
}

/// **`@sensitive` members never reach policy**: a rule that asks for one never sees it, no
/// history holds it, and the call is still judged on the rest of its body.
#[test]
fn a_sensitive_member_never_reaches_a_rule_or_history() {
    let fixture = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("orders.token-seen")
        forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource)
        when { context.input has body && context.input.body has paymentToken };
        @id("orders.no-fraud-cancel")
        forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource)
        when { context.input has body && context.input.body has reason &&
               context.input.body.reason == "fraud" };
        "#,
        false,
    );
    fixture
        .target(
            "CancelOrder",
            br#"{"orderId":"ORD-1","reason":"late-7f3a","paymentToken":"tok_live_9c1e"}"#,
        )
        .expect("no rule sees the sensitive member");
    let (_, decision, _) = fixture.last_operation();
    assert!(decision.is_allow(), "{decision:?}");
    assert!(!format!("{decision:?}").contains("tok_live_9c1e"));
    fixture
        .target(
            "CancelOrder",
            br#"{"orderId":"ORD-1","reason":"fraud","paymentToken":"tok_live_9c1e"}"#,
        )
        .expect_err("the rule reads the rest of the body");

    let mut stored = Vec::new();
    for entry in std::fs::read_dir(fixture.history.path()).expect("history directory") {
        stored.extend(std::fs::read(entry.expect("an entry").path()).expect("history reads"));
    }
    let holds = |needle: &[u8]| stored.windows(needle.len()).any(|window| window == needle);
    assert!(holds(b"late-7f3a"), "history holds the rest of the body");
    assert!(
        !holds(b"tok_live_9c1e"),
        "no history holds the sensitive member"
    );
}

/// **A body that does not fit its operation's input is an unreadable one**: it rides the coarse
/// permit when no rule names the operation, and is refused as `body_unreadable` when one does.
#[test]
fn a_body_that_does_not_fit_its_input_is_judged_as_unreadable() {
    let unnamed = acme(
        r#"permit (principal, action == Box::Action::"http:request", resource);"#,
        false,
    );
    let named = acme(RULES, false);
    named
        .target("GetOrder", br#"{"orderId":"ORD-1","since":"2024"}"#)
        .expect("a member the model does not declare is ignored, as a Smithy server ignores it");
    named
        .target("GetOrder", br#"{"orderId":"ORD-OTHER-2","since":"2024"}"#)
        .expect_err("and the declared members are still read");
    // Smithy makes an `@input` structure's members optional to the client, so a body without
    // `orderId` is one a client built from a newer model sends, and it fits.
    named
        .target("GetOrder", b"{}")
        .expect("an @input member is client-optional");
    for body in [&br#"{"orderId":5}"#[..], br#"{"orderId":null}"#] {
        unnamed
            .target("GetOrder", body)
            .expect("no rule names GetOrder, so its body is not judged");
        assert!(unnamed.last_operation().1.is_allow());
        let refused = named
            .target("GetOrder", body)
            .expect_err("a rule names GetOrder and the body does not fit");
        assert!(refused.contains("body-unreadable"), "{refused}");
    }
}

/// The acme model with `ListCategoryTree`'s input marked `@sensitive`, so Box leaves the
/// operation untyped.
fn untyped_tree() -> String {
    let model = ACME.replacen(
        "\"com.example#ListCategoryTreeInput\": {\n      \"type\": \"structure\",",
        "\"com.example#ListCategoryTreeInput\": {\n      \"type\": \"structure\",\n      \"traits\": { \"smithy.api#sensitive\": {} },",
        1,
    );
    assert_ne!(
        model, ACME,
        "the fixture spells the input as the test expects"
    );
    model
}

/// **Every operation is its own action**: a rule may name one whose input Box left untyped, and
/// such an operation has no body for `body_unreadable` to stand for.
#[test]
fn an_untyped_operation_is_still_its_own_action() {
    let model = untyped_tree();
    let acme = |rules: &str, log_only: bool| acme_model(&model, rules, log_only);
    let forbidden = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("tree.never")
        forbid (principal, action == com_example_Orders::Action::"ListCategoryTree", resource);
        "#,
        false,
    );
    forbidden
        .target("ListCategoryTree", br#"{"root":{"name":"a"}}"#)
        .expect_err("the rule on an untyped operation loads and decides");
    let (action, decision, read_only) = forbidden.last_operation();
    assert_eq!(action, r#"com_example_Orders::Action::"ListCategoryTree""#);
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
    assert!(read_only);

    let permitted = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("tree.reads")
        permit (principal, action == com_example_Orders::Action::"ListCategoryTree", resource);
        "#,
        false,
    );
    permitted
        .send(
            &[
                ("X-Amz-Target", "Orders.ListCategoryTree"),
                ("Content-Encoding", "gzip"),
            ],
            b"\x1f\x8b",
            None,
        )
        .expect("an untyped operation has no body a rule could need");
}

/// **Leaving the service out of an envelope does not leave the operation's rules behind**: an
/// envelope that names no service is the declared service that declares its operation.
#[test]
fn an_envelope_without_its_service_member_is_still_the_declared_operation() {
    let fixture = acme(RULES, false);
    let envelope = JsonEnvelope {
        operation: "Operation".to_string(),
        service: Some("Service".to_string()),
        input: Some("Input".to_string()),
    };
    fixture
        .send(
            &[],
            br#"{"Operation":"com.example#CancelOrder","Input":{"orderId":"ORD-1"}}"#,
            Some(&envelope),
        )
        .expect_err("CancelOrder is forbidden without its service member too");
    fixture
        .send(
            &[],
            br#"{"Operation":"GetOrder","Input":{"orderId":"ORD-OTHER-2"}}"#,
            Some(&envelope),
        )
        .expect_err("and its input is typed");
}

/// **A service is its operations in every protocol it carries**: switching protocol does not get
/// past a rule, and a body in a protocol the service does not type is unreadable.
#[test]
fn a_service_is_its_operations_in_every_protocol_it_carries() {
    let model = ACME.replace(
        r#""aws.protocols#awsJson1_0": {}"#,
        r#""aws.protocols#awsJson1_0": {}, "aws.protocols#restJson1": {}"#,
    );
    let fixture = acme_model(&model, RULES, false);
    fixture
        .send_to(
            ("POST", "/orders/ORD-1/cancel", ""),
            &[],
            br#"{"cancelReason":"late"}"#,
            None,
        )
        .expect_err("CancelOrder through its URI template");
    let (action, ..) = fixture.last_operation();
    assert_eq!(action, r#"com_example_Orders::Action::"CancelOrder""#);
    let refused = fixture
        .send_to(("GET", "/orders/ORD-OTHER-2", ""), &[], b"", None)
        .expect_err("a rule reads GetOrder's body, and REST JSON carries orderId in the path");
    assert!(refused.contains("body-unreadable"), "{refused}");
    fixture
        .target("GetOrder", br#"{"orderId":"ORD-1"}"#)
        .expect("the typing protocol is read");
}

/// **A model's operations are identified only on its routes**: the same call to another route's
/// destination is no operation of the model, and rides the `http:request` permit.
#[test]
fn a_model_names_no_operation_off_its_routes() {
    let fixture = acme(RULES, false);
    let target = [("X-Amz-Target", "Orders.CancelOrder")];
    fixture
        .send_on(
            "carts",
            ("POST", "/", ""),
            &target,
            br#"{"orderId":"ORD-1"}"#,
            None,
        )
        .expect("CancelOrder on another route's host is not the model's operation");
    fixture
        .send(&target, br#"{"orderId":"ORD-1"}"#, None)
        .expect_err("on its own route it is");
}

/// **An envelope body whose call Box can't read is not a call to nothing**: on a route a model
/// covers it is refused as `body_unreadable` when a rule names any of the model's operations, and
/// rides the coarse permit when none does.
#[test]
fn an_envelope_body_whose_call_box_cannot_read_is_refused_when_a_rule_names_an_operation() {
    let envelope = JsonEnvelope {
        operation: "Operation".to_string(),
        service: Some("Service".to_string()),
        input: Some("Input".to_string()),
    };
    let unreadable = [
        &br#"{"Input":{"orderId":"ORD-1"}}"#[..],
        br#"{"Operation":"GetOrder","Input":{}} {"Operation":"CancelOrder","Input":{}}"#,
        // A name a lenient server could trim or match without case.
        br#"{"Operation":" CancelOrder","Input":{}}"#,
        br#"{"Operation":"cancelOrder","Input":{}}"#,
        br#"{"Operation":"CancelOrder","Service":"Orders ","Input":{}}"#,
    ];
    let named = acme(RULES, false);
    let unnamed = acme(
        r#"permit (principal, action == Box::Action::"http:request", resource);"#,
        false,
    );
    let trial = acme(RULES, true);
    for body in unreadable {
        let refused = named
            .send(&[], body, Some(&envelope))
            .expect_err("a rule names one of the route's operations");
        assert!(refused.contains("body-unreadable"), "{refused}");
        assert!(refused.contains("its operation unread"), "{refused}");
        unnamed
            .send(&[], body, Some(&envelope))
            .expect("no rule names an operation of the model");
        trial
            .send(&[], body, Some(&envelope))
            .expect_err("log-only mode still refuses a call Box can't read");
        named
            .send_on("carts", ("POST", "/", ""), &[], body, Some(&envelope))
            .expect("no model covers another route");
    }
}

/// **`check` refuses what a box refuses when it declares its models**: a rule that does not fit a
/// declared operation's input, and a model that does not read.
#[test]
fn check_declares_the_models_as_a_box_does() {
    let misfit = r#"
        permit (principal, action == Box::Action::"http:request", resource);
        forbid (principal, action == com_example_Orders::Action::"GetOrder", resource)
        when { context.input has body && context.input.body.shippedTo == "home" };
    "#;
    let sources = |text: &str| {
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: text.to_string(),
        }]
    };
    // A box with no MCP server to discover declares its models, then checks every rule fits.
    let run = |text: &str| {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            sources(text),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged policy opens");
        engine
            .declare_smithy_model(ACME, &[ORDERS.to_string()], &[])
            .map_err(|error| error.to_string())?;
        engine.check_declared().map_err(|error| error.to_string())
    };
    let refused = run(misfit).expect_err("the box refuses a rule its model's types don't fit");
    assert!(
        refused.contains("rule 2") && refused.contains("doesn't fit the operations"),
        "{refused}"
    );
    run(RULES).expect("a box whose every rule fits starts");

    let grammars = policy::ToolGrammars::default();
    let check = |text: &str, complete: bool, models: &[&str]| {
        let models: Vec<String> = models.iter().map(|model| model.to_string()).collect();
        PolicyEngine::check_with_smithy_models(
            &Operator::unanchored(),
            &sources(text),
            complete,
            &grammars,
            &models,
            &[],
        )
    };
    assert!(
        !check(misfit, true, &[ACME]).errors().is_empty(),
        "check refuses it too"
    );
    for complete in [true, false] {
        assert!(
            !check(RULES, complete, &[r#"{"smithy":"3.0","shapes":{}}"#])
                .errors()
                .is_empty(),
            "a model that does not read"
        );
    }
    let fits = check(RULES, true, &[ACME]);
    assert!(fits.errors().is_empty(), "{:?}", fits.errors());
    assert!(fits.unchecked().is_empty());
    // With an MCP server left to discover, a box waits for its schema, so check leaves the rule
    // for the running box, as it leaves a per-tool rule.
    let waiting = check(misfit, false, &[ACME]);
    assert!(waiting.errors().is_empty(), "{:?}", waiting.errors());
}

/// **One service, one model**: the same model declared on two routes is reached on both, and a
/// different model that declares the same service is refused rather than replacing it.
#[test]
fn a_service_is_declared_by_one_model_and_merges_its_routes() {
    let history = tempfile::tempdir().expect("history directory");
    let policy = PolicyEngine::open_staged(
        &Operator::unanchored(),
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: RULES.to_string(),
        }],
        &history.path().join("dogwood.redb"),
    )
    .expect("the policy opens");
    policy
        .declare_smithy_model(ACME, &[ORDERS.to_string()], &[])
        .expect("the model declares");
    policy
        .declare_smithy_model(ACME, &["orders-eu".to_string()], &[])
        .expect("the same model on another route");
    let other = ACME.replace(r#""smithy.api#readonly": {},"#, "");
    let refused = policy
        .declare_smithy_model(&other, &["carts".to_string()], &[])
        .expect_err("another model of the same service")
        .to_string();
    assert!(
        refused.contains("already declared by another model"),
        "{refused}"
    );
    let fixture = Fixture {
        interceptor: EgressPolicyInterceptor::into_handle(
            Arc::new(policy),
            Principal::agent(),
            GovernedBox::assigned("acme"),
        ),
        seen: Seen::default(),
        history,
    };
    let target = [("X-Amz-Target", "Orders.CancelOrder")];
    for route in [ORDERS, "orders-eu"] {
        fixture
            .send_on(
                route,
                ("POST", "/", ""),
                &target,
                br#"{"orderId":"ORD-1"}"#,
                None,
            )
            .expect_err("both routes reach the service");
    }
    fixture
        .send_on(
            "carts",
            ("POST", "/", ""),
            &target,
            br#"{"orderId":"ORD-1"}"#,
            None,
        )
        .expect("the refused model's route reaches nothing");
}

/// **A member named like a declared one only under case folding is unreadable**: a lenient
/// server could read it as the declared member, so a rule on the operation refuses the body,
/// and an operation no rule names rides the coarse permit.
#[test]
fn an_input_member_that_differs_only_in_case_makes_the_body_unreadable() {
    let named = acme(RULES, false);
    let unnamed = acme(
        r#"permit (principal, action == Box::Action::"http:request", resource);"#,
        false,
    );
    for body in [
        &br#"{"orderId":"ORD-1","ORDERID":"ORD-OTHER-2"}"#[..],
        br#"{"orderId":"ORD-1","OrderId":"ORD-OTHER-2"}"#,
        br#"{"OrderId":"ORD-OTHER-2"}"#,
    ] {
        let refused = named
            .target("GetOrder", body)
            .expect_err("GetOrder is named and its body is not read for certain");
        assert!(refused.contains("body-unreadable"), "{refused}");
        unnamed
            .target("GetOrder", body)
            .expect("no rule names GetOrder");
    }
    // A nested member folds the same way.
    let nested = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource)
        when { context.input has body && context.input.body has reason &&
               context.input.body.reason == "fraud" };
        "#,
        false,
    );
    let refused = nested
        .target(
            "CancelOrder",
            br#"{"orderId":"ORD-1","items":[{"sku":"ok","SKU":"banned"}]}"#,
        )
        .expect_err("a folded member inside a list item");
    assert!(refused.contains("body-unreadable"), "{refused}");
    nested
        .target(
            "CancelOrder",
            br#"{"orderId":"ORD-1","items":[{"sku":"ok"}]}"#,
        )
        .expect("an exact body reads");
}

/// **A rule that reads the input of an operation Box left untyped is refused**, when the box
/// declares its models and in `check`, naming the rule and why the operation is untyped: such a
/// rule would load and never apply. A rule that decides the operation on its head alone loads.
#[test]
fn a_rule_reading_the_input_of_an_untyped_operation_is_refused() {
    let reads = r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("tree.no-root")
        forbid (principal, action == com_example_Orders::Action::"ListCategoryTree", resource)
        when { context.input has body && context.input.body has root };
    "#;
    let head_only = r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("tree.never")
        forbid (principal, action == com_example_Orders::Action::"ListCategoryTree", resource);
    "#;
    let sources = |text: &str| {
        vec![Policy {
            origin: PathBuf::from("orders.dw"),
            text: text.to_string(),
        }]
    };
    let declare = |model: &str, text: &str| {
        let history = tempfile::tempdir().expect("history directory");
        let engine = PolicyEngine::open_staged(
            &Operator::unanchored(),
            sources(text),
            &history.path().join("dogwood.redb"),
        )
        .expect("the staged policy opens");
        engine
            .declare_smithy_model(model, &[ORDERS.to_string()], &[])
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    let check = |model: &str, text: &str| {
        PolicyEngine::check_with_smithy_models(
            &Operator::unanchored(),
            &sources(text),
            true,
            &policy::ToolGrammars::default(),
            &[model.to_string()],
            &[],
        )
    };
    // A sensitive input, and every operation of an AWS Query service, are untyped.
    let query = ACME.replace("aws.protocols#awsJson1_0", "aws.protocols#awsQuery");
    for (model, why) in [(untyped_tree(), "@sensitive"), (query, "AWS Query")] {
        let refused = declare(&model, reads).expect_err("a box refuses the rule");
        assert!(
            refused.contains("tree.no-root")
                && refused.contains("context.input.body")
                && refused.contains("ListCategoryTree")
                && refused.contains(why),
            "{refused}"
        );
        let checked = check(&model, reads);
        assert_eq!(checked.errors().len(), 1, "{:?}", checked.errors());
        let finding = checked.errors()[0].message();
        assert!(
            finding.contains("tree.no-root") && finding.contains(why),
            "{finding}"
        );
        declare(&model, head_only).expect("a rule on the head alone loads");
        assert!(check(&model, head_only).errors().is_empty());
    }
    declare(ACME, reads).expect("on a typed operation the rule loads");
}

/// **A target that names a declared call only in another case is refused when a rule names one of
/// the route's operations**: a lenient server could run it, so it can't ride the coarse permit.
#[test]
fn a_target_that_names_a_declared_call_in_another_case_is_refused() {
    let named = acme(RULES, false);
    let unnamed = acme(
        r#"permit (principal, action == Box::Action::"http:request", resource);"#,
        false,
    );
    for target in [
        "Orders.cancelOrder",
        "Orders.CANCELORDER",
        "orders.CancelOrder",
        "ORDERS.CancelOrder",
    ] {
        let refused = named
            .send(&[("X-Amz-Target", target)], br#"{"orderId":"ORD-1"}"#, None)
            .expect_err("a call Box can't read for certain");
        assert!(refused.contains("body-unreadable"), "{target}: {refused}");
        unnamed
            .send(&[("X-Amz-Target", target)], br#"{"orderId":"ORD-1"}"#, None)
            .expect("no rule names an operation of the model");
        named
            .send_on(
                "carts",
                ("POST", "/", ""),
                &[("X-Amz-Target", target)],
                br#"{"orderId":"ORD-1"}"#,
                None,
            )
            .expect("no model covers another route");
    }
    let rpc = named.send_to(
        ("POST", "/service/Orders/operation/cancelOrder", ""),
        &[("Smithy-Protocol", "rpc-v2-cbor")],
        b"",
        None,
    );
    // The service is awsJson1_0 only, so an RPC path names none of its calls.
    rpc.expect("an RPC path to an AWS JSON service is no call of it");
}

/// **A REST path a lenient server routes to a declared template is refused when a rule names one
/// of the route's operations**: one with a `;` segment parameter, or a literal in another case.
#[test]
fn a_rest_path_a_lenient_server_routes_to_a_template_is_refused() {
    let model = ACME.replace("aws.protocols#awsJson1_0", "aws.protocols#restJson1");
    let named = acme_model(&model, RULES, false);
    named
        .send_to(("POST", "/orders/ORD-1/cancel", ""), &[], b"{}", None)
        .expect_err("CancelOrder is forbidden");
    let (_, decision, _) = named.last_operation();
    assert!(matches!(
        decision,
        Decision::Deny {
            reason: DenyReason::Forbidden,
            ..
        }
    ));
    for path in [
        "/orders/ORD-1/cancel;x=1",
        "/orders;x=1/ORD-1/cancel",
        "/orders/ORD-1/Cancel",
    ] {
        let refused = named
            .send_to(("POST", path, ""), &[], b"{}", None)
            .expect_err("a path Box can't read for certain");
        assert!(refused.contains("body-unreadable"), "{path}: {refused}");
    }
}

/// **An Smithy RPC CBOR blob is left out of the typed input**, so a call that carries one is read on
/// its other members rather than refused as unreadable.
#[test]
fn a_cbor_blob_member_leaves_the_body_readable() {
    let model = ACME
        .replace("aws.protocols#awsJson1_0", "smithy.protocols#rpcv2Cbor")
        .replacen(
            "\"com.example#CancelOrderInput\": {\n      \"type\": \"structure\",\n      \"members\": {\n",
            "\"com.example#CancelOrderInput\": {\n      \"type\": \"structure\",\n      \"members\": {\n        \"data\": { \"target\": \"smithy.api#Blob\" },\n",
            1,
        );
    assert!(
        model.contains("smithy.api#Blob"),
        "the fixture spells the input as expected"
    );
    let fixture = acme_model(
        &model,
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("orders.no-fraud")
        forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource)
        when { context.input has body && context.input.body has orderId &&
               context.input.body.orderId == "ORD-FRAUD" };
        "#,
        false,
    );
    // {"orderId": <id>, "data": h'00'}
    let body = |id: &str| {
        let mut bytes = vec![0xa2, 0x67];
        bytes.extend(b"orderId");
        bytes.push(0x60 + u8::try_from(id.len()).unwrap());
        bytes.extend(id.as_bytes());
        bytes.push(0x64);
        bytes.extend(b"data");
        bytes.extend([0x41, 0x00]);
        bytes
    };
    let send = |id: &str| {
        fixture.send_to(
            ("POST", "/service/Orders/operation/CancelOrder", ""),
            &[("Smithy-Protocol", "rpc-v2-cbor")],
            &body(id),
            None,
        )
    };
    send("ORD-1").expect("a body with a blob is read on its other members");
    let refused = send("ORD-FRAUD").expect_err("the rule reads orderId");
    assert!(refused.contains("orders.no-fraud"), "{refused}");
}

/// **An empty body is the empty input**, as `{}` is: a server reads the two alike, so a rule
/// decides them alike.
#[test]
fn an_empty_body_is_decided_as_the_empty_input() {
    let fixture = acme(
        r#"
        permit (principal, action == Box::Action::"http:request", resource);
        @id("orders.needs-id")
        forbid (principal, action == com_example_Orders::Action::"GetOrder", resource)
        when { context.input has body && !(context.input.body has orderId) };
        "#,
        false,
    );
    for body in [&b""[..], b"{}"] {
        let refused = fixture
            .target("GetOrder", body)
            .expect_err("a body with no orderId");
        assert!(refused.contains("orders.needs-id"), "{refused}");
    }
    fixture
        .target("GetOrder", br#"{"orderId":"ORD-1"}"#)
        .expect("a body with one");
}

/// **A body past the typed-input bound is not typed**: a rule that names its operation refuses
/// it as unreadable, and an operation no rule names rides the coarse permit.
#[test]
fn a_body_past_the_typed_input_bound_is_unreadable() {
    let large = format!(r#"{{"orderId":"ORD-1","note":"{}"}}"#, "x".repeat(64 << 10));
    let named = acme(RULES, false);
    let refused = named
        .target("GetOrder", large.as_bytes())
        .expect_err("a rule names GetOrder");
    assert!(refused.contains("body-unreadable"), "{refused}");
    acme(
        r#"permit (principal, action == Box::Action::"http:request", resource);"#,
        false,
    )
    .target("GetOrder", large.as_bytes())
    .expect("no rule names GetOrder");
}

/// **`check` gives the answer `run` gives**: the same model listed twice starts a box and passes
/// `check`, and `check` shows the model's warnings.
#[test]
fn check_and_run_agree_on_a_model_listed_twice_and_check_shows_its_warnings() {
    let sources = vec![Policy {
        origin: PathBuf::from("orders.dw"),
        text: RULES.to_string(),
    }];
    let model = untyped_tree();
    let history = tempfile::tempdir().expect("history directory");
    let engine = PolicyEngine::open_staged(
        &Operator::unanchored(),
        sources.clone(),
        &history.path().join("dogwood.redb"),
    )
    .expect("the staged policy opens");
    for _ in 0..2 {
        engine
            .declare_smithy_model(&model, &[ORDERS.to_string()], &[])
            .expect("the same model declares twice");
    }
    engine.check_declared().expect("the box starts");
    let checked = PolicyEngine::check_with_smithy_models(
        &Operator::unanchored(),
        &sources,
        true,
        &policy::ToolGrammars::default(),
        &[model.clone(), model],
        &[],
    );
    assert!(checked.errors().is_empty(), "{:?}", checked.errors());
    assert!(
        checked
            .warnings()
            .iter()
            .any(|warning| warning.message().contains("ListCategoryTree")
                && warning.message().contains("left untyped")),
        "{:?}",
        checked.warnings()
    );
}

/// The coarse grant and an approvable forbid on `CancelOrder`.
const APPROVABLE_CANCEL: &str = r#"
@id("egress")
permit (principal, action == Box::Action::"http:request", resource);

@id("orders.ask-cancel")
@approve("Cancel order {context.input.body.orderId} for {context.input.body.reason}?")
@approve_ttl("30")
forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource);
"#;

fn approved() -> ApprovalVerdict {
    ApprovalVerdict::Approved {
        approver: "ana".to_string(),
    }
}

/// **An `@approve` forbid on an operation holds its call for an approver**: one ticket names the
/// operation's action and resource and fills the question from the typed body, which holds no
/// `@sensitive` member. The operation is reported only when the hold ends, once, and an approval
/// admits the call.
#[test]
fn an_approvable_forbid_on_an_operation_holds_the_call_and_an_approval_admits_it_once() {
    let fixture = acme(APPROVABLE_CANCEL, false);
    let body = br#"{"orderId":"ORD-1","reason":"late","paymentToken":"tok_live_9c1e"}"#;
    let held = fixture.held_target("CancelOrder", body);
    let ticket = held.ticket().clone();
    assert_eq!(
        ticket.action,
        r#"com_example_Orders::Action::"CancelOrder""#
    );
    assert_eq!(ticket.resource, "com.example#Orders/CancelOrder");
    assert_eq!(ticket.rule_id, "orders.ask-cancel");
    assert_eq!(ticket.question, r#"Cancel order "ORD-1" for "late"?"#);
    assert_eq!(
        ticket.input,
        serde_json::json!({"body": {"orderId": "ORD-1", "reason": "late"}}),
        "the approver reads the body the rule reads, without its sensitive member"
    );
    assert_eq!(ticket.ttl, std::time::Duration::from_secs(30));
    assert_eq!(
        fixture.operations_seen(),
        0,
        "a held operation is reported only when its hold ends"
    );

    let permit = held
        .resolve(approved())
        .expect("the approved call is admitted");
    permit
        .record_outcome(EffectOutcome::Replied {
            accepted_bytes: body.len(),
            status: 200,
        })
        .expect("the admitted call records");
    assert_eq!(
        fixture.operations_seen(),
        1,
        "the operation is reported once"
    );
    let (action, decision, read_only) = fixture.last_operation();
    assert_eq!(action, r#"com_example_Orders::Action::"CancelOrder""#);
    assert!(decision.is_allow(), "{decision:?}");
    let approval = decision.approval().expect("the permit states its approval");
    assert_eq!(approval.id, ticket.id);
    assert_eq!(approval.state, ApprovalState::Approved);
    assert_eq!(approval.approver.as_deref(), Some("ana"));
    assert!(!read_only);

    // An operation no rule holds is admitted unheld, and a later cancel is held again.
    assert!(matches!(
        fixture.claim_target("GetOrder", br#"{"orderId":"ORD-1"}"#),
        Ok(Claim::Permit(_))
    ));
    assert_ne!(
        fixture.held_target("CancelOrder", body).ticket().id,
        ticket.id,
        "each held call has its own ticket"
    );
}

/// **Every ending but an approval refuses the held operation** with its own approval state, and
/// reports it once; a hold dropped unanswered ends unavailable.
#[test]
fn every_other_ending_refuses_the_held_operation_with_its_state() {
    let fixture = acme(APPROVABLE_CANCEL, false);
    let body = br#"{"orderId":"ORD-1"}"#;
    let refused = |fixture: &Fixture, state: ApprovalState, before: usize| {
        assert_eq!(fixture.operations_seen(), before + 1, "{state:?}");
        let (_, decision, _) = fixture.last_operation();
        assert!(
            matches!(
                &decision,
                Decision::Deny {
                    reason: DenyReason::Approval(outcome),
                    ..
                } if outcome.state == state
            ),
            "{state:?}: {decision:?}"
        );
    };
    for (verdict, state) in [
        (
            ApprovalVerdict::Rejected {
                approver: "ana".to_string(),
            },
            ApprovalState::Rejected,
        ),
        (ApprovalVerdict::Expired, ApprovalState::Expired),
        (ApprovalVerdict::Unavailable, ApprovalState::Unavailable),
        (ApprovalVerdict::Abandoned, ApprovalState::Abandoned),
    ] {
        let before = fixture.operations_seen();
        let refusal = fixture
            .held_target("CancelOrder", body)
            .resolve(verdict.clone())
            .err()
            .unwrap_or_else(|| panic!("{verdict:?} refuses"));
        assert_eq!(
            refusal.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{verdict:?}"
        );
        assert!(
            refusal.to_string().contains("per-operation gate"),
            "{refusal}"
        );
        refused(&fixture, state, before);
    }
    let before = fixture.operations_seen();
    drop(fixture.held_target("CancelOrder", body));
    refused(&fixture, ApprovalState::Unavailable, before);
}

/// **Only a call every denying forbid lets an approver decide is held**: a forbid with no
/// `@approve` beside it denies at once, a gateway that holds nothing refuses it at once, a body
/// Box can't read is refused as unreadable rather than shown to an approver, and log-only mode
/// holds nothing and records that it would have asked.
#[test]
fn an_operation_is_held_only_when_every_denying_forbid_is_approvable() {
    let fixture = acme(
        &[
            APPROVABLE_CANCEL,
            r#"
            @id("orders.never-cancel-fraud")
            forbid (principal, action == com_example_Orders::Action::"CancelOrder", resource)
            when { context.input has body && context.input.body has reason &&
                   context.input.body.reason == "fraud" };
            "#,
        ]
        .concat(),
        false,
    );
    let fraud = br#"{"orderId":"ORD-1","reason":"fraud"}"#;
    let refusal = match fixture.claim_target("CancelOrder", fraud) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("a forbid with no @approve holds nothing"),
    };
    assert!(refusal.contains("orders.never-cancel-fraud"), "{refusal}");
    let (_, decision, _) = fixture.last_operation();
    assert!(
        matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ),
        "{decision:?}"
    );

    let refusal = fixture
        .target("CancelOrder", br#"{"orderId":"ORD-1"}"#)
        .expect_err("a gateway that holds nothing refuses the approvable call");
    assert!(refusal.contains("requires an approval"), "{refusal}");

    let unreadable = fixture.attempt_on(
        ORDERS,
        ("POST", "/", ""),
        &[
            ("X-Amz-Target", "Orders.CancelOrder"),
            ("Content-Encoding", "gzip"),
        ],
        b"\x1f\x8b",
        None,
        |attempt| match fixture.interceptor.claim(attempt) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("a body Box can't read is never held"),
        },
    );
    assert!(unreadable.contains("body-unreadable"), "{unreadable}");

    let trial = acme(APPROVABLE_CANCEL, true);
    assert!(matches!(
        trial.claim_target("CancelOrder", br#"{"orderId":"ORD-1"}"#),
        Ok(Claim::Permit(_))
    ));
    let (_, decision, _) = trial.last_operation();
    assert!(decision.is_allow(), "{decision:?}");
    assert_eq!(decision.would_deny(), Some(&DenyReason::Forbidden));
    assert!(decision.would_approve(), "{decision:?}");
}
