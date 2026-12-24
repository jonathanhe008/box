//! Per-rule `@enforcement`: what a log-only `forbid` lets through, and what it never does.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use policy::{
    Decision, DenyReason, ForbidSource, GovernedBox, Policy, PolicyEngine, Principal, Request,
    SchemaStage, generate_mcp_schema,
};
use serde_json::{Value, json};

const DESK_TOOLS: &str = r#"{"result": {"tools": [
    {"name": "verify_identity", "inputSchema": {"type": "object",
        "properties": {"user_name": {"type": "string"}}, "required": ["user_name"]}},
    {"name": "reset_password", "inputSchema": {"type": "object",
        "properties": {"user_name": {"type": "string"}}, "required": ["user_name"]}}
]}}"#;

/// The operator's policy: desk calls and HTTP to one host.
const OPERATOR: &str = r#"
permit(principal, action == Box::Action::"mcp:call", resource)
when { context.input.server == "desk" };
permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.example.com" };
"#;

fn source(text: &str) -> Policy {
    Policy {
        origin: PathBuf::from("policy.dw"),
        text: text.to_string(),
    }
}

fn forbids(name: &str, text: &str) -> Arc<ForbidSource> {
    Arc::new(ForbidSource::new(name, "1", text))
}

/// An engine over the operator's policy and `extra`, with desk's tools staged.
fn desk(extra: &str, history: &Path, log_only: bool) -> PolicyEngine {
    let engine = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        vec![source(&format!("{OPERATOR}{extra}"))],
        history,
    )
    .expect("the policy opens");
    assert_eq!(
        engine
            .stage_mcp_schema(
                "desk",
                generate_mcp_schema("desk", DESK_TOOLS).expect("the desk schema generates"),
            )
            .expect("desk's schema stages"),
        SchemaStage::Accepted {
            authority_ready: true,
        }
    );
    if log_only { engine.log_only() } else { engine }
}

fn request<'a>(host: &'a str, method: &'a str) -> Request<'a> {
    Request::Http {
        host,
        port: 443,
        method,
        path: "/",
        body_bytes: 0,
        intercepted: true,
        websocket: false,
        view: policy::HttpView::UNKNOWN,
    }
}

fn http(engine: &PolicyEngine, host: &str, method: &str) -> Decision {
    engine
        .decide(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            &request(host, method),
        )
        .0
}

/// One `tools/call` refinement after its coarse grant, as both MCP doors decide it.
fn tool(engine: &PolicyEngine, name: &str, arguments: Value) -> Decision {
    let governed = GovernedBox::assigned("test-box");
    let (coarse, _) = engine.decide(
        &governed,
        &Principal::agent(),
        &Request::McpCall {
            server: "desk",
            method: "tools/call",
            tool: Some(name),
            prompt: None,
            uri: None,
            arguments: None,
        },
    );
    if !coarse.is_allow() {
        return coarse;
    }
    engine
        .refine_tool_call(&governed, &Principal::agent(), "desk", name, &arguments)
        .0
}

fn reason(decision: &Decision) -> Option<&DenyReason> {
    match decision {
        Decision::Deny { reason, .. } => Some(reason),
        Decision::Allow { .. } => None,
    }
}

fn ids(decision: &Decision) -> Vec<&str> {
    decision
        .attribution()
        .iter()
        .filter_map(|policy| policy.annotation_id.as_deref())
        .collect()
}

/// **A log-only `forbid` is let through in an enforcing box**, recorded as a would-deny that
/// names it, while an enforcing `forbid` beside it still denies.
#[test]
fn a_log_only_forbid_is_let_through_in_an_enforcing_box() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(
        r#"@id("watch-api") @enforcement("log_only")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" };
           @id("hold-api") @enforcement("enforce")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" && context.input.method == "DELETE" };"#,
        &directory.path().join("dogwood.redb"),
        false,
    );
    let get = http(&engine, "api.example.com", "GET");
    assert!(get.is_allow(), "{get:?}");
    assert_eq!(get.would_deny(), Some(&DenyReason::Forbidden));
    assert_eq!(ids(&get), ["watch-api"]);

    let delete = http(&engine, "api.example.com", "DELETE");
    assert_eq!(reason(&delete), Some(&DenyReason::Forbidden), "{delete:?}");
    assert_eq!(ids(&delete), ["hold-api"]);
    assert_eq!(engine.log_only_rules(), ["watch-api"]);

    // A rule with no `@enforcement` follows the box: this box enforces.
    let enforced = desk(
        r#"@id("plain") forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" };"#,
        &directory.path().join("second.redb"),
        false,
    );
    assert!(!http(&enforced, "api.example.com", "GET").is_allow());
    assert!(enforced.log_only_rules().is_empty());
}

/// **A log-only `forbid` lets through only what the rest of the policy allows**: with no permit,
/// the request is still denied by default, and the denial names the log-only rule.
#[test]
fn a_log_only_forbid_never_lets_through_a_request_no_permit_allows() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(
        r#"@id("watch-any") @enforcement("log_only")
           forbid(principal, action == Box::Action::"http:request", resource);"#,
        &directory.path().join("dogwood.redb"),
        false,
    );
    let permitted = http(&engine, "api.example.com", "GET");
    assert!(permitted.is_allow());
    assert_eq!(permitted.would_deny(), Some(&DenyReason::Forbidden));

    let unpermitted = http(&engine, "unlisted.example.com", "GET");
    assert_eq!(
        reason(&unpermitted),
        Some(&DenyReason::NoMatch),
        "{unpermitted:?}"
    );
    assert_eq!(ids(&unpermitted), ["watch-any"]);

    // A log-only forbid with a history clause beside an unconditioned permit grants nothing, so
    // it is not a cap written as a permit, and it loads.
    desk(
        r#"permit(principal, action == Box::Action::"net:connect", resource);
           @id("watch-connects") @enforcement("log_only")
           forbid(principal, action == Box::Action::"net:connect", resource)
           when temporal {
             formerly within 3600s ( Box::Action::"net:connect"::response{ input.host: "api.example.test" } )
           };"#,
        &directory.path().join("second.redb"),
        false,
    );
}

/// **A log-only box lets every recorded policy denial through, whatever a rule states**, and its
/// default deny keeps the log-only rule that also matched.
#[test]
fn a_log_only_box_lets_through_a_rule_that_states_enforce() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(
        r#"@id("hard") @enforcement("enforce")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" };
           @id("watch") @enforcement("log_only")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.method == "PUT" };"#,
        &directory.path().join("dogwood.redb"),
        true,
    );
    let hard = http(&engine, "api.example.com", "GET");
    assert_eq!(hard.would_deny(), Some(&DenyReason::Forbidden), "{hard:?}");
    assert_eq!(ids(&hard), ["hard"]);

    let unmatched = http(&engine, "other.example.com", "PUT");
    assert_eq!(
        unmatched.would_deny(),
        Some(&DenyReason::NoMatch),
        "{unmatched:?}"
    );
    assert_eq!(
        ids(&unmatched),
        ["watch"],
        "the default deny keeps the log-only rule"
    );
}

/// **A log-only `forbid` on a tool rides the coarse grant as a would-deny**, and an enforcing
/// one denies.
#[test]
fn a_log_only_tool_rule_rides_the_coarse_grant_as_a_would_deny() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(
        r#"@id("watch-reset") @enforcement("log_only")
           forbid(principal, action == desk::Action::"reset_password", resource);
           @id("no-verify") forbid(principal, action == desk::Action::"verify_identity", resource);"#,
        &directory.path().join("dogwood.redb"),
        false,
    );
    let reset = tool(&engine, "reset_password", json!({"user_name": "ana"}));
    assert!(reset.is_allow(), "{reset:?}");
    assert_eq!(reset.would_deny(), Some(&DenyReason::Forbidden));
    assert_eq!(ids(&reset), ["watch-reset"]);
    let verify = tool(&engine, "verify_identity", json!({"user_name": "ana"}));
    assert_eq!(reason(&verify), Some(&DenyReason::Forbidden), "{verify:?}");
}

/// **A forbid source's rule carries its own `@enforcement`**: a log-only one composes as a
/// would-deny that names its source; a `permit` is still refused, with or without one.
#[test]
fn a_forbid_sources_rule_carries_its_own_enforcement() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk("", &directory.path().join("dogwood.redb"), false);
    let trial = forbids(
        "acme/trial",
        r#"@id("trial.no-api") @enforcement("log_only")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" };"#,
    );
    engine
        .reload_with_forbids(&[source(OPERATOR)], &[Arc::clone(&trial)])
        .expect("a log-only forbid composes; it is no permit");
    let trialled = http(&engine, "api.example.com", "GET");
    assert!(trialled.is_allow(), "{trialled:?}");
    assert_eq!(trialled.would_deny(), Some(&DenyReason::Forbidden));
    assert_eq!(
        trialled.attribution()[0]
            .source
            .as_ref()
            .map(|source| source.name()),
        Some("acme/trial")
    );
    assert_eq!(engine.log_only_rules(), ["trial.no-api"]);

    // Replacing the source with an enforcing one makes the rule deny.
    let enforced = forbids(
        "acme/trial",
        r#"@id("trial.no-api") @enforcement("enforce")
           forbid(principal, action == Box::Action::"http:request", resource)
           when { context.input.host == "api.example.com" };"#,
    );
    engine
        .reload_with_forbids(&[source(OPERATOR)], &[enforced])
        .expect("the enforcing source composes");
    assert_eq!(
        reason(&http(&engine, "api.example.com", "GET")),
        Some(&DenyReason::Forbidden)
    );
    assert!(engine.log_only_rules().is_empty());

    for text in [
        r#"permit(principal, action, resource);"#,
        r#"@enforcement("log_only") permit(principal, action, resource);"#,
    ] {
        assert!(
            engine
                .reload_with_forbids(&[source(OPERATOR)], &[forbids("acme/widen", text)])
                .is_err(),
            "{text}"
        );
    }
}

/// **A reopened history still knows its log-only rules**, so a witness never grants after a
/// restart.
#[test]
fn a_reopened_history_keeps_its_log_only_rules() {
    let directory = tempfile::tempdir().expect("history directory");
    let history = directory.path().join("dogwood.redb");
    let extra = r#"@id("watch-any") @enforcement("log_only")
           forbid(principal, action == Box::Action::"http:request", resource);"#;
    drop(desk(extra, &history, false));
    let reopened = desk(extra, &history, false);
    assert_eq!(
        reason(&http(&reopened, "unlisted.example.com", "GET")),
        Some(&DenyReason::NoMatch)
    );
    assert_eq!(reopened.log_only_rules(), ["watch-any"]);
}

/// **A value or a place Box refuses for `@enforcement` refuses the policy at load**, in
/// `open_staged`, `validate_staged`, and `check`.
#[test]
fn a_bad_enforcement_annotation_refuses_the_policy_at_load() {
    for (text, fault) in [
        (
            r#"@enforcement("loud") forbid(principal, action, resource);"#,
            "it is \"enforce\" or \"log_only\"",
        ),
        (
            r#"@enforcement("log_only") permit(principal, action == Box::Action::"http:request", resource);"#,
            "only a `forbid` has one",
        ),
        (
            r#"@enforcement("enforce") permit(principal, action == Box::Action::"http:request", resource);"#,
            "only a `forbid` has one",
        ),
        (
            r#"@enforcement("log_only") @enforcement("enforce") forbid(principal, action, resource);"#,
            "`@enforcement` 2 times",
        ),
        (
            r#"@Enforcement("log_only") forbid(principal, action, resource);"#,
            "did you mean `@enforcement`?",
        ),
    ] {
        let sources = [source(text)];
        let opened = PolicyEngine::open_staged(
            &policy::Operator::unanchored(),
            sources.to_vec(),
            &tempfile::tempdir()
                .expect("history directory")
                .path()
                .join("dogwood.redb"),
        );
        let refusal = opened.err().unwrap_or_else(|| panic!("{text} opens"));
        assert!(refusal.to_string().contains(fault), "{text}: {refusal}");
        let check = PolicyEngine::check(&policy::Operator::unanchored(), &sources, false);
        assert!(!check.errors().is_empty(), "check refuses {text}");
    }
}
