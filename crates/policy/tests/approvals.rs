//! Approvable forbids: when a refinement waits for an approver, and which annotations load.

use std::path::{Path, PathBuf};

use policy::{
    Decision, DenyReason, GovernedBox, Policy, PolicyEngine, Principal, Request, SchemaStage,
    generate_mcp_schema,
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

const APPROVABLE: &str = r#"
permit(principal, action == desk::Action::"verify_identity", resource);
@id("ask-reset") @approve("Reset the password of {context.input.user_name}?") @approve_ttl("30")
forbid(principal, action == desk::Action::"reset_password", resource);
"#;

/// **An approvable forbid makes a refinement wait for an approver**, only when every determining
/// forbid carries `@approve`; in a log-only box it is a would-deny that would have asked.
#[test]
fn a_refinement_waits_for_an_approver_only_when_every_determining_forbid_is_approvable() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(APPROVABLE, &directory.path().join("dogwood.redb"), false);
    let waiting = tool(&engine, "reset_password", json!({"user_name": "ana"}));
    assert_eq!(
        reason(&waiting),
        Some(&DenyReason::ApprovalRequired),
        "{waiting:?}"
    );
    let approve = waiting.attribution()[0]
        .approve
        .as_ref()
        .expect("the governing rule is approvable");
    assert_eq!(approve.ttl, std::time::Duration::from_secs(30));
    assert!(approve.question.contains("{context.input.user_name}"));
    assert!(tool(&engine, "verify_identity", json!({"user_name": "ana"})).is_allow());

    // A default time to live.
    let default = desk(
        r#"@approve("Reset?") forbid(principal, action == desk::Action::"reset_password", resource);"#,
        &directory.path().join("default.redb"),
        false,
    );
    let waiting = tool(&default, "reset_password", json!({"user_name": "ana"}));
    assert_eq!(
        waiting.attribution()[0].approve.as_ref().map(|a| a.ttl),
        Some(std::time::Duration::from_secs(120))
    );

    // An un-annotated forbid beside it wins.
    let hard = desk(
        &format!(
            r#"{APPROVABLE}
            @id("never-reset") forbid(principal, action == desk::Action::"reset_password", resource);"#
        ),
        &directory.path().join("second.redb"),
        false,
    );
    let denied = tool(&hard, "reset_password", json!({"user_name": "ana"}));
    assert_eq!(reason(&denied), Some(&DenyReason::Forbidden), "{denied:?}");

    // A log-only box lets it through as a would-deny that would have asked, and holds nothing.
    let trial = desk(APPROVABLE, &directory.path().join("log-only.redb"), true);
    let let_through = tool(&trial, "reset_password", json!({"user_name": "ana"}));
    assert!(let_through.is_allow(), "{let_through:?}");
    assert_eq!(let_through.would_deny(), Some(&DenyReason::Forbidden));
    assert!(let_through.would_approve(), "{let_through:?}");
    assert_eq!(reason(&let_through), None);
}

/// **A value or a place Box refuses for `@approve` or `@approve_ttl` refuses the policy at load**,
/// in `open_staged`, `validate_staged`, and `check`.
#[test]
fn a_bad_approval_annotation_refuses_the_policy_at_load() {
    for (text, fault) in [
        (
            r#"@approve("ok?") permit(principal, action == desk::Action::"reset_password", resource);"#,
            "only a `forbid` waits",
        ),
        (
            r#"@approve("ok?") forbid(principal, action == Box::Action::"http:request", resource);"#,
            "not a refinement",
        ),
        (
            r#"@approve("ok?") forbid(principal, action, resource);"#,
            "not a refinement",
        ),
        (
            r#"@approve("ok?") @approve_ttl("241") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "outside 1 to 240",
        ),
        (
            r#"@approve("ok?") @approve_ttl("0") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "outside 1 to 240",
        ),
        (
            r#"@approve("ok?") @approve_ttl("soon") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "not a whole number",
        ),
        (
            r#"@approve_ttl("30") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "without `@approve`",
        ),
        (
            r#"@approve("") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "empty question",
        ),
        (
            r#"@approve("a") @approve("b") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "`@approve` 2 times",
        ),
        (
            r#"@Approve("ok?") forbid(principal, action == desk::Action::"reset_password", resource);"#,
            "did you mean `@approve`?",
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
        assert!(
            PolicyEngine::validate_staged(&sources).is_err(),
            "validate_staged refuses {text}"
        );
        let check = PolicyEngine::check(&policy::Operator::unanchored(), &sources, false);
        assert!(!check.errors().is_empty(), "check refuses {text}");
    }
}

/// **The longest hold loads**: `@approve_ttl("240")` is accepted.
#[test]
fn the_longest_hold_loads() {
    let directory = tempfile::tempdir().expect("history directory");
    let engine = desk(
        r#"@approve("Reset?") @approve_ttl("240")
           forbid(principal, action == desk::Action::"reset_password", resource);"#,
        &directory.path().join("dogwood.redb"),
        false,
    );
    let waiting = tool(&engine, "reset_password", json!({"user_name": "ana"}));
    assert_eq!(
        waiting.attribution()[0].approve.as_ref().map(|a| a.ttl),
        Some(std::time::Duration::from_secs(240))
    );
}
