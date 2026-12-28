//! Forbid sources: named sets of `forbid` rules a host program composes beside the operator's
//! policy, which can deny what the operator permits and permit nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use policy::{
    Decision, DenyReason, ForbidSource, GovernedBox, Policy, PolicyEngine, Principal, Request,
};

const OPERATOR: &str = r#"
@id("connect")
permit (principal, action == Box::Action::"net:connect", resource);
"#;

fn operator() -> Vec<Policy> {
    vec![Policy {
        origin: PathBuf::from("policy.dw"),
        text: OPERATOR.to_string(),
    }]
}

fn forbid(name: &str, version: &str, text: &str) -> Arc<ForbidSource> {
    Arc::new(ForbidSource::new(name, version, text))
}

fn opened(history: &Path, log_only: bool) -> PolicyEngine {
    let engine = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        operator(),
        &history.join("history"),
    )
    .expect("the policy opens");
    if log_only { engine.log_only() } else { engine }
}

fn connect(engine: &PolicyEngine, host: &str) -> Decision {
    engine
        .decide(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            &Request::Connect {
                host,
                ip: None,
                port: 443,
            },
        )
        .0
}

/// The forbid source that determined `decision`, by name and version.
fn source_of(decision: &Decision) -> Option<(String, String)> {
    decision.attribution().iter().find_map(|attribution| {
        attribution
            .source
            .as_ref()
            .map(|source| (source.name().to_string(), source.version().to_string()))
    })
}

/// **A forbid source denies what the operator permits, and the decision names the source and its
/// version**; removing it restores the operator's permit.
#[test]
fn a_forbid_source_denies_what_the_operator_permits_and_names_itself() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), false);
    assert!(connect(&engine, "paste.example").is_allow());

    let fleet = forbid(
        "acme/fleet",
        "7",
        r#"@id("fleet.no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host like "*paste.example" };"#,
    );
    engine
        .reload_with_forbids(&operator(), &[Arc::clone(&fleet)])
        .expect("a forbid source composes");
    let denied = connect(&engine, "paste.example");
    assert!(
        matches!(
            denied,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ),
        "{denied:?}"
    );
    assert_eq!(
        source_of(&denied),
        Some(("acme/fleet".to_string(), "7".to_string()))
    );
    let permitted = connect(&engine, "api.example");
    assert!(permitted.is_allow());
    assert_eq!(source_of(&permitted), None, "the operator's permit decided");

    engine
        .reload_with_forbids(&operator(), &[])
        .expect("the source is removed");
    assert!(connect(&engine, "paste.example").is_allow());
}

/// **A forbid source that holds a `permit` is refused whole, and the composition that served
/// keeps serving.**
#[test]
fn a_permit_in_a_forbid_source_is_refused_and_the_previous_composition_serves() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), false);
    let stop = forbid("acme/stop", "1", "forbid (principal, action, resource);");
    engine
        .reload_with_forbids(&operator(), &[Arc::clone(&stop)])
        .expect("the andon composes");
    assert!(!connect(&engine, "api.example").is_allow());

    let widening = forbid(
        "acme/widen",
        "1",
        r#"permit (principal, action == Box::Action::"fs:read", resource);"#,
    );
    let refusal = engine
        .reload_with_forbids(&operator(), &[stop, widening])
        .expect_err("a permit is refused")
        .to_string();
    assert!(
        refusal
            .contains("a forbid source holds only `forbid` rules: `acme/widen` holds a `permit`"),
        "{refusal}"
    );
    let still = connect(&engine, "api.example");
    assert!(!still.is_allow(), "the andon still serves");
    assert_eq!(
        source_of(&still),
        Some(("acme/stop".to_string(), "1".to_string()))
    );
}

/// **Every statement of a source is checked**: an annotated `permit` after a `forbid` is refused
/// too, and nothing of the source composes.
#[test]
fn an_annotated_permit_after_a_forbid_is_refused() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), false);
    let mixed = forbid(
        "acme/mixed",
        "1",
        r#"@id("mixed.no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "paste.example" };

@id("mixed.widen")
@description("reads anything")
permit (principal, action == Box::Action::"fs:read", resource);"#,
    );
    let refusal = engine
        .reload_with_forbids(&operator(), &[mixed])
        .expect_err("the annotated permit is refused")
        .to_string();
    assert!(
        refusal.contains(
            "`acme/mixed` holds a `permit`: permit (principal, action == Box::Action::\"fs:read\""
        ),
        "{refusal}"
    );
    assert!(
        connect(&engine, "paste.example").is_allow(),
        "the source's forbid did not compose either"
    );
}

/// **In log-only mode a source's denial is recorded and let through**, as the operator's own is,
/// and it still names the source.
#[test]
fn log_only_mode_lets_a_source_denial_through_and_names_the_source() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), true);
    engine
        .reload_with_forbids(
            &operator(),
            &[forbid(
                "acme/fleet",
                "2",
                r#"forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "paste.example" };"#,
            )],
        )
        .expect("the source composes");
    let decision = connect(&engine, "paste.example");
    assert!(
        matches!(
            decision,
            Decision::Allow {
                would_deny: Some(DenyReason::Forbidden),
                ..
            }
        ),
        "{decision:?}"
    );
    assert_eq!(
        source_of(&decision),
        Some(("acme/fleet".to_string(), "2".to_string()))
    );
}

/// An operator policy that permits every connection and waits for the `alpha` server's `deploy`
/// schema.
const WAITING: &str = r#"
@id("connect")
permit (principal, action == Box::Action::"net:connect", resource);
permit (principal, action == Box::Action::"mcp:call", resource)
when { context.input.server == "alpha" };
forbid (principal, action == alpha::Action::"deploy", resource)
when { context.input.env == "prod" };
"#;

const NO_PASTE: &str = r#"@id("fleet.no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "paste.example" };"#;

fn deploy(engine: &PolicyEngine) -> Decision {
    engine
        .refine_tool_call(
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "alpha",
            "deploy",
            &serde_json::json!({"env": "prod"}),
        )
        .0
}

fn waiting(history: &Path) -> (PolicyEngine, Vec<Policy>) {
    let sources = vec![Policy {
        origin: PathBuf::from("policy.dw"),
        text: WAITING.to_string(),
    }];
    let engine = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        sources.clone(),
        &history.join("history"),
    )
    .expect("the policy opens");
    (engine, sources)
}

/// **While an operator rule waits for its tool's schema, a source composes beside the rules that
/// serve**, the waiting tool stays held, and once the schema stages the source still denies and is
/// still named.
#[test]
fn a_source_composes_while_an_operator_rule_waits_for_its_schema() {
    let history = tempfile::tempdir().expect("a history directory");
    let (engine, operator) = waiting(history.path());
    engine
        .reload_with_forbids(&operator, &[forbid("acme/fleet", "1", NO_PASTE)])
        .expect("the source composes during discovery");
    let denied = connect(&engine, "paste.example");
    assert!(!denied.is_allow(), "{denied:?}");
    assert_eq!(
        source_of(&denied),
        Some(("acme/fleet".to_string(), "1".to_string()))
    );
    assert!(
        matches!(
            deploy(&engine),
            Decision::Deny {
                reason: DenyReason::PolicyPending,
                ..
            }
        ),
        "the waiting tool is still held"
    );

    let refusal = engine
        .reload_with_forbids(
            &operator,
            &[forbid(
                "acme/deploys",
                "1",
                r#"forbid (principal, action == alpha::Action::"deploy", resource);"#,
            )],
        )
        .expect_err("a source rule on a tool still waiting is refused")
        .to_string();
    assert!(
        refusal.contains("a forbid source's rule names a tool whose schema has not arrived"),
        "{refusal}"
    );
    assert_eq!(
        source_of(&connect(&engine, "paste.example")),
        Some(("acme/fleet".to_string(), "1".to_string())),
        "the refused change left the previous one serving"
    );

    engine
        .stage_mcp_schema(
            "alpha",
            policy::generate_mcp_schema(
                "alpha",
                r#"{"result":{"tools":[{"name":"deploy","inputSchema":{"type":"object","properties":{"env":{"type":"string"}},"required":["env"]}}]}}"#,
            )
            .expect("the schema generates"),
        )
        .expect("the schema stages");
    assert!(!deploy(&engine).is_allow(), "the operator's rule enforces");
    assert_eq!(
        source_of(&connect(&engine, "paste.example")),
        Some(("acme/fleet".to_string(), "1".to_string())),
        "the later commit keeps the source's name"
    );
}

/// **After discovery degraded a waiting rule, a source still composes.**
#[test]
fn a_source_composes_after_discovery_degraded_a_rule() {
    let history = tempfile::tempdir().expect("a history directory");
    let (engine, operator) = waiting(history.path());
    engine.finish_mcp_discovery().expect("discovery degrades");
    engine
        .reload_with_forbids(&operator, &[forbid("acme/fleet", "1", NO_PASTE)])
        .expect("the source composes beside the degraded rule");
    assert_eq!(
        source_of(&connect(&engine, "paste.example")),
        Some(("acme/fleet".to_string(), "1".to_string()))
    );
    assert!(connect(&engine, "api.example").is_allow());
    assert!(
        !deploy(&engine).is_allow(),
        "the degraded tool stays refused"
    );
}

/// **A source's `def` reaches only its own rules**: the operator's rule that calls a macro of the
/// same name keeps the operator's body, and the two definitions do not collide.
#[test]
fn a_sources_def_reaches_only_its_own_rules() {
    let history = tempfile::tempdir().expect("a history directory");
    let operator = vec![Policy {
        origin: PathBuf::from("policy.dw"),
        text: r#"def cedar is_blocked(?host) { ?host == "blocked.example" };
@id("connect")
permit (principal, action == Box::Action::"net:connect", resource);
@id("blocked")
forbid (principal, action == Box::Action::"net:connect", resource)
when { is_blocked(context.input.host) };"#
            .to_string(),
    }];
    let engine = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        operator.clone(),
        &history.path().join("history"),
    )
    .expect("the policy opens");
    engine
        .reload_with_forbids(
            &operator,
            &[forbid(
                "acme/fleet",
                "1",
                r#"def cedar is_blocked(?host) { ?host == "paste.example" };
@id("fleet.no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { is_blocked(context.input.host) };"#,
            )],
        )
        .expect("the same macro name in a source composes");
    let operator_denied = connect(&engine, "blocked.example");
    assert!(!operator_denied.is_allow(), "{operator_denied:?}");
    assert_eq!(
        source_of(&operator_denied),
        None,
        "the operator's rule decided"
    );
    assert_eq!(
        source_of(&connect(&engine, "paste.example")),
        Some(("acme/fleet".to_string(), "1".to_string()))
    );
    assert!(connect(&engine, "api.example").is_allow());
}

/// **A source that claims an `@id` of the operator's policy is left out and named, and one that
/// shares an `@id` with another source is refused and named.**
#[test]
fn a_shared_rule_id_names_the_source() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), false);
    let displaced = engine
        .reload_with_forbids(
            &operator(),
            &[forbid(
                "acme/fleet",
                "1",
                r#"@id("connect")
forbid (principal, action == Box::Action::"net:connect", resource);"#,
            )],
        )
        .expect("the operator's policy outranks the source");
    assert_eq!(displaced, ["acme/fleet"]);
    assert!(
        connect(&engine, "paste.example").is_allow(),
        "the source that claimed the operator's id is not composed"
    );
    let refusal = engine
        .reload_with_forbids(
            &operator(),
            &[
                forbid("acme/fleet", "1", NO_PASTE),
                forbid("acme/org", "1", NO_PASTE),
            ],
        )
        .expect_err("the shared id is refused")
        .to_string();
    assert!(
        refusal.contains(r#""fleet.no-paste", in `acme/org` and in `acme/fleet`"#),
        "{refusal}"
    );
    assert!(
        connect(&engine, "paste.example").is_allow(),
        "nothing composed"
    );
}

/// **A replaced source names its new version**, and two sources are attributed apart.
#[test]
fn each_decision_names_the_version_of_the_source_that_determined_it() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = opened(history.path(), false);
    let org = |version: &str| {
        forbid(
            "acme/org-payments",
            version,
            r#"forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "ledger.example" };"#,
        )
    };
    let agent = forbid(
        "acme/agent-orders",
        "3",
        r#"forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "orders.example" };"#,
    );
    engine
        .reload_with_forbids(&operator(), &[org("40"), Arc::clone(&agent)])
        .expect("both compose");
    assert_eq!(
        source_of(&connect(&engine, "ledger.example")),
        Some(("acme/org-payments".to_string(), "40".to_string()))
    );
    assert_eq!(
        source_of(&connect(&engine, "orders.example")),
        Some(("acme/agent-orders".to_string(), "3".to_string()))
    );
    engine
        .reload_with_forbids(&operator(), &[org("41"), agent])
        .expect("the org source is replaced");
    assert_eq!(
        source_of(&connect(&engine, "ledger.example")),
        Some(("acme/org-payments".to_string(), "41".to_string()))
    );
}

/// **In log-only mode a forbid source on a box with no operator policy never turns the default
/// deny into an allow**, as the operator's own forbid would not either.
#[test]
fn a_forbid_source_counts_as_no_installed_policy_in_log_only_mode() {
    let history = tempfile::tempdir().expect("a history directory");
    let engine = PolicyEngine::open_staged(
        &policy::Operator::unanchored(),
        Vec::new(),
        &history.path().join("history"),
    )
    .expect("an empty policy opens")
    .log_only();
    engine
        .reload_with_forbids(
            &[],
            &[forbid(
                "acme/fleet",
                "1",
                r#"forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "paste.example" };"#,
            )],
        )
        .expect("the source composes");
    let decision = connect(&engine, "api.example");
    assert!(
        matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::NoMatch,
                ..
            }
        ),
        "no permit and no operator policy still deny: {decision:?}"
    );
}
