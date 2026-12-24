//! The `policy` capability: named forbid-only policy sources an extension sets beside the
//! operator's policy.
//!
//! | Item | Role |
//! |---|---|
//! | [`PolicySources`] | the operator's sources, every forbid source, and the one place they recompose |
//! | [`PolicyDoor`] | the capability, which serves once the run's engine is open |

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use policy::ForbidSource;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ControlSink;
use super::capability::{Capability, RpcError, code};
use super::session::Peer;
use crate::run::telemetry::PolicyIdentity;

/// The method that sets one source.
const SET: &str = "policy/set";

/// The method that removes one source.
const REMOVE: &str = "policy/remove";

/// The longest source name, in bytes.
const MAXIMUM_NAME_BYTES: usize = 64;

/// The longest source version, in bytes.
const MAXIMUM_VERSION_BYTES: usize = 128;

/// The most bytes of source text the extension's sources hold together, which bounds what one
/// reload composes and so how long it holds decisions.
const MAXIMUM_TEXT_BYTES: usize = 64 * 1024;

/// The most sources one extension may hold.
const MAXIMUM_SOURCES: usize = 8;

/// The window in which one extension may make at most [`MAXIMUM_SOURCES`] changes, so a burst at
/// start sets every source and a loop cannot keep the engine reloading.
const CHANGE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// The JSON-RPC code of a source the engine refused.
pub(crate) const POLICY_REFUSED: i64 = -33002;

/// The operator's policy sources and every forbid source, over the one engine they compose into.
#[derive(Clone)]
pub(crate) struct PolicySources {
    inner: Arc<Sources>,
}

struct Sources {
    engine: Arc<policy::PolicyEngine>,
    /// How the box applies its policy, which each `policy_installed` record states.
    enforcement: &'static str,
    controls: ControlSink,
    composition: Mutex<Composition>,
}

/// What the engine runs: the operator's sources, then each forbid source by its name.
struct Composition {
    operator: Vec<policy::Policy>,
    forbids: BTreeMap<String, Arc<ForbidSource>>,
    /// When each extension's current change window opened, and the changes it made in it.
    changed: BTreeMap<String, (std::time::Instant, usize)>,
    /// Whether the run that opened the engine has ended, after which no change reloads it.
    closed: bool,
}

/// A `-33002` refusal whose `data.findings` holds `reason`.
fn refused(reason: String) -> RpcError {
    let mut refusal = RpcError::new(POLICY_REFUSED, reason.clone());
    refusal.data = Some(json!({"findings": [{"message": reason}]}));
    refusal
}

/// The parameters of `policy/set`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSource {
    name: String,
    text: String,
    version: String,
}

/// The parameters of `policy/remove`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveSource {
    name: String,
}

impl PolicySources {
    /// The sources over `engine`, which opened with the operator's `operator` and applies them with
    /// `enforcement`, writing a control record for each change to `controls`.
    pub(crate) fn new(
        engine: Arc<policy::PolicyEngine>,
        operator: Vec<policy::Policy>,
        enforcement: crate::record::config::Enforcement,
        controls: ControlSink,
    ) -> Self {
        Self {
            inner: Arc::new(Sources {
                engine,
                enforcement: enforcement.as_str(),
                controls,
                composition: Mutex::new(Composition {
                    operator,
                    forbids: BTreeMap::new(),
                    changed: BTreeMap::new(),
                    closed: false,
                }),
            }),
        }
    }

    /// Replace the operator's own sources, keeping every forbid source, and record the change.
    pub(crate) fn reload_operator(
        &self,
        sources: &[policy::Policy],
    ) -> Result<(), policy::PolicyStagingError> {
        let inner = &self.inner;
        let mut composition = inner.composition.lock().map_err(|_| {
            policy::PolicyStagingError::Durable("the policy sources lock is poisoned".into())
        })?;
        if composition.closed {
            return Err(policy::PolicyStagingError::Durable(
                "the box's policy is closed".into(),
            ));
        }
        let forbids: Vec<_> = composition.forbids.values().cloned().collect();
        let displaced = match inner.engine.reload_with_forbids(sources, &forbids) {
            Ok(displaced) => displaced,
            Err(error) => {
                let identity = PolicyIdentity::of(sources).with_forbids(&forbids);
                (inner.controls)(identity.refused(&error.to_string()));
                return Err(error);
            }
        };
        for name in &displaced {
            if let Some(source) = composition.forbids.remove(name) {
                (inner.controls)(
                    PolicyIdentity::of(sources)
                        .refused(OUTRANKED)
                        .sourced(name, Some(source.version())),
                );
            }
        }
        let kept: Vec<_> = composition.forbids.values().cloned().collect();
        (inner.controls)(installed(
            &PolicyIdentity::of(sources).with_forbids(&kept),
            inner.enforcement,
            &inner.engine,
        ));
        composition.operator = sources.to_vec();
        Ok(())
    }

    /// The name of each forbid source now composed.
    #[cfg(test)]
    pub(crate) fn names(&self) -> Vec<String> {
        self.inner
            .composition
            .lock()
            .map(|composition| composition.forbids.keys().cloned().collect())
            .unwrap_or_default()
    }
}

/// Why a source is left out once the operator's policy states one of its `@id`s.
const OUTRANKED: &str =
    "it claims an `@id` that the operator's policy states, and the operator's policy outranks it";

impl Sources {
    /// Set or replace `owner`'s source, or refuse it and keep the composition that serves.
    fn set(&self, owner: &str, request: SetSource) -> Result<Value, RpcError> {
        let name = qualified(owner, &request.name)?;
        if request.version.is_empty() || request.version.len() > MAXIMUM_VERSION_BYTES {
            return Err(RpcError::invalid_params(format!(
                "{SET}: `version` is 1 to {MAXIMUM_VERSION_BYTES} bytes"
            )));
        }
        if request.text.trim().is_empty() {
            return Err(RpcError::invalid_params(format!(
                "{SET}: `text` holds no rule; remove the source with `{REMOVE}` instead"
            )));
        }
        if request.text.len() > MAXIMUM_TEXT_BYTES {
            return Err(RpcError::invalid_params(format!(
                "{SET}: the sources' `text` is at most {MAXIMUM_TEXT_BYTES} bytes together"
            )));
        }
        let source = Arc::new(ForbidSource::new(
            name.clone(),
            request.version,
            request.text,
        ));
        let digest = source.digest().to_string();
        self.change(&name, Some(source))?;
        Ok(json!({ "digest": digest }))
    }

    /// Remove `owner`'s source.
    fn remove(&self, owner: &str, request: RemoveSource) -> Result<Value, RpcError> {
        let name = qualified(owner, &request.name)?;
        self.change(&name, None)?;
        Ok(json!({}))
    }

    /// Compose with `name` set to `source`, or removed with `None`, and reload; record the change.
    fn change(&self, name: &str, source: Option<Arc<ForbidSource>>) -> Result<(), RpcError> {
        let mut composition = self.composition.lock().map_err(|_| {
            RpcError::new(code::INTERNAL_ERROR, "the policy sources lock is poisoned")
        })?;
        if composition.closed {
            return Err(refused("the box's policy is closed".to_string()));
        }
        let owner = name.split_once('/').map_or(name, |(owner, _)| owner);
        let held = composition
            .forbids
            .keys()
            .filter(|held| held.starts_with(&format!("{owner}/")) && held.as_str() != name)
            .count();
        if source.is_some() && held >= MAXIMUM_SOURCES {
            return Err(RpcError::invalid_params(format!(
                "{SET}: an extension holds at most {MAXIMUM_SOURCES} sources"
            )));
        }
        let now = std::time::Instant::now();
        let window = match composition.changed.get(owner) {
            Some((opened, changes)) if now.duration_since(*opened) < CHANGE_WINDOW => {
                if *changes >= MAXIMUM_SOURCES {
                    return Err(RpcError::invalid_params(format!(
                        "an extension makes at most {MAXIMUM_SOURCES} source changes every \
                         {CHANGE_WINDOW:?}; retry later"
                    )));
                }
                (*opened, changes + 1)
            }
            _ => (now, 1),
        };
        let mut forbids = composition.forbids.clone();
        if let Some(source) = &source {
            let others: usize = forbids
                .iter()
                .filter(|(held, _)| held.as_str() != name)
                .map(|(_, held)| held.text().len())
                .sum();
            if others + source.text().len() > MAXIMUM_TEXT_BYTES {
                return Err(RpcError::invalid_params(format!(
                    "{SET}: the sources' `text` is at most {MAXIMUM_TEXT_BYTES} bytes together"
                )));
            }
        }
        let version = match &source {
            Some(source) => {
                forbids.insert(name.to_string(), Arc::clone(source));
                Some(source.version().to_string())
            }
            None => {
                forbids.remove(name).ok_or_else(|| {
                    RpcError::invalid_params(format!(
                        "{REMOVE}: this extension set no source {name:?}"
                    ))
                })?;
                None
            }
        };
        let composed: Vec<_> = forbids.values().cloned().collect();
        let identity = PolicyIdentity::of(&composition.operator).with_forbids(&composed);
        composition.changed.insert(owner.to_string(), window);
        let reloaded = self
            .engine
            .reload_with_forbids(&composition.operator, &composed);
        match reloaded {
            Ok(displaced) if displaced.iter().any(|left| left == name) => {
                // The engine serves without this source, so neither its new nor an earlier version
                // is in force.
                forbids.remove(name);
                let kept: Vec<_> = forbids.values().cloned().collect();
                (self.controls)(
                    PolicyIdentity::of(&composition.operator)
                        .with_forbids(&kept)
                        .refused(OUTRANKED)
                        .sourced(name, version.as_deref()),
                );
                composition.forbids = forbids;
                Err(refused(format!("{name}: {OUTRANKED}")))
            }
            Ok(_) => {
                (self.controls)(
                    installed(&identity, self.enforcement, &self.engine)
                        .sourced(name, version.as_deref()),
                );
                composition.forbids = forbids;
                Ok(())
            }
            Err(error) => {
                (self.controls)(
                    identity
                        .refused(&error.to_string())
                        .sourced(name, version.as_deref()),
                );
                Err(refused(refusal_reason(name, &error)))
            }
        }
    }

    /// End changes: wait for one in flight, then refuse every later one, so no reload commits
    /// after the run that opened the engine.
    fn close(&self) {
        if let Ok(mut composition) = self.composition.lock() {
            composition.closed = true;
        }
    }
}

/// The reason a refused change states: the engine's own when it already names the source, and the
/// source's name before it otherwise.
fn refusal_reason(name: &str, error: &policy::PolicyStagingError) -> String {
    match error {
        policy::PolicyStagingError::Policy(
            policy::PolicyError::PermitInForbidSource(_) | policy::PolicyError::SharedRuleId(_),
        ) => error.to_string(),
        _ => format!("{name}: {error}"),
    }
}

/// `<extension>/<name>`, the name a source is recorded and attributed by, when `name` is 1 to 64
/// ASCII letters, digits, `_`, `-`, or `.`.
fn qualified(owner: &str, name: &str) -> Result<String, RpcError> {
    let valid = !name.is_empty()
        && name.len() <= MAXIMUM_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    if valid {
        Ok(format!("{owner}/{name}"))
    } else {
        Err(RpcError::invalid_params(format!(
            "`name` is 1 to {MAXIMUM_NAME_BYTES} ASCII letters, digits, `_`, `-`, or `.`"
        )))
    }
}

/// The `policy` capability, which serves once the run's engine is open and its sources attached.
#[derive(Default)]
pub(crate) struct PolicyDoor {
    sources: Mutex<Option<PolicySources>>,
}

impl PolicyDoor {
    /// Serve `sources` from now on.
    pub(crate) fn attach(&self, sources: PolicySources) {
        if let Ok(mut held) = self.sources.lock() {
            *held = Some(sources);
        }
    }

    /// Stop serving, wait for a change in flight, and let the engine close with the run that
    /// opened it.
    pub(crate) fn detach(&self) {
        let detached = self.sources.lock().ok().and_then(|mut held| held.take());
        if let Some(sources) = detached {
            sources.inner.close();
        }
    }
}

#[async_trait::async_trait]
impl Capability for PolicyDoor {
    fn name(&self) -> &'static str {
        "policy"
    }

    fn answers(&self, method: &str) -> bool {
        method.starts_with("policy/")
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        let owner = peer.name().to_string();
        let Some(sources) = self
            .sources
            .lock()
            .ok()
            .and_then(|held| held.as_ref().map(|attached| Arc::clone(&attached.inner)))
        else {
            return Err(refused("the box's policy is not open".to_string()));
        };
        // A reload validates and commits the whole composition, so it runs off the workers.
        let change = match method {
            SET => {
                let request: SetSource = serde_json::from_value(params)
                    .map_err(|error| RpcError::invalid_params(format!("{SET}: {error}")))?;
                tokio::task::spawn_blocking(move || sources.set(&owner, request))
            }
            REMOVE => {
                let request: RemoveSource = serde_json::from_value(params)
                    .map_err(|error| RpcError::invalid_params(format!("{REMOVE}: {error}")))?;
                tokio::task::spawn_blocking(move || sources.remove(&owner, request))
            }
            _ => {
                return Err(RpcError::new(
                    code::METHOD_NOT_FOUND,
                    format!("the policy capability has no method `{method}`"),
                ));
            }
        };
        change.await.unwrap_or_else(|_| {
            Err(RpcError::new(
                code::INTERNAL_ERROR,
                "the policy reload stopped",
            ))
        })
    }

    // A source outlives the extension that set it: a deny stays in force when its setter stops.
    fn stopped(&self, _peer: &Peer) {}
}

/// The `policy_installed` record of `engine`'s new composition, disclosing its log-only rules.
fn installed(
    identity: &PolicyIdentity,
    enforcement: &'static str,
    engine: &policy::PolicyEngine,
) -> telemetry::ControlRecord {
    let log_only = engine.log_only_rules();
    // A disclosure that cannot be written leaves the record, which names the same rules.
    let _ = crate::run::telemetry::write_log_only_rules_disclosure(
        enforcement,
        &log_only,
        ::diagnostics::stderr().lock(),
    );
    identity.installed(enforcement, log_only)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPERATOR: &str = r#"@id("connect")
permit (principal, action == Box::Action::"net:connect", resource);"#;

    const NO_PASTE: &str = r#"@id("fleet.no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "paste.example" };"#;

    /// Sources over a fresh engine whose operator permits every connection, with the control
    /// records each change writes.
    fn sources(
        history: &std::path::Path,
    ) -> (PolicySources, Arc<Mutex<Vec<telemetry::ControlRecord>>>) {
        let operator = vec![policy::Policy {
            origin: std::path::PathBuf::from("policy.dw"),
            text: OPERATOR.to_string(),
        }];
        let engine = Arc::new(
            policy::PolicyEngine::open_staged(
                &policy::Operator::unanchored(),
                operator.clone(),
                &history.join("history"),
            )
            .expect("the operator's policy opens"),
        );
        let records = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&records);
        let sources = PolicySources::new(
            engine,
            operator,
            crate::record::config::Enforcement::Enforce,
            Arc::new(move |record| kept.lock().unwrap().push(record)),
        );
        (sources, records)
    }

    fn connect(sources: &PolicySources, host: &str) -> policy::Decision {
        sources
            .inner
            .engine
            .decide(
                &policy::GovernedBox::assigned("test-box"),
                &policy::Principal::agent(),
                &policy::Request::Connect {
                    host,
                    ip: None,
                    port: 443,
                },
            )
            .0
    }

    fn set(name: &str, version: &str, text: &str) -> SetSource {
        SetSource {
            name: name.to_string(),
            version: version.to_string(),
            text: text.to_string(),
        }
    }

    /// The forbid source and version that determined `decision`.
    fn source_of(decision: &policy::Decision) -> Option<(String, String)> {
        decision.attribution().iter().find_map(|attribution| {
            attribution
                .source
                .as_ref()
                .map(|source| (source.name().to_string(), source.version().to_string()))
        })
    }

    /// The operation and the `(source, version)` one control record states, read from its debug
    /// form because the telemetry crate keeps its attributes to itself.
    fn change_of(record: &telemetry::ControlRecord) -> String {
        let debug = format!("{record:?}");
        let operation = if debug.contains("operation: PolicyInstalled") {
            "policy_installed"
        } else if debug.contains("operation: PolicyRefused") {
            "policy_refused"
        } else {
            "other"
        };
        let source = debug.rsplit_once("source: ").map_or("", |(_, rest)| {
            let rest = rest.trim_end_matches(" }");
            rest.split_once(", invocation: ")
                .map_or(rest, |(source, _)| source)
        });
        format!("{operation} {source}")
    }

    /// **A set source denies, answers its digest, names itself and its version on the decision,
    /// a second set replaces it, and it outlives an operator reload**; removing it restores the
    /// operator's permit, and each change is one record that names the source.
    #[test]
    fn a_set_source_denies_and_is_named_by_each_decision_it_determines() {
        let history = tempfile::tempdir().expect("a history directory");
        let (sources, records) = sources(history.path());
        let answer = sources
            .inner
            .set("acme", set("fleet", "2026-12-18.3", NO_PASTE))
            .expect("a forbid source is set");
        assert_eq!(answer["digest"], crate::run::telemetry::sha256(NO_PASTE));
        assert_eq!(sources.names(), ["acme/fleet"]);
        assert_eq!(
            source_of(&connect(&sources, "paste.example")),
            Some(("acme/fleet".to_string(), "2026-12-18.3".to_string()))
        );

        let no_ledger = NO_PASTE.replace("paste.example", "ledger.example");
        sources
            .inner
            .set("acme", set("fleet", "2026-12-18.4", &no_ledger))
            .expect("the source is replaced");
        assert!(
            connect(&sources, "paste.example").is_allow(),
            "the replaced text no longer serves"
        );
        assert_eq!(
            source_of(&connect(&sources, "ledger.example")),
            Some(("acme/fleet".to_string(), "2026-12-18.4".to_string()))
        );

        sources
            .reload_operator(&[policy::Policy {
                origin: std::path::PathBuf::from("policy.dw"),
                text: OPERATOR.to_string(),
            }])
            .expect("the operator reloads");
        assert!(
            !connect(&sources, "ledger.example").is_allow(),
            "an operator reload keeps the forbid source"
        );

        let remove = |owner: &str, name: &str| {
            sources.inner.remove(
                owner,
                RemoveSource {
                    name: name.to_string(),
                },
            )
        };
        for (owner, name) in [("other", "fleet"), ("acme", "unknown")] {
            let refusal = remove(owner, name).expect_err("no such source");
            assert_eq!(refusal.code, code::INVALID_PARAMS, "{owner} {name}");
        }
        assert!(
            !connect(&sources, "ledger.example").is_allow(),
            "another extension cannot remove the source"
        );
        remove("acme", "fleet").expect("the source is removed");
        assert!(connect(&sources, "ledger.example").is_allow());

        let changes: Vec<_> = records.lock().unwrap().iter().map(change_of).collect();
        assert_eq!(
            changes,
            [
                r#"policy_installed Some(("acme/fleet", Some("2026-12-18.3")))"#,
                r#"policy_installed Some(("acme/fleet", Some("2026-12-18.4")))"#,
                "policy_installed None",
                r#"policy_installed Some(("acme/fleet", None))"#,
            ],
            "a refused removal records nothing"
        );
    }

    /// **A permit is refused with `-33002` and its findings, and the composition that served keeps
    /// serving**; a bad name or version is refused before any reload.
    #[test]
    fn a_permit_or_a_bad_name_is_refused_and_the_previous_set_serves() {
        let history = tempfile::tempdir().expect("a history directory");
        let (sources, records) = sources(history.path());
        sources
            .inner
            .set("acme", set("fleet", "1", NO_PASTE))
            .expect("set");
        let refusal = sources
            .inner
            .set(
                "acme",
                set(
                    "fleet",
                    "2",
                    r#"permit (principal, action == Box::Action::"fs:read", resource);"#,
                ),
            )
            .expect_err("a permit is refused");
        assert_eq!(refusal.code, POLICY_REFUSED);
        assert!(
            refusal.message.contains("holds only `forbid` rules"),
            "{}",
            refusal.message
        );
        let findings = refusal.data.as_ref().expect("the findings ride the error")["findings"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0]["message"]
                .as_str()
                .is_some_and(|message| message.contains("`acme/fleet` holds a `permit`")),
            "{findings:?}"
        );
        assert_eq!(
            source_of(&connect(&sources, "paste.example")),
            Some(("acme/fleet".to_string(), "1".to_string())),
            "version 1 still serves"
        );

        // The refused text was not kept: a later change composes without it.
        sources
            .inner
            .set(
                "acme",
                set(
                    "ledger",
                    "1",
                    &NO_PASTE
                        .replace("paste.example", "ledger.example")
                        .replace("fleet.no-paste", "fleet.no-ledger"),
                ),
            )
            .expect("a later source composes");
        assert_eq!(sources.names(), ["acme/fleet", "acme/ledger"]);
        assert_eq!(
            source_of(&connect(&sources, "paste.example")),
            Some(("acme/fleet".to_string(), "1".to_string()))
        );

        let longest = "n".repeat(MAXIMUM_NAME_BYTES);
        let newest = "v".repeat(MAXIMUM_VERSION_BYTES);
        sources
            .inner
            .set(
                "acme",
                set(
                    &longest,
                    &newest,
                    r#"forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "long.example" };"#,
                ),
            )
            .expect("the longest name and version are accepted");
        let too_long = "n".repeat(MAXIMUM_NAME_BYTES + 1);
        let too_new = "v".repeat(MAXIMUM_VERSION_BYTES + 1);
        for (name, version) in [
            ("", "1"),
            ("a/b", "1"),
            ("fleet", ""),
            (too_long.as_str(), "1"),
            ("fleet", too_new.as_str()),
        ] {
            let refusal = sources
                .inner
                .set("acme", set(name, version, NO_PASTE))
                .expect_err("refused");
            assert_eq!(refusal.code, code::INVALID_PARAMS, "{name:?} {version:?}");
        }
        let changes: Vec<_> = records.lock().unwrap().iter().map(change_of).collect();
        assert_eq!(
            changes[1], r#"policy_refused Some(("acme/fleet", Some("2")))"#,
            "{changes:?}"
        );
        assert_eq!(
            changes.len(),
            4,
            "a parameter refusal reloads nothing and records nothing: {changes:?}"
        );
    }

    /// **The operator's reload wins over a source that claims one of its `@id`s**: the reload
    /// installs the operator's tighter rule, the source is left out with a record that says why,
    /// and a later `policy/set` that claims an operator `@id` is refused.
    #[test]
    fn an_operator_reload_outranks_a_source_that_claims_its_id() {
        let history = tempfile::tempdir().expect("a history directory");
        let (sources, records) = sources(history.path());
        let inert = r#"@id("no-paste")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "never.example" };"#;
        sources
            .inner
            .set("squat", set("ids", "1", inert))
            .expect("a source sets an inert rule");
        let tighter = format!(
            "{OPERATOR}\n@id(\"no-paste\")\nforbid (principal, action == \
             Box::Action::\"net:connect\", resource)\nwhen {{ context.input.host == \
             \"paste.example\" }};"
        );
        let operator = [policy::Policy {
            origin: std::path::PathBuf::from("policy.dw"),
            text: tighter,
        }];
        sources
            .reload_operator(&operator)
            .expect("the operator's reload is never held back by a source");
        assert!(!connect(&sources, "paste.example").is_allow());
        assert!(sources.names().is_empty(), "the source is left out");
        let changes: Vec<_> = records.lock().unwrap().iter().map(change_of).collect();
        assert!(
            changes.contains(&r#"policy_refused Some(("squat/ids", Some("1")))"#.to_string()),
            "{changes:?}"
        );
        let refusal = sources
            .inner
            .set("squat", set("ids", "2", inert))
            .expect_err("a source that claims an operator `@id` is refused");
        assert_eq!(refusal.code, POLICY_REFUSED);
        assert!(refusal.message.contains("outranks"), "{}", refusal.message);
        assert!(sources.names().is_empty());
    }

    /// **A source's size, an extension's sources, and how often it changes them are bounded**, so
    /// no extension can make the engine reload without end or reload an unbounded text.
    #[test]
    fn a_source_its_count_and_its_change_rate_are_bounded() {
        let history = tempfile::tempdir().expect("a history directory");
        let (sources, _) = sources(history.path());
        let rule = |n: usize| {
            format!(
                "@id(\"r{n}\")\nforbid (principal, action == Box::Action::\"net:connect\", \
                 resource)\nwhen {{ context.input.host == \"h{n}.example\" }};"
            )
        };
        let big = "// padding\n".repeat(MAXIMUM_TEXT_BYTES / 10) + rule(0).as_str();
        for text in [big.as_str(), "", "  \n"] {
            let refusal = sources
                .inner
                .set("acme", set("big", "1", text))
                .expect_err("refused before any reload");
            assert_eq!(refusal.code, code::INVALID_PARAMS);
        }
        for n in 0..MAXIMUM_SOURCES {
            sources
                .inner
                .set("acme", set(&format!("s{n}"), "1", &rule(n)))
                .expect("a source within the bound");
        }
        let half = "// padding\n".repeat(MAXIMUM_TEXT_BYTES / 20) + rule(98).as_str();
        let other = tempfile::tempdir().expect("a history directory");
        let (together, _) = self::sources(other.path());
        together
            .inner
            .set("acme", set("a", "1", &half))
            .expect("half the bound fits");
        let refusal = together
            .inner
            .set("acme", set("b", "1", &half.replace("r98", "r97")))
            .expect_err("two halves and a rule exceed the bound together");
        assert!(refusal.message.contains("together"), "{}", refusal.message);
        let refusal = sources
            .inner
            .set("acme", set("one-more", "1", &rule(99)))
            .expect_err("a source past the count is refused");
        assert!(refusal.message.contains("sources"), "{}", refusal.message);
        let refusal = sources
            .inner
            .set("acme", set("s0", "2", &rule(0)))
            .expect_err("a change past the window's bound is refused");
        assert!(
            refusal.message.contains("retry later"),
            "{}",
            refusal.message
        );
        sources
            .inner
            .set("other", set("s0", "1", &rule(50)))
            .expect("another extension has its own bound");
    }
}
