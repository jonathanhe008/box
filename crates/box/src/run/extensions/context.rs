//! The `context` capability: the headers the box owns on egress routes, the values an extension sets
//! for them, and the inbound headers an HTTP ingress withheld from the agent.
//!
//! | Item | Role |
//! |---|---|
//! | [`ContextDoor`] | `context/set` and `context/clear`, the declarations and items they keep, `context/needed`, and the gateway's edits |
//! | `Snapshot` | what the gateway reads per request, swapped whole on each change |
//! | [`record_withheld`] | the receiver of withheld headers in a run with no extension, which records them |

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use credentials::{Destination, DestinationPattern, Secret};
pub(crate) use egress_gateway::KeyedDigest;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use telemetry::{ControlOperation, ControlRecord};

use super::ControlSink;
use super::capability::{Capability, RpcError, code};
use super::session::Peer;

/// The capability's name, which `initialize` grants.
pub(crate) const CONTEXT: &str = "context";

/// The method that declares a header or sets or replaces one item.
const SET: &str = "context/set";

/// The method that clears one item.
const CLEAR: &str = "context/clear";

/// The notification that hands an extension the headers withheld from one invocation.
pub(crate) const NEEDED: &str = "context/needed";

/// The JSON-RPC code of an item the box refuses.
pub(crate) const CONTEXT_REFUSED: i64 = -33005;

/// The most items the box holds at once, after it drops expired items and those of closed
/// invocations.
const MAXIMUM_ITEMS: usize = 1024;

/// The most declarations a run holds.
const MAXIMUM_DECLARATIONS: usize = 64;

/// The most routes one item names.
const MAXIMUM_ROUTES: usize = 16;

/// The longest value, in bytes.
const MAXIMUM_VALUE_BYTES: usize = 8 * 1024;

/// The longest id, header name, invocation, or provenance text, in bytes.
const MAXIMUM_TEXT_BYTES: usize = 256;

/// Every declaration and item, as the gateway reads it.
#[derive(Default)]
struct Snapshot {
    /// Each header declared on its routes before the workload started, stripped from every
    /// workload request there for the whole run.
    declared: Vec<Declaration>,
    /// The items in the order they were set; a replaced item moves to the end.
    items: Vec<Arc<Item>>,
}

/// One header the box owns on some routes, for the whole run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declaration {
    header: String,
    routes: Vec<DestinationPattern>,
    /// Whether a request on these routes is refused without a live item for the header.
    required: bool,
}

impl Declaration {
    fn matching<'a>(
        &'a self,
        destination: &'a Destination<'_>,
    ) -> impl Iterator<Item = &'a DestinationPattern> {
        self.routes
            .iter()
            .filter(move |route| route.matches(destination))
    }
}

/// Where an item's value came from, as the extension states it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Provenance {
    /// Derived from a header the box withheld from the item's invocation, `inbound:<name>`.
    Derived { from: String },
}

/// One context item.
struct Item {
    /// The extension that set it, which alone replaces or clears it.
    owner: String,
    id: String,
    /// The header name, in lowercase.
    header: String,
    value: Secret,
    /// The destination patterns it applies on.
    routes: Vec<DestinationPattern>,
    /// The invocation it belongs to; `None` is box-wide.
    invocation: Option<String>,
    /// When it stops applying, and the text that said so.
    expires: Option<(SystemTime, String)>,
    provenance: Option<Provenance>,
}

impl Item {
    fn live(&self, now: SystemTime) -> bool {
        self.expires.as_ref().is_none_or(|(at, _)| *at > now)
    }

    fn covers(&self, destination: &Destination<'_>) -> bool {
        self.routes.iter().any(|route| route.matches(destination))
    }

    /// The scope a record states: the routes and the invocation.
    fn scope(&self) -> String {
        format!(
            "header {}; routes {}; invocation {}",
            self.header,
            written(&self.routes),
            self.invocation.as_deref().unwrap_or("none (box-wide)"),
        )
    }

    /// The detail a `context_set` record states: every field but the value.
    fn detail(&self) -> String {
        format!(
            "{}; expires {}; provenance {}; set by {}",
            self.scope(),
            self.expires.as_ref().map_or("never", |(_, text)| text),
            match &self.provenance {
                None => "none".to_string(),
                Some(Provenance::Derived { from }) => format!(
                    "derived from {from}, stated by {}; the box withheld that header from the \
                     invocation",
                    self.owner
                ),
            },
            self.owner,
        )
    }
}

/// Each pattern as written, joined.
fn written(routes: &[DestinationPattern]) -> String {
    routes
        .iter()
        .map(DestinationPattern::as_written)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The parameters of `context/set`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetParams {
    item: ItemParams,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemParams {
    id: String,
    header: String,
    /// `None` declares the header on its routes, before `initialized`.
    #[serde(default)]
    value: Option<String>,
    scope: ScopeParams,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    provenance: Option<Provenance>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeParams {
    routes: Vec<String>,
    #[serde(default)]
    invocation: Option<String>,
}

/// The parameters of `context/clear`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClearParams {
    id: String,
}

/// What `context/set` asked for, checked.
enum Change {
    Declare(Declaration, String),
    Set(Item),
}

/// Who hands a `context/needed` to the extensions granted `context`, and answers how many took it.
type Handoff = Box<dyn Fn(&Value) -> usize + Send + Sync>;

/// The context of one run, and the door the extension granted `context` uses.
pub(crate) struct ContextDoor {
    snapshot: RwLock<Arc<Snapshot>>,
    /// The headers a configured credential places, in lowercase, which no item may name.
    reserved: RwLock<Vec<String>>,
    /// Whether the extensions finished starting, after which no header is declared.
    sealed: AtomicBool,
    /// The names withheld from each open invocation, which a `derived` provenance must name.
    withheld: Mutex<HashMap<String, Vec<String>>>,
    /// The run's open invocations, once the gateway's context is wired.
    invocations: OnceLock<Arc<ingress::Invocations>>,
    handoff: OnceLock<Handoff>,
    digests: KeyedDigest,
    controls: ControlSink,
}

impl ContextDoor {
    /// The context of one run, writing records to `controls`.
    pub(crate) fn new(digests: KeyedDigest, controls: ControlSink) -> Self {
        Self {
            snapshot: RwLock::new(Arc::new(Snapshot::default())),
            reserved: RwLock::new(Vec::new()),
            sealed: AtomicBool::new(false),
            withheld: Mutex::new(HashMap::new()),
            invocations: OnceLock::new(),
            handoff: OnceLock::new(),
            digests,
            controls,
        }
    }

    /// Read the run's open invocations from `invocations`; a second call is ignored.
    pub(crate) fn read_invocations(&self, invocations: Arc<ingress::Invocations>) {
        let _ = self.invocations.set(invocations);
    }

    /// Whether `invocation` is open now.
    fn is_open(&self, invocation: &str) -> bool {
        self.invocations
            .get()
            .is_some_and(|invocations| invocations.is_open(invocation))
    }

    /// The one open invocation, if exactly one is open.
    fn only(&self) -> Option<String> {
        self.invocations
            .get()
            .and_then(|invocations| invocations.only())
    }

    /// Hand each `context/needed` to `handoff`; a second call is ignored.
    pub(crate) fn hand_off_to(&self, handoff: Handoff) {
        let _ = self.handoff.set(handoff);
    }

    /// End declaring: the extensions have started, and the workload is about to.
    pub(crate) fn seal(&self) {
        self.sealed.store(true, Ordering::SeqCst);
    }

    /// Refuse every item that names one of `headers`, the headers a configured credential places.
    pub(crate) fn reserve(&self, headers: impl IntoIterator<Item = String>) {
        let mut reserved = self
            .reserved
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reserved.extend(headers.into_iter().map(|name| name.to_ascii_lowercase()));
        reserved.sort();
        reserved.dedup();
    }

    /// The latest snapshot. A change swaps a whole snapshot in only once it is built, so a lock a
    /// panic poisoned still holds a whole one.
    fn snapshot(&self) -> Arc<Snapshot> {
        let held = self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&held)
    }

    /// The change `params` states for `owner`, checked against `snapshot`, or why it is refused.
    fn change(
        &self,
        owner: &str,
        params: ItemParams,
        snapshot: &Snapshot,
    ) -> Result<Change, String> {
        let ItemParams {
            id,
            header,
            value,
            scope,
            expires_at,
            required,
            provenance,
        } = params;
        if !printable(&id) {
            return Err(format!(
                "`id` is not 1 to {MAXIMUM_TEXT_BYTES} printable ASCII bytes"
            ));
        }
        let header = header.to_ascii_lowercase();
        if header.len() > MAXIMUM_TEXT_BYTES || !ingress::is_header_name(&header) {
            return Err("`header` is not an HTTP header name".to_string());
        }
        if let Some(why) = egress_gateway::refused_context_header(&header) {
            return Err(format!("the header `{header}` {why}"));
        }
        if self
            .reserved
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&header)
        {
            return Err(format!(
                "the header `{header}` is placed by a configured credential"
            ));
        }
        let routes = routes(&scope.routes)?;
        let Some(value) = value else {
            if self.sealed.load(Ordering::SeqCst) {
                return Err(
                    "an item without a `value` declares a header, which is done before \
                     `initialized`"
                        .to_string(),
                );
            }
            if scope.invocation.is_some() || expires_at.is_some() || provenance.is_some() {
                return Err(
                    "a declaration names only `id`, `header`, `scope.routes`, and `required`"
                        .to_string(),
                );
            }
            return Ok(Change::Declare(
                Declaration {
                    header,
                    routes,
                    required,
                },
                id,
            ));
        };
        if required {
            return Err("`required` is stated when the header is declared".to_string());
        }
        // Every route is declared for the header, so the box stripped the workload's own copy
        // there from the first request.
        if let Some(route) = routes.iter().find(|route| {
            !snapshot
                .declared
                .iter()
                .any(|declared| declared.header == header && declared.routes.contains(route))
        }) {
            return Err(format!(
                "the header `{header}` is not declared on the route `{}`; declare it before \
                 `initialized`",
                route.as_written()
            ));
        }
        if value.len() > MAXIMUM_VALUE_BYTES {
            return Err(format!(
                "`value` is longer than {MAXIMUM_VALUE_BYTES} bytes"
            ));
        }
        let value = Secret::new(value, "context://value")
            .map_err(|error| format!("`value` is not a usable header value: {error}"))?;
        if let Some(invocation) = &scope.invocation
            && !printable(invocation)
        {
            return Err(format!(
                "`scope.invocation` is not 1 to {MAXIMUM_TEXT_BYTES} printable ASCII bytes"
            ));
        }
        let expires = match expires_at {
            None => None,
            Some(text) => {
                let at = parse_utc(&text).ok_or_else(|| {
                    "`expires_at` is not an RFC 3339 time in UTC, such as 2026-12-18T09:30:00Z"
                        .to_string()
                })?;
                Some((at, text))
            }
        };
        if let Some(Provenance::Derived { from }) = &provenance {
            self.check_derived(from, scope.invocation.as_deref())?;
        }
        Ok(Change::Set(Item {
            owner: owner.to_string(),
            id,
            header,
            value,
            routes,
            invocation: scope.invocation,
            expires,
            provenance,
        }))
    }

    /// Refuse a `derived` provenance unless it names, as `inbound:<name>`, a header the box
    /// withheld from `invocation`.
    fn check_derived(&self, from: &str, invocation: Option<&str>) -> Result<(), String> {
        let name = from
            .strip_prefix("inbound:")
            .filter(|name| printable(name))
            .ok_or("`provenance.from` is not `inbound:` and a header name")?;
        let Some(invocation) = invocation else {
            return Err("a `derived` provenance needs `scope.invocation`".to_string());
        };
        let withheld = self
            .withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if withheld
            .get(invocation)
            .is_some_and(|names| names.iter().any(|held| held.eq_ignore_ascii_case(name)))
        {
            Ok(())
        } else {
            Err(format!(
                "`provenance.from` names `{from}`, which the box did not withhold from invocation \
                 {invocation}"
            ))
        }
    }

    fn set(&self, peer: &Peer, params: Value) -> Result<Value, RpcError> {
        let id = params
            .pointer("/item/id")
            .and_then(Value::as_str)
            .filter(|id| printable(id))
            .unwrap_or("<no id>")
            .to_string();
        let refuse = |reason: &str| {
            (self.controls)(
                ControlRecord::refused(ControlOperation::ContextSet, &id, reason)
                    .detailed(&format!("set by {}", peer.name())),
            );
            RpcError::new(CONTEXT_REFUSED, format!("{SET}: {reason}"))
        };
        // A parse error can quote the value, so neither the answer nor the record carries it.
        let SetParams { item } = serde_json::from_value(params)
            .map_err(|_| refuse("the parameters are not one context item"))?;
        let mut held = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let change = self
            .change(peer.name(), item, &held)
            .map_err(|reason| refuse(&reason))?;
        let record = match change {
            Change::Declare(declaration, id) => {
                if held.declared.len() >= MAXIMUM_DECLARATIONS {
                    return Err(refuse(&format!(
                        "the box holds {MAXIMUM_DECLARATIONS} declarations already"
                    )));
                }
                let record =
                    ControlRecord::completed(ControlOperation::ContextSet, &id).detailed(&format!(
                        "declared header {}; routes {}; {}; set by {}",
                        declaration.header,
                        written(&declaration.routes),
                        if declaration.required {
                            "required"
                        } else {
                            "optional"
                        },
                        peer.name()
                    ));
                let mut declared = held.declared.clone();
                if !declared.contains(&declaration) {
                    declared.push(declaration);
                }
                *held = Arc::new(Snapshot {
                    declared,
                    items: held.items.clone(),
                });
                record
            }
            Change::Set(item) => {
                let now = SystemTime::now();
                // The item the new one replaces, an expired one, and one of a closed invocation go.
                let mut items: Vec<Arc<Item>> = held
                    .items
                    .iter()
                    .filter(|kept| !(kept.owner == item.owner && kept.id == item.id))
                    .filter(|kept| kept.live(now))
                    .filter(|kept| {
                        kept.invocation
                            .as_deref()
                            .is_none_or(|invocation| self.is_open(invocation))
                    })
                    .cloned()
                    .collect();
                if items.len() >= MAXIMUM_ITEMS {
                    return Err(refuse(&format!(
                        "the box holds {MAXIMUM_ITEMS} live items already"
                    )));
                }
                let record = ControlRecord::completed(ControlOperation::ContextSet, &item.id)
                    .digested(&self.digests.of(item.value.as_str()))
                    .detailed(&item.detail());
                items.push(Arc::new(item));
                *held = Arc::new(Snapshot {
                    declared: held.declared.clone(),
                    items,
                });
                record
            }
        };
        drop(held);
        (self.controls)(record);
        Ok(json!({}))
    }

    fn clear(&self, peer: &Peer, params: Value) -> Result<Value, RpcError> {
        let ClearParams { id } = serde_json::from_value(params)
            .map_err(|error| RpcError::invalid_params(format!("{CLEAR}: {error}")))?;
        let mut held = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(cleared) = held
            .items
            .iter()
            .find(|item| item.owner == peer.name() && item.id == id)
            .cloned()
        else {
            return Err(RpcError::new(
                CONTEXT_REFUSED,
                format!(
                    "{CLEAR}: this extension holds no item {:?}",
                    bounded_text(&id)
                ),
            ));
        };
        let next = Snapshot {
            declared: held.declared.clone(),
            items: held
                .items
                .iter()
                .filter(|item| !Arc::ptr_eq(item, &cleared))
                .cloned()
                .collect(),
        };
        *held = Arc::new(next);
        drop(held);
        (self.controls)(
            ControlRecord::completed(ControlOperation::ContextCleared, &cleared.id)
                .detailed(&format!("{}; cleared by {}", cleared.scope(), peer.name())),
        );
        Ok(json!({}))
    }

    /// The edits for one request to `destination`, read from the latest snapshot without waiting.
    fn edits(&self, destination: &Destination<'_>) -> Result<egress_gateway::ContextEdits, String> {
        let snapshot = self.snapshot();
        let mut edits = egress_gateway::ContextEdits::default();
        for declaration in &snapshot.declared {
            let mut matched = declaration.matching(destination).peekable();
            if matched.peek().is_none() {
                continue;
            }
            edits.routes.extend(matched.cloned());
            if !edits.strips.contains(&declaration.header) {
                edits.strips.push(declaration.header.clone());
            }
        }
        let now = SystemTime::now();
        let only = self.only();
        let host = destination.host;
        let mut notes = Vec::new();
        for header in &edits.strips {
            let required = snapshot.declared.iter().any(|declaration| {
                declaration.required
                    && declaration.header == *header
                    && declaration.matching(destination).next().is_some()
            });
            // The latest live item on this route wins among several that belong.
            let latest = |belongs: &dyn Fn(&Item) -> bool| {
                snapshot.items.iter().rev().find(|item| {
                    item.header == *header
                        && item.covers(destination)
                        && item.live(now)
                        && belongs(item)
                })
            };
            let box_wide = latest(&|item| item.invocation.is_none());
            let chosen = match &only {
                Some(invocation) => {
                    latest(&|item| item.invocation.as_deref() == Some(invocation.as_str()))
                        .or(box_wide)
                }
                None => {
                    let ambiguous = latest(&|item| {
                        item.invocation
                            .as_deref()
                            .is_some_and(|invocation| self.is_open(invocation))
                    })
                    .is_some();
                    if ambiguous && required {
                        return Err(format!(
                            "context_required: the header `{header}` is required on {host}, and \
                             several inbound requests are open, so the item of this request's \
                             invocation cannot be chosen"
                        ));
                    }
                    box_wide
                }
            };
            match chosen {
                Some(item) => {
                    notes.push(format!("{header} from item {} of {}", item.id, item.owner));
                    edits.sets.push((header.clone(), item.value.clone()));
                }
                None if required => {
                    let why = match &only {
                        Some(invocation) => {
                            format!("no live item is set for invocation {invocation} or the box")
                        }
                        None => "no live box-wide item is set".to_string(),
                    };
                    return Err(format!(
                        "context_required: the header `{header}` is required on {host}, and {why}"
                    ));
                }
                None => {}
            }
        }
        if !notes.is_empty() {
            edits.note = Some(format!("context: {}", notes.join(", ")));
        }
        Ok(edits)
    }

    /// Forget what was kept for `invocation`: its items and the names withheld from it.
    fn forget(&self, invocation: &str) {
        self.withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(invocation);
        let mut held = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if held
            .items
            .iter()
            .any(|item| item.invocation.as_deref() == Some(invocation))
        {
            *held = Arc::new(Snapshot {
                declared: held.declared.clone(),
                items: held
                    .items
                    .iter()
                    .filter(|item| item.invocation.as_deref() != Some(invocation))
                    .cloned()
                    .collect(),
            });
        }
    }
}

/// Each of `written` parsed as a destination pattern, or why one is refused: none, more than
/// [`MAXIMUM_ROUTES`], an unparseable one, or one that matches every host
/// (docs/design/decisions.md#endpoint-breadth-is-refused-by-the-parsed-pattern).
fn routes(written: &[String]) -> Result<Vec<DestinationPattern>, String> {
    if written.is_empty() || written.len() > MAXIMUM_ROUTES {
        return Err(format!(
            "`scope.routes` names 1 to {MAXIMUM_ROUTES} destination patterns"
        ));
    }
    let mut routes: Vec<DestinationPattern> = Vec::with_capacity(written.len());
    for route in written {
        if !printable(route) {
            return Err("`scope.routes`: a route is not printable ASCII".to_string());
        }
        let pattern =
            DestinationPattern::parse(route).map_err(|error| format!("`scope.routes`: {error}"))?;
        if pattern.matches_every_host() {
            return Err(format!(
                "`scope.routes`: `{route}` matches every host; name the hosts the header goes to"
            ));
        }
        if !routes.contains(&pattern) {
            routes.push(pattern);
        }
    }
    Ok(routes)
}

impl std::fmt::Debug for ContextDoor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The items hold values, so only their count is shown.
        formatter
            .debug_struct("ContextDoor")
            .field("items", &self.snapshot().items.len())
            .finish_non_exhaustive()
    }
}

impl egress_gateway::ContextCapability for ContextDoor {
    fn on_request(
        &self,
        target: &egress_gateway::Target,
        backend: Option<&egress_gateway::Target>,
    ) -> Result<egress_gateway::ContextEdits, String> {
        let edits = self.edits(&target.as_destination())?;
        // A value goes only to the destination its route names, never to a backend a re-route
        // dials instead.
        if let Some(backend) = backend
            && !edits.sets.is_empty()
        {
            return Err(format!(
                "context refused: {} is re-routed to the backend {}, which no context route names",
                target.host, backend.host
            ));
        }
        Ok(edits)
    }
}

#[async_trait::async_trait]
impl Capability for ContextDoor {
    fn name(&self) -> &'static str {
        CONTEXT
    }

    fn answers(&self, method: &str) -> bool {
        method == SET || method == CLEAR
    }

    async fn call(&self, peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            SET => self.set(peer, params),
            CLEAR => self.clear(peer, params),
            _ => Err(RpcError::new(
                code::METHOD_NOT_FOUND,
                format!("the context capability has no method `{method}`"),
            )),
        }
    }
}

impl ingress::Withheld for ContextDoor {
    fn withheld(&self, invocation: &str, headers: &[(String, String)]) {
        self.withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                invocation.to_string(),
                headers.iter().map(|(name, _)| name.clone()).collect(),
            );
        let inbound: Map<String, Value> = headers
            .iter()
            .map(|(name, value)| (name.clone(), Value::String(value.clone())))
            .collect();
        let handed = self.handoff.get().map_or(0, |handoff| {
            handoff(&json!({"invocation": invocation, "inbound": inbound}))
        });
        (self.controls)(withheld_record(
            &self.digests,
            invocation,
            headers,
            &handed_to(handed),
        ));
    }

    fn closed(&self, invocation: &str) {
        self.forget(invocation);
    }
}

/// The `context_withheld` record of the `headers` withheld from `invocation`, and what became of
/// their values, `handed`: the names and each value's keyed digest, never a value.
fn withheld_record(
    digests: &KeyedDigest,
    invocation: &str,
    headers: &[(String, String)],
    handed: &str,
) -> ControlRecord {
    let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
    let digested: Vec<String> = headers.iter().map(|(_, value)| digests.of(value)).collect();
    ControlRecord::completed(ControlOperation::ContextWithheld, invocation)
        .digested(&digested.join(", "))
        .detailed(&format!("withheld {}; {handed}", names.join(", ")))
}

/// What became of withheld values that `handed` extensions took.
fn handed_to(handed: usize) -> String {
    match handed {
        0 => "no extension took them".to_string(),
        1 => "handed to 1 extension".to_string(),
        many => format!("handed to {many} extensions"),
    }
}

/// The receiver of withheld headers in a run with no extension: it records the first request that
/// withholds each name, and the values go nowhere.
struct RecordWithheld {
    collector: Arc<telemetry::Collector>,
    digests: KeyedDigest,
    recorded: Mutex<Vec<String>>,
}

impl ingress::Withheld for RecordWithheld {
    fn withheld(&self, invocation: &str, headers: &[(String, String)]) {
        let mut recorded = self
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh: Vec<(String, String)> = headers
            .iter()
            .filter(|(name, _)| !recorded.contains(name))
            .cloned()
            .collect();
        if fresh.is_empty() {
            return;
        }
        recorded.extend(fresh.iter().map(|(name, _)| name.clone()));
        drop(recorded);
        self.collector.control(withheld_record(
            &self.digests,
            invocation,
            &fresh,
            "no extension took them; a later request that withholds the same name is not recorded",
        ));
    }
}

/// Where a run with no extension hands the headers an ingress withholds: one record per name on
/// `collector`.
pub(crate) fn record_withheld(
    collector: &Arc<telemetry::Collector>,
    digests: KeyedDigest,
) -> Arc<dyn ingress::Withheld> {
    Arc::new(RecordWithheld {
        collector: Arc::clone(collector),
        digests,
        recorded: Mutex::new(Vec::new()),
    })
}

/// Whether `text` is 1 to [`MAXIMUM_TEXT_BYTES`] bytes of printable ASCII.
fn printable(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAXIMUM_TEXT_BYTES
        && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// `text`, cut to [`MAXIMUM_TEXT_BYTES`] on a character boundary, for an answer to quote.
fn bounded_text(text: &str) -> &str {
    let mut end = text.len().min(MAXIMUM_TEXT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The time `text` states as `YYYY-MM-DDTHH:MM:SS`, an optional fraction, and `Z`; `None` when it
/// is not one, or is before 1970. The box's other date code turns seconds into a date, and none
/// reads one, so this is the one parser.
fn parse_utc(text: &str) -> Option<SystemTime> {
    let (main, fraction) = match text.strip_suffix('Z')?.split_once('.') {
        Some((main, fraction)) => (main, Some(fraction)),
        None => (text.strip_suffix('Z')?, None),
    };
    let bytes = main.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = &main[range];
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let nanos = match fraction {
        None => 0,
        Some(digits)
            if (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            format!("{digits:0<9}").parse().ok()?
        }
        Some(_) => return None,
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month[usize::try_from(month - 1).ok()?]
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days since the epoch of a proleptic Gregorian date, after Howard Hinnant's `days_from_civil`.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos))
}

#[cfg(test)]
mod tests;
