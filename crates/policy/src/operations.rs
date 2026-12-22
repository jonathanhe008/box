//! Declared service operations: the per-operation actions an identified HTTP request refines into.
//!
//! | Item | Role |
//! | --- | --- |
//! | [`OperationSet`] | One service's protocol and operations, read from a Smithy model |
//! | [`OperationCatalog`] | The run's declared services, which the gateway consults to identify a request |
//! | [`OperationCall`] | One identified request, refined by `PolicyEngine::refine_operation` |
//!
//! Each declared operation's input schema lowers through the MCP per-tool machinery: the service is
//! staged as a tool catalog whose tools are its operations, each taking `{ body: <input> }`. So
//! `com.example#Orders` declares `com_example_Orders::Action::"CancelOrder"`, and a rule reads the
//! typed input as `context.input.body`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use egress_gateway::{HttpProtocol, Lookup, OperationDirectory};

use crate::schema::mcp_action_namespace;

/// The wire protocol a declared service speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OperationProtocol {
    /// AWS JSON 1.0 (`X-Amz-Target`).
    AwsJson1_0,
    /// AWS JSON 1.1 (`X-Amz-Target`).
    AwsJson1_1,
    /// Smithy Smithy RPC CBOR.
    SmithyRpcCbor,
    /// REST JSON, identified through each operation's method and URI template.
    RestJson1,
    /// AWS Query.
    AwsQuery,
}

impl OperationProtocol {
    /// The protocol trait's name.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AwsJson1_0 => "awsJson1_0",
            Self::AwsJson1_1 => "awsJson1_1",
            Self::SmithyRpcCbor => "rpcv2Cbor",
            Self::RestJson1 => "restJson1",
            Self::AwsQuery => "awsQuery",
        }
    }

    /// Whether a request identified as `protocol` can reach a service declared with this protocol.
    /// A route's declared envelope carries any service its body names.
    fn carries(self, protocol: HttpProtocol) -> bool {
        match protocol {
            HttpProtocol::AwsJson => matches!(self, Self::AwsJson1_0 | Self::AwsJson1_1),
            HttpProtocol::SmithyRpcCbor => self == Self::SmithyRpcCbor,
            HttpProtocol::RestJson => self == Self::RestJson1,
            HttpProtocol::AwsQuery => self == Self::AwsQuery,
            HttpProtocol::JsonEnvelope => true,
            HttpProtocol::Unknown => false,
        }
    }
}

/// A REST operation's HTTP binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpBinding {
    /// The HTTP method, such as `GET`.
    pub(crate) method: String,
    /// The URI template, such as `/orders/{orderId}`.
    pub(crate) uri: String,
}

/// One declared operation.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DeclaredOperation {
    /// The operation name, such as `CancelOrder`.
    pub(crate) name: String,
    /// The JSON Schema of the operation's input, or `None` to leave it untyped.
    pub(crate) input_schema: Option<serde_json::Value>,
    /// Why the input is untyped, when `input_schema` is `None`.
    pub(crate) untyped: Option<String>,
    /// Whether the operation only reads; it reaches records as `operation_type = "read"`.
    pub(crate) readonly: bool,
    /// JSON pointers below the input to members never shown to policy or written to a record. A
    /// `*` segment stands for every list item or map value.
    pub(crate) sensitive: Vec<String>,
    /// The REST binding, for a `restJson1` service.
    pub(crate) http: Option<HttpBinding>,
}

/// One service's declared operations.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OperationSet {
    /// The service shape id, such as `com.example#Orders`.
    pub(crate) service: String,
    /// Every wire protocol the service carries, the one that types its inputs first.
    pub(crate) protocols: Vec<OperationProtocol>,
    /// The operations.
    pub(crate) operations: Vec<DeclaredOperation>,
}

/// One identified request that a declared operation refines. Its `Debug` prints no input value.
#[derive(Clone, Copy)]
pub(crate) struct OperationCall<'a> {
    /// The declared service shape id the request names.
    pub(crate) service: &'a str,
    /// The operation the request names.
    pub(crate) operation: &'a str,
    /// The operation's typed input, when the gateway read one.
    pub(crate) input: Option<&'a serde_json::Value>,
    /// Whether the input is known: read, or absent.
    pub(crate) readable: bool,
}

impl std::fmt::Debug for OperationCall<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The input is workload text, so only its presence prints.
        formatter
            .debug_struct("OperationCall")
            .field("service", &self.service)
            .field("operation", &self.operation)
            .field("input", &self.input.map(|_| "<redacted>"))
            .field("readable", &self.readable)
            .finish()
    }
}

/// One declared service, as the catalog holds it.
#[derive(Debug)]
struct DeclaredService {
    /// Every protocol a request may reach the service in, the one that types its inputs first.
    protocols: Vec<OperationProtocol>,
    /// Every name that identifies the service on the wire: the shape id, the shape name, and the
    /// dotted `namespace.Name`.
    names: BTreeSet<String>,
    operations: BTreeMap<String, CatalogedOperation>,
    /// The route names whose destinations the service's operations are identified on.
    routes: BTreeSet<String>,
    /// Each operation's parsed REST template, so a request scans only the templates there are.
    templates: Vec<(String, Route)>,
    /// The declaration as the model read it, so a second model's differing one is told apart.
    set: OperationSet,
}

#[derive(Debug, Clone)]
struct CatalogedOperation {
    typed: bool,
    /// Why the operation is staged without a body, when it is not typed.
    untyped: Option<String>,
    readonly: bool,
    sensitive: Vec<Vec<String>>,
    /// The input schema as the model declares it, `@sensitive` members included.
    schema: Option<serde_json::Value>,
}

/// A parsed REST binding.
#[derive(Debug, Clone)]
struct Route {
    method: String,
    segments: Vec<Segment>,
    /// The template's query literals, such as `cancel` or `x-id=GetObject`: a request matches only
    /// when its query carries each.
    query: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Label,
    Greedy,
}

impl Route {
    fn parse(binding: &HttpBinding) -> Result<Self, String> {
        let (path, query) = binding
            .uri
            .split_once('?')
            .unwrap_or((binding.uri.as_str(), ""));
        let mut literals = Vec::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            if pair.contains('{') || pair.contains('}') {
                return Err(format!(
                    "URI template {:?} has a label in its query",
                    binding.uri
                ));
            }
            literals.push(match pair.split_once('=') {
                Some((key, value)) => (key.to_string(), Some(value.to_string())),
                None => (pair.to_string(), None),
            });
        }
        if !path.starts_with('/') {
            return Err(format!(
                "URI template {:?} does not start with /",
                binding.uri
            ));
        }
        let mut segments = Vec::new();
        for segment in path.split('/').skip(1) {
            if segment.is_empty() {
                continue;
            }
            segments.push(
                match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(label) if label.ends_with('+') => Segment::Greedy,
                    Some(_) => Segment::Label,
                    None if segment.contains('{') || segment.contains('}') => {
                        return Err(format!(
                            "URI template {:?} has a partial label segment",
                            binding.uri
                        ));
                    }
                    None => Segment::Literal(segment.to_string()),
                },
            );
        }
        if segments
            .iter()
            .position(|segment| *segment == Segment::Greedy)
            .is_some_and(|at| at + 1 != segments.len())
        {
            return Err(format!(
                "URI template {:?} has a greedy label before its end",
                binding.uri
            ));
        }
        Ok(Self {
            method: binding.method.to_ascii_uppercase(),
            segments,
            query: literals,
        })
    }

    /// How many literal path segments and query literals matched, when the request matches.
    #[cfg(test)]
    fn matches(&self, method: &str, path: &str, query: &str) -> Option<usize> {
        self.matches_target(&Target::decode(method, path, query))
    }

    /// How many literal path segments and query literals matched, when the decoded request
    /// matches. A server routes `HEAD` as `GET`, so a `GET` template matches it too. A lenient
    /// target matches a literal segment in any case.
    fn matches_target(&self, target: &Target<'_>) -> Option<usize> {
        let method = self.method.eq_ignore_ascii_case(target.method)
            || (self.method == "GET" && target.method.eq_ignore_ascii_case("HEAD"));
        if !method {
            return None;
        }
        let carried = self.query.iter().all(|(key, value)| {
            target.query.iter().any(|(found, found_value)| {
                found == key.as_bytes()
                    && value
                        .as_ref()
                        .is_none_or(|value| found_value.as_deref() == Some(value.as_bytes()))
            })
        });
        if !carried {
            return None;
        }
        self.path_matches(&target.path, target.lenient)
            .map(|literal| literal + self.query.len())
    }

    /// How many literal segments matched, when the decoded `parts` match; `lenient` matches a
    /// literal in any case.
    fn path_matches(&self, parts: &[Vec<u8>], lenient: bool) -> Option<usize> {
        let mut literal = 0;
        for (index, segment) in self.segments.iter().enumerate() {
            match segment {
                Segment::Literal(text) => {
                    let part = parts.get(index)?;
                    let same = if lenient {
                        std::str::from_utf8(part).is_ok_and(|part| simple_fold_eq(part, text))
                    } else {
                        part.as_slice() == text.as_bytes()
                    };
                    if !same {
                        return None;
                    }
                    literal += 1;
                }
                Segment::Label => {
                    parts.get(index)?;
                }
                Segment::Greedy => return (parts.len() > index).then_some(literal),
            }
        }
        (parts.len() == self.segments.len()).then_some(literal)
    }
}

/// One request as a template is matched against it, decoded once for every template.
struct Target<'a> {
    method: &'a str,
    /// The path's non-empty segments, each decoded, as a server decodes them; a `;` parameter
    /// stays part of its segment.
    path: Vec<Vec<u8>>,
    /// The query's pairs, decoded, so `?%63ancel` is `?cancel`.
    query: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// Whether the target is read as a lenient server could read it: each segment without its
    /// `;` parameters, and each literal in any case.
    lenient: bool,
}

impl<'a> Target<'a> {
    fn decode(method: &'a str, path: &str, query: &str) -> Self {
        Self {
            lenient: false,
            method,
            path: path
                .split('/')
                .skip(1)
                .filter(|segment| !segment.is_empty())
                .map(|segment| percent_decoded(segment, false))
                .collect(),
            query: query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((key, value)) => (
                        percent_decoded(key, true),
                        Some(percent_decoded(value, true)),
                    ),
                    None => (percent_decoded(pair, true), None),
                })
                .collect(),
        }
    }

    /// The same target as a lenient server could read it: a servlet-style server drops each
    /// segment's `;` parameters before it routes, and a case-insensitive router ignores case.
    fn lenient(mut self) -> Self {
        self.lenient = true;
        self.path = self
            .path
            .into_iter()
            .map(|mut segment| {
                if let Some(at) = segment.iter().position(|byte| *byte == b';') {
                    segment.truncate(at);
                }
                segment
            })
            .filter(|segment| !segment.is_empty())
            .collect();
        self
    }
}

/// `text` with each `%XX` escape decoded, and in a query each `+` read as a space. An escape that
/// isn't two hex digits stays as written.
fn percent_decoded(text: &str, query: bool) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|byte| (*byte as char).to_digit(16));
        match bytes[index] {
            b'%' => match (hex(index + 1), hex(index + 2)) {
                (Some(high), Some(low)) => {
                    decoded.push(u8::try_from(high * 16 + low).unwrap_or(b'%'));
                    index += 3;
                    continue;
                }
                _ => decoded.push(b'%'),
            },
            b'+' if query => decoded.push(b' '),
            byte => decoded.push(byte),
        }
        index += 1;
    }
    decoded
}

/// Whether `left` and `right` are equal under Unicode simple case folding, rune by rune, as Go's
/// `strings.EqualFold` compares them: `ſ` folds with `s` and the Kelvin sign with `k`, and no
/// character folds to several.
fn simple_fold_eq(left: &str, right: &str) -> bool {
    fn single(mut mapped: impl Iterator<Item = char>) -> Option<char> {
        let first = mapped.next()?;
        mapped.next().is_none().then_some(first)
    }
    let folds = |a: char, b: char| {
        a == b
            || single(a.to_lowercase()).is_some_and(|lower| single(b.to_lowercase()) == Some(lower))
            || single(a.to_uppercase()).is_some_and(|upper| single(b.to_uppercase()) == Some(upper))
    };
    let mut left = left.chars();
    let mut right = right.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if folds(a, b) => {}
            _ => return false,
        }
    }
}

/// Whether `name`, trimmed, equals one of `names` under simple case folding: a lenient server
/// could read it as that one.
fn folds_to<'a>(mut names: impl Iterator<Item = &'a String>, name: &str) -> bool {
    let name = name.trim();
    names.any(|known| simple_fold_eq(known, name))
}

/// The operations this run declared, one catalog per box.
///
/// Declaring takes `&self` and is safe from any thread; the gateway reads the catalog concurrently.
#[derive(Debug, Default)]
pub(crate) struct OperationCatalog {
    services: RwLock<BTreeMap<String, Arc<DeclaredService>>>,
    /// Serializes declarations, so staging and the catalog change together.
    declaring: Mutex<()>,
}

/// One service prepared to stage: its action schema fragment, the operations it types, and why
/// the lowering left out each operation it left out.
pub(crate) struct Staged {
    /// The fragment to stage, or `None` when the same declaration is already staged.
    pub(crate) fragment: Option<String>,
    pub(crate) typed: BTreeSet<String>,
    left_out: BTreeMap<String, String>,
}

/// What the refinement needs about one declared operation.
pub(crate) struct DeclaredLookup {
    pub(crate) typed: bool,
    pub(crate) readonly: bool,
    pub(crate) sensitive: Vec<Vec<String>>,
    /// The operation's input schema as the model declares it, `@sensitive` members included.
    schema: Option<serde_json::Value>,
}

impl DeclaredLookup {
    /// Whether `input` holds a member whose name differs from a member the schema declares at
    /// its place only under simple case folding, which a lenient server could read as that one.
    pub(crate) fn has_folded_member(&self, input: &serde_json::Value) -> bool {
        self.schema
            .as_ref()
            .is_some_and(|schema| folded_member(input, schema))
    }
}

/// Whether `value` holds, at any depth `schema` describes, a member named like a declared one
/// under simple case folding but not exactly.
fn folded_member(value: &serde_json::Value, schema: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(members) => {
            let properties = schema
                .get("properties")
                .and_then(serde_json::Value::as_object);
            members.iter().any(|(name, member)| {
                match properties.and_then(|properties| properties.get(name)) {
                    Some(declared) => folded_member(member, declared),
                    None => properties.is_some_and(|properties| {
                        properties
                            .keys()
                            .any(|declared| simple_fold_eq(declared, name))
                    }),
                }
            })
        }
        serde_json::Value::Array(items) => schema
            .get("items")
            .is_some_and(|declared| items.iter().any(|item| folded_member(item, declared))),
        _ => false,
    }
}

impl OperationCatalog {
    pub(crate) fn declaring(&self) -> std::sync::MutexGuard<'_, ()> {
        self.declaring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The declared operation `operation` of `service`. A catalog that can't be read answers
    /// `Ambiguous`, so the caller refuses rather than letting the call ride its coarse permit.
    pub(crate) fn lookup(&self, service: &str, operation: &str) -> Lookup<DeclaredLookup> {
        let Ok(services) = self.services.read() else {
            return Lookup::Ambiguous;
        };
        let Some(cataloged) = services
            .get(service)
            .and_then(|declared| declared.operations.get(operation))
        else {
            return Lookup::Missing;
        };
        Lookup::Found(DeclaredLookup {
            typed: cataloged.typed,
            readonly: cataloged.readonly,
            sensitive: cataloged.sensitive.clone(),
            schema: cataloged.schema.clone(),
        })
    }

    /// Prepare `set` to be staged and installed, or say why Box refuses it: a service another
    /// model declared differently, which neither model may replace, or one whose policy namespace
    /// another declared service or one of `mcp_servers` already takes, so that a rule for one
    /// would govern the other. `run` and `check` both declare through here, so they refuse the
    /// same models for the same reason.
    ///
    /// The same declaration prepared again stages nothing new: [`install`](Self::install) adds its
    /// routes to the earlier ones.
    pub(crate) fn prepare(
        &self,
        set: &OperationSet,
        mcp_servers: &[String],
        warnings: &mut Vec<String>,
    ) -> Result<Staged, String> {
        let namespace = mcp_action_namespace(&set.service);
        {
            let services = self
                .services
                .read()
                .map_err(|_| "the declared operations can't be read".to_string())?;
            if let Some(declared) = services.get(&set.service) {
                if declared.set != *set {
                    return Err(format!(
                        "Smithy service {:?} is already declared by another model; declare each \
                         service in one model, and list every route it is reached on in that entry",
                        set.service
                    ));
                }
                let staged = Staged {
                    fragment: None,
                    typed: declared
                        .operations
                        .iter()
                        .filter(|(_, operation)| operation.typed)
                        .map(|(name, _)| name.clone())
                        .collect(),
                    left_out: BTreeMap::new(),
                };
                return Ok(staged);
            }
            if let Some(other) = services
                .keys()
                .find(|other| mcp_action_namespace(other) == namespace)
            {
                return Err(format!(
                    "Smithy services {other:?} and {:?} take the same policy namespace \
                     {namespace:?}, so a rule for one would govern the other; declare one of them",
                    set.service
                ));
            }
        }
        if let Some(server) = mcp_servers
            .iter()
            .find(|server| mcp_action_namespace(server) == namespace)
        {
            return Err(format!(
                "Smithy service {:?} and `[mcp.{server}]` take the same policy namespace \
                 {namespace:?}, so a rule for one would govern the other; rename the MCP server",
                set.service
            ));
        }
        let (fragment, typed, left_out) = staged_fragment(set, warnings)?;
        Ok(Staged {
            fragment: Some(fragment),
            typed,
            left_out,
        })
    }

    /// Each operation staged without a body, by its `(namespace, operation)` action, with its
    /// service and why it is untyped.
    pub(crate) fn untyped_actions(&self) -> BTreeMap<(String, String), (String, String)> {
        let Ok(services) = self.services.read() else {
            return BTreeMap::new();
        };
        services
            .iter()
            .flat_map(|(service, declared)| {
                let namespace = mcp_action_namespace(service);
                declared
                    .operations
                    .iter()
                    .filter_map(move |(name, operation)| {
                        operation.untyped.as_ref().map(|reason| {
                            (
                                (namespace.clone(), name.clone()),
                                (service.clone(), reason.clone()),
                            )
                        })
                    })
            })
            .collect()
    }

    /// Install `set`'s catalog entry on `routes`, as [`prepare`](Self::prepare) staged it, and
    /// return a warning for each URI template that identifies nothing. The same declaration
    /// installed again adds its routes to the earlier ones.
    pub(crate) fn install(
        &self,
        set: &OperationSet,
        staged: &Staged,
        routes: &[String],
    ) -> Vec<String> {
        let typed = &staged.typed;
        let mut warnings = Vec::new();
        let mut templates = Vec::new();
        let operations = set
            .operations
            .iter()
            .map(|operation| {
                if let Some(binding) = &operation.http {
                    match Route::parse(binding) {
                        Ok(route) => templates.push((operation.name.clone(), route)),
                        Err(reason) => warnings.push(format!(
                            "service {:?} operation {:?} is not identified as REST JSON: {reason}",
                            set.service, operation.name
                        )),
                    }
                }
                (
                    operation.name.clone(),
                    CatalogedOperation {
                        typed: typed.contains(&operation.name),
                        untyped: (!typed.contains(&operation.name)).then(|| {
                            staged
                                .left_out
                                .get(&operation.name)
                                .or(operation.untyped.as_ref())
                                .cloned()
                                .unwrap_or_else(|| "its input is not typed".to_string())
                        }),
                        readonly: operation.readonly,
                        sensitive: operation
                            .sensitive
                            .iter()
                            .map(|pointer| pointer_segments(pointer))
                            .collect(),
                        schema: operation.input_schema.clone(),
                    },
                )
            })
            .collect();
        if let Ok(mut services) = self.services.write() {
            // The same model declared on more routes is reached on all of them.
            let mut routes: BTreeSet<String> = routes.iter().cloned().collect();
            if let Some(earlier) = services.get(&set.service)
                && earlier.set == *set
            {
                routes.extend(earlier.routes.iter().cloned());
            }
            let declared = Arc::new(DeclaredService {
                protocols: set.protocols.clone(),
                names: service_names(&set.service),
                operations,
                routes,
                templates,
                set: set.clone(),
            });
            services.insert(set.service.clone(), declared);
        }
        warnings
    }
}

impl DeclaredService {
    /// Whether a request identified as `protocol`, to a destination of `routes`, can reach the
    /// service.
    fn carries(&self, protocol: HttpProtocol, routes: &[String]) -> bool {
        self.on(routes)
            && self
                .protocols
                .iter()
                .any(|declared| declared.carries(protocol))
    }

    /// Whether a request to a destination of `routes` is on one of the service's routes.
    fn on(&self, routes: &[String]) -> bool {
        routes.iter().any(|route| self.routes.contains(route))
    }

    /// Whether a body sent as `protocol` is typed by the service's schema: one in the protocol
    /// that types its inputs, or an envelope's input member.
    fn types(&self, protocol: HttpProtocol) -> bool {
        protocol == HttpProtocol::JsonEnvelope
            || self
                .protocols
                .first()
                .is_some_and(|typing| typing.carries(protocol))
    }
}

impl OperationCatalog {
    /// The catalog as a request to a destination of `routes` sees it.
    pub(crate) fn on(self: Arc<Self>, routes: &[String]) -> OnRoutes<'_> {
        OnRoutes {
            catalog: self,
            routes,
        }
    }

    /// The best match of `target` among the REST templates carried on `routes`.
    fn template_matching(
        services: &BTreeMap<String, Arc<DeclaredService>>,
        routes: &[String],
        target: &Target<'_>,
    ) -> Lookup<(String, String)> {
        let mut best: Option<(usize, String, String)> = None;
        let mut tied = false;
        for (service, declared) in services {
            if !declared.carries(HttpProtocol::RestJson, routes) {
                continue;
            }
            for (name, route) in &declared.templates {
                let Some(score) = route.matches_target(target) else {
                    continue;
                };
                match &best {
                    Some((best_score, ..)) if *best_score > score => {}
                    Some((best_score, ..)) if *best_score == score => tied = true,
                    _ => {
                        tied = false;
                        best = Some((score, service.clone(), name.clone()));
                    }
                }
            }
        }
        match best {
            // Two templates that match as closely identify neither.
            Some(_) if tied => Lookup::Ambiguous,
            Some((_, service, operation)) => Lookup::Found((service, operation)),
            None => Lookup::Missing,
        }
    }

    /// Whether a body sent as `protocol` is typed input of `operation` of `service`.
    pub(crate) fn is_typed(&self, protocol: HttpProtocol, service: &str, operation: &str) -> bool {
        let Ok(services) = self.services.read() else {
            return false;
        };
        services.get(service).is_some_and(|declared| {
            declared.types(protocol)
                && declared
                    .operations
                    .get(operation)
                    .is_some_and(|operation| operation.typed)
        })
    }
}

/// The declared operations as one request's routes see them, which the gateway consults to
/// identify the request. A catalog that can't be read identifies nothing for certain, so each
/// lookup then answers so that the gateway refuses.
pub(crate) struct OnRoutes<'a> {
    catalog: Arc<OperationCatalog>,
    routes: &'a [String],
}

impl OperationDirectory for OnRoutes<'_> {
    fn service(
        &self,
        protocol: HttpProtocol,
        service: Option<&str>,
        operation: &str,
    ) -> Lookup<String> {
        let Ok(services) = self.catalog.services.read() else {
            return Lookup::Ambiguous;
        };
        let carried = || {
            services
                .iter()
                .filter(|(_, declared)| declared.carries(protocol, self.routes))
        };
        // A lenient server could trim a name, or match it without case, and run that call.
        let folds_to_an_operation = |declared: &DeclaredService| {
            !declared.operations.contains_key(operation)
                && folds_to(declared.operations.keys(), operation)
        };
        match service {
            Some(name) => {
                match only(carried().filter(|(_, declared)| declared.names.contains(name))) {
                    Lookup::Found((_, declared)) if folds_to_an_operation(declared) => {
                        Lookup::Unsure
                    }
                    Lookup::Found((found, _)) => Lookup::Found(found.clone()),
                    Lookup::Missing
                        if carried().any(|(_, declared)| folds_to(declared.names.iter(), name)) =>
                    {
                        Lookup::Unsure
                    }
                    Lookup::Missing => Lookup::Missing,
                    Lookup::Ambiguous | Lookup::Unsure => Lookup::Ambiguous,
                }
            }
            None => match only(
                carried().filter(|(_, declared)| declared.operations.contains_key(operation)),
            ) {
                Lookup::Found((found, _)) => Lookup::Found(found.clone()),
                Lookup::Missing
                    if carried().any(|(_, declared)| folds_to_an_operation(declared)) =>
                {
                    Lookup::Unsure
                }
                Lookup::Missing => Lookup::Missing,
                Lookup::Ambiguous | Lookup::Unsure => Lookup::Ambiguous,
            },
        }
    }

    fn rest_operation(&self, method: &str, path: &str, query: &str) -> Lookup<(String, String)> {
        let Ok(services) = self.catalog.services.read() else {
            return Lookup::Ambiguous;
        };
        let target = Target::decode(method, path, query);
        let exact = OperationCatalog::template_matching(&services, self.routes, &target);
        // A path a lenient server routes to another template than Box matches, or to one Box
        // matches not at all, is a call Box can't read for certain.
        let lenient =
            OperationCatalog::template_matching(&services, self.routes, &target.lenient());
        match (exact, lenient) {
            (Lookup::Ambiguous, _) => Lookup::Ambiguous,
            (exact, lenient) if exact == lenient => exact,
            (exact, Lookup::Missing) => exact,
            _ => Lookup::Unsure,
        }
    }

    fn services(&self) -> Vec<String> {
        let Ok(services) = self.catalog.services.read() else {
            return Vec::new();
        };
        services
            .iter()
            .filter(|(_, declared)| declared.on(self.routes))
            .map(|(service, _)| service.clone())
            .collect()
    }

    fn is_typed(&self, protocol: HttpProtocol, service: &str, operation: &str) -> bool {
        self.catalog.is_typed(protocol, service, operation)
    }
}

/// The one item `found` yields, or why there is not one.
fn only<T>(mut found: impl Iterator<Item = T>) -> Lookup<T> {
    match (found.next(), found.next()) {
        (None, _) => Lookup::Missing,
        (Some(first), None) => Lookup::Found(first),
        (Some(_), Some(_)) => Lookup::Ambiguous,
    }
}

/// Every name a request may use for `service`.
fn service_names(service: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::from([service.to_string()]);
    if let Some((namespace, name)) = service.split_once('#') {
        names.insert(name.to_string());
        names.insert(format!("{namespace}.{name}"));
    }
    names
}

/// The decoded segments of a JSON pointer.
fn pointer_segments(pointer: &str) -> Vec<String> {
    pointer
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect()
}

/// `schema` with every member a sensitive pointer names removed.
fn schema_without(schema: &serde_json::Value, sensitive: &[Vec<String>]) -> serde_json::Value {
    let mut schema = schema.clone();
    for pointer in sensitive {
        remove_from_schema(&mut schema, pointer);
    }
    schema
}

fn remove_from_schema(schema: &mut serde_json::Value, pointer: &[String]) {
    let Some((first, rest)) = pointer.split_first() else {
        return;
    };
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    if first == "*" {
        for keyword in ["items", "additionalProperties"] {
            if let Some(child) = object.get_mut(keyword) {
                remove_from_schema(child, rest);
            }
        }
        return;
    }
    if rest.is_empty() {
        if let Some(serde_json::Value::Object(properties)) = object.get_mut("properties") {
            properties.remove(first);
        }
        if let Some(serde_json::Value::Array(required)) = object.get_mut("required") {
            required.retain(|name| name.as_str() != Some(first));
        }
        return;
    }
    if let Some(child) = object
        .get_mut("properties")
        .and_then(|properties| properties.get_mut(first))
    {
        remove_from_schema(child, rest);
    }
}

/// `input` with every value a sensitive pointer names removed.
pub(crate) fn input_without(
    input: &serde_json::Value,
    sensitive: &[Vec<String>],
) -> serde_json::Value {
    let mut input = input.clone();
    for pointer in sensitive {
        remove_from_input(&mut input, pointer);
    }
    input
}

fn remove_from_input(value: &mut serde_json::Value, pointer: &[String]) {
    let Some((first, rest)) = pointer.split_first() else {
        return;
    };
    match value {
        serde_json::Value::Object(members) => {
            if first == "*" {
                for child in members.values_mut() {
                    remove_from_input(child, rest);
                }
            } else if rest.is_empty() {
                members.remove(first);
            } else if let Some(child) = members.get_mut(first) {
                remove_from_input(child, rest);
            }
        }
        serde_json::Value::Array(items) if first == "*" => {
            for child in items {
                remove_from_input(child, rest);
            }
        }
        _ => {}
    }
}

/// The tools/list document that stages every operation of `set` through the MCP lowering. An
/// operation with no input schema, or one `untyped` names, is staged with no `body`, so it is
/// still its own action.
pub(crate) fn tools_list(set: &OperationSet, untyped: &BTreeSet<String>) -> serde_json::Value {
    let tools: Vec<serde_json::Value> = set
        .operations
        .iter()
        .map(|operation| {
            let properties = match &operation.input_schema {
                Some(schema) if !untyped.contains(&operation.name) => {
                    let sensitive: Vec<Vec<String>> = operation
                        .sensitive
                        .iter()
                        .map(|pointer| pointer_segments(pointer))
                        .collect();
                    serde_json::json!({ "body": schema_without(schema, &sensitive) })
                }
                _ => serde_json::json!({}),
            };
            serde_json::json!({
                "name": operation.name,
                "description": format!("{} operation {}", set.service, operation.name),
                "inputSchema": { "type": "object", "properties": properties }
            })
        })
        .collect();
    serde_json::json!({ "result": { "tools": tools } })
}

/// A service lowered to its schema fragment, the operations it types, and why each one it left
/// untyped is.
type Lowered = (String, BTreeSet<String>, BTreeMap<String, String>);

/// The schema fragment that stages every operation of `set` as its own action, the operations it
/// types, and why the lowering left out each one it left out. An operation the lowering leaves
/// out is staged again without a body, with a warning; the model's own warning already says why
/// one it read has no schema.
fn staged_fragment(set: &OperationSet, warnings: &mut Vec<String>) -> Result<Lowered, String> {
    let mut typed = typed_names(set);
    // The lowering is the MCP per-tool one, which reads a tool list; its errors name the service
    // as a server, so each is stated here as the service's.
    let generate = |untyped: &BTreeSet<String>| {
        let tools = tools_list(set, untyped);
        crate::generate_mcp_schema_with_omissions(&set.service, &tools.to_string())
    };
    let left_out: BTreeMap<String, String> = match generate(&BTreeSet::new()) {
        Ok((fragment, omitted)) if omitted.is_empty() => {
            return Ok((fragment, typed, BTreeMap::new()));
        }
        Ok((_, omitted)) => omitted
            .into_iter()
            .map(|left_out| {
                warnings.push(format!(
                    "Smithy service {:?} operation {:?} is left untyped: {}",
                    set.service, left_out.tool, left_out.reason
                ));
                (left_out.tool, left_out.reason)
            })
            .collect(),
        Err(error) => {
            warnings.push(format!(
                "Smithy service {:?} is left untyped: its input schemas do not lower ({})",
                set.service,
                lowering_reason(&error)
            ));
            typed
                .iter()
                .map(|name| {
                    (
                        name.clone(),
                        "its service's input schemas do not lower".to_string(),
                    )
                })
                .collect()
        }
    };
    typed.retain(|name| !left_out.contains_key(name));
    let untyped: BTreeSet<String> = left_out.keys().cloned().collect();
    match generate(&untyped) {
        Ok((fragment, omitted)) if omitted.is_empty() => Ok((fragment, typed, left_out)),
        Ok((_, omitted)) => Err(format!(
            "Smithy service {:?}: operations {:?} do not stage",
            set.service,
            omitted.iter().map(|left| &left.tool).collect::<Vec<_>>()
        )),
        Err(error) => Err(format!(
            "Smithy service {:?} does not stage: {}",
            set.service,
            lowering_reason(&error)
        )),
    }
}

/// The reason a lowering refused, without the MCP wording it states a server's refusal in.
fn lowering_reason(error: &crate::McpSchemaError) -> String {
    match error {
        crate::McpSchemaError::Description { reason, .. }
        | crate::McpSchemaError::Generate { reason, .. }
        | crate::McpSchemaError::Render { reason, .. }
        | crate::McpSchemaError::Composition { reason } => reason.clone(),
        crate::McpSchemaError::GeneratedShape { reason, .. } => (*reason).to_string(),
        other => other.to_string(),
    }
}

/// The operations of `set` that carry an input schema.
pub(crate) fn typed_names(set: &OperationSet) -> BTreeSet<String> {
    set.operations
        .iter()
        .filter(|operation| operation.input_schema.is_some())
        .map(|operation| operation.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, uri: &str) -> Route {
        Route::parse(&HttpBinding {
            method: method.to_string(),
            uri: uri.to_string(),
        })
        .expect("route parses")
    }

    #[test]
    fn a_route_matches_labels_and_a_trailing_greedy_label() {
        let get = route("GET", "/orders/{orderId}");
        assert_eq!(get.matches("GET", "/orders/ORD-1", ""), Some(1));
        assert_eq!(get.matches("get", "/orders/ORD-1", "x=1"), Some(1));
        assert_eq!(get.matches("POST", "/orders/ORD-1", ""), None);
        assert_eq!(
            get.matches("HEAD", "/orders/ORD-1", ""),
            Some(1),
            "a server routes HEAD as GET"
        );
        assert_eq!(
            route("POST", "/orders").matches("HEAD", "/orders", ""),
            None
        );
        assert_eq!(get.matches("GET", "/orders", ""), None);
        assert_eq!(get.matches("GET", "/orders/ORD-1/items", ""), None);
        let greedy = route("GET", "/files/{key+}?list");
        assert_eq!(greedy.matches("GET", "/files/a/b/c", "list"), Some(2));
        assert_eq!(greedy.matches("GET", "/files/a/b/c", ""), None);
        assert_eq!(greedy.matches("GET", "/files", "list"), None);
        let valued = route("POST", "/orders/{orderId}?x-id=Cancel&force");
        assert_eq!(
            valued.matches("POST", "/orders/ORD-1", "force&x-id=Cancel"),
            Some(3)
        );
        assert_eq!(
            valued.matches("POST", "/orders/ORD-1", "x-id=Other&force"),
            None
        );
        assert_eq!(valued.matches("POST", "/orders/ORD-1", "x-id=Cancel"), None);
        for uri in ["/a/{b+}/c", "/a/x{b}", "a/{b}", "/a?b={c}"] {
            assert!(
                Route::parse(&HttpBinding {
                    method: "GET".into(),
                    uri: uri.into()
                })
                .is_err(),
                "{uri}"
            );
        }
    }

    #[test]
    fn sensitive_pointers_leave_the_schema_and_the_input() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "orderId": {"type": "string"},
                "paymentToken": {"type": "string"},
                "items": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"sku": {"type": "string"}, "pin": {"type": "string"}}
                }}
            },
            "required": ["orderId", "paymentToken"]
        });
        let sensitive = vec![
            pointer_segments("/paymentToken"),
            pointer_segments("/items/*/pin"),
        ];
        let stripped = schema_without(&schema, &sensitive);
        assert!(stripped.pointer("/properties/paymentToken").is_none());
        assert!(
            stripped
                .pointer("/properties/items/items/properties/pin")
                .is_none()
        );
        assert_eq!(stripped["required"], serde_json::json!(["orderId"]));
        let input = serde_json::json!({
            "orderId": "ORD-1", "paymentToken": "tok", "items": [{"sku": "a", "pin": "1"}]
        });
        assert_eq!(
            input_without(&input, &sensitive),
            serde_json::json!({"orderId": "ORD-1", "items": [{"sku": "a"}]})
        );
    }

    fn set(protocol: OperationProtocol) -> OperationSet {
        OperationSet {
            service: "com.example#Orders".to_string(),
            protocols: vec![protocol],
            operations: vec![DeclaredOperation {
                name: "GetOrder".to_string(),
                input_schema: Some(serde_json::json!({"type": "object"})),
                untyped: None,
                readonly: true,
                sensitive: Vec::new(),
                http: (protocol == OperationProtocol::RestJson1).then(|| HttpBinding {
                    method: "GET".to_string(),
                    uri: "/orders/{orderId}".to_string(),
                }),
            }],
        }
    }

    fn routes(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    /// A staging that types `typed`.
    fn staged(typed: &[&str]) -> Staged {
        Staged {
            fragment: None,
            typed: typed.iter().map(|name| name.to_string()).collect(),
            left_out: BTreeMap::new(),
        }
    }

    #[test]
    fn the_catalog_answers_the_gateway_by_every_service_name() {
        let orders = routes(&["orders"]);
        let carts = routes(&["carts"]);
        let catalog = Arc::new(OperationCatalog::default());
        catalog.install(
            &set(OperationProtocol::AwsJson1_0),
            &staged(&["GetOrder"]),
            &orders,
        );
        let on = |routes| Arc::clone(&catalog).on(routes);
        for name in ["com.example#Orders", "Orders", "com.example.Orders"] {
            for protocol in [HttpProtocol::AwsJson, HttpProtocol::JsonEnvelope] {
                assert_eq!(
                    on(&orders).service(protocol, Some(name), "GetOrder"),
                    Lookup::Found("com.example#Orders".to_string()),
                    "{name} {protocol:?}"
                );
                assert_eq!(
                    on(&carts).service(protocol, Some(name), "GetOrder"),
                    Lookup::Missing,
                    "another route's destination is not the service"
                );
            }
        }
        assert_eq!(
            on(&orders).service(HttpProtocol::SmithyRpcCbor, Some("Orders"), "GetOrder"),
            Lookup::Missing,
            "a protocol the service does not speak names it not"
        );
        assert_eq!(
            on(&orders).service(HttpProtocol::AwsJson, Some("OrdersTwo"), "GetOrder"),
            Lookup::Missing
        );
        assert!(catalog.is_typed(HttpProtocol::AwsJson, "com.example#Orders", "GetOrder"));
        assert!(catalog.is_typed(HttpProtocol::JsonEnvelope, "com.example#Orders", "GetOrder"));
        assert!(!catalog.is_typed(HttpProtocol::AwsJson, "com.example#Orders", "CancelOrder"));
        assert_eq!(on(&orders).services(), ["com.example#Orders"]);
        assert!(on(&carts).services().is_empty());

        // A second service answering to the same names identifies neither, on a shared route.
        let mut twin = set(OperationProtocol::AwsJson1_1);
        twin.service = "com.other#Orders".to_string();
        catalog.install(&twin, &staged(&[]), &routes(&["orders", "other"]));
        assert_eq!(
            on(&orders).service(HttpProtocol::AwsJson, Some("Orders"), "GetOrder"),
            Lookup::Ambiguous
        );
        assert_eq!(
            on(&routes(&["other"])).service(HttpProtocol::AwsJson, Some("Orders"), "GetOrder"),
            Lookup::Found("com.other#Orders".to_string()),
            "only one of them is on the other route"
        );

        // Two AWS Query services that declare one Action collide only on a shared route.
        let query = Arc::new(OperationCatalog::default());
        let mut notifications = set(OperationProtocol::AwsQuery);
        notifications.service = "com.example#Notifications".to_string();
        notifications.operations[0].name = "ListTagsForResource".to_string();
        let mut databases = notifications.clone();
        databases.service = "com.example#Databases".to_string();
        query.install(&notifications, &staged(&[]), &routes(&["sns"]));
        query.install(&databases, &staged(&[]), &routes(&["rds", "shared"]));
        let declaring = |route: &str, operation: &str| {
            Arc::clone(&query).on(&routes(&[route])).service(
                HttpProtocol::AwsQuery,
                None,
                operation,
            )
        };
        assert_eq!(
            declaring("sns", "ListTagsForResource"),
            Lookup::Found("com.example#Notifications".to_string())
        );
        assert_eq!(
            declaring("rds", "ListTagsForResource"),
            Lookup::Found("com.example#Databases".to_string())
        );
        query.install(&notifications, &staged(&[]), &routes(&["sns", "shared"]));
        assert_eq!(
            declaring("shared", "ListTagsForResource"),
            Lookup::Ambiguous,
            "both declare it on the shared route"
        );
        assert_eq!(declaring("sns", "CancelOrder"), Lookup::Missing);

        let rest = Arc::new(OperationCatalog::default());
        let mut rest_set = set(OperationProtocol::RestJson1);
        rest.install(&rest_set, &staged(&[]), &orders);
        let template = |route: &[String], method: &str| {
            Arc::clone(&rest)
                .on(route)
                .rest_operation(method, "/orders/ORD-1", "")
        };
        assert_eq!(
            template(&orders, "GET"),
            Lookup::Found(("com.example#Orders".to_string(), "GetOrder".to_string()))
        );
        assert_eq!(
            template(&carts, "GET"),
            Lookup::Missing,
            "a template never stamps another route's host"
        );
        assert_eq!(template(&orders, "DELETE"), Lookup::Missing);
        rest_set.service = "com.example#OrdersTwo".to_string();
        rest.install(&rest_set, &staged(&[]), &routes(&["orders-two"]));
        assert_eq!(
            template(&orders, "GET"),
            Lookup::Found(("com.example#Orders".to_string(), "GetOrder".to_string())),
            "the same template on another route is no tie"
        );
        rest.install(&rest_set, &staged(&[]), &orders);
        assert_eq!(
            template(&orders, "GET"),
            Lookup::Ambiguous,
            "a template tie on one route identifies neither"
        );
    }

    /// A service that carries several protocols is reached in each, but only a body in the one
    /// that types its inputs is typed; and only a template's query tells two templates apart.
    #[test]
    fn a_service_is_reached_in_each_protocol_and_typed_in_one() {
        let catalog = Arc::new(OperationCatalog::default());
        let mut both = set(OperationProtocol::AwsJson1_0);
        both.protocols.push(OperationProtocol::RestJson1);
        both.operations[0].http = Some(HttpBinding {
            method: "POST".to_string(),
            uri: "/orders/{orderId}".to_string(),
        });
        let mut cancel = both.operations[0].clone();
        cancel.name = "CancelOrder".to_string();
        cancel.http = Some(HttpBinding {
            method: "POST".to_string(),
            uri: "/orders/{orderId}?cancel".to_string(),
        });
        both.operations.push(cancel);
        let mut broken = both.operations[0].clone();
        broken.name = "Broken".to_string();
        broken.http = Some(HttpBinding {
            method: "POST".to_string(),
            uri: "orders".to_string(),
        });
        both.operations.push(broken);
        let orders = routes(&["orders"]);
        let typed: Vec<String> = typed_names(&both).into_iter().collect();
        let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
        let warnings = catalog.install(&both, &staged(&typed), &orders);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("\"Broken\""), "{warnings:?}");

        let on = Arc::clone(&catalog).on(&orders);
        for protocol in [
            HttpProtocol::AwsJson,
            HttpProtocol::RestJson,
            HttpProtocol::JsonEnvelope,
        ] {
            assert_eq!(
                on.service(protocol, Some("Orders"), "GetOrder"),
                Lookup::Found("com.example#Orders".to_string()),
                "{protocol:?}"
            );
        }
        assert!(catalog.is_typed(HttpProtocol::AwsJson, "com.example#Orders", "GetOrder"));
        assert!(!catalog.is_typed(HttpProtocol::RestJson, "com.example#Orders", "GetOrder"));
        let cancel = Lookup::Found(("com.example#Orders".to_string(), "CancelOrder".to_string()));
        assert_eq!(
            on.rest_operation("POST", "/orders/ORD-1", ""),
            Lookup::Found(("com.example#Orders".to_string(), "GetOrder".to_string()))
        );
        assert_eq!(
            on.rest_operation("POST", "/orders/ORD-1", "cancel"),
            cancel,
            "the query literal is the closer match"
        );
        // A server decodes the query and the path before it matches, so Box does too.
        for (path, query) in [
            ("/orders/ORD-1", "%63ancel"),
            ("/orders/ORD-1", "%63%61ncel=&x=1"),
            ("/%6Frders/ORD-1", "cancel"),
        ] {
            assert_eq!(
                on.rest_operation("POST", path, query),
                cancel,
                "{path}?{query}"
            );
        }
    }

    /// **A call a declaration answers to only in another case is unsure**: a lenient server could
    /// run it, so the gateway treats it as a call Box can't read, in every signal that names a
    /// service or an operation.
    #[test]
    fn a_service_or_operation_named_only_trimmed_or_folded_is_unsure() {
        let orders = routes(&["orders"]);
        let catalog = Arc::new(OperationCatalog::default());
        catalog.install(&set(OperationProtocol::AwsJson1_0), &staged(&[]), &orders);
        let on = Arc::clone(&catalog).on(&orders);
        let named = |service: Option<&str>, operation: &str| {
            on.service(HttpProtocol::AwsJson, service, operation)
        };
        let found = Lookup::Found("com.example#Orders".to_string());
        assert_eq!(named(Some("Orders"), "GetOrder"), found);
        assert_eq!(
            named(Some("Orders"), "ListOrders"),
            found,
            "an operation it doesn't declare is still the service's, and refines nothing"
        );
        for (service, operation) in [
            (Some("Orders"), " GetOrder"),
            (Some("Orders"), "getorder"),
            (Some("Orders"), "GETORDER"),
            (Some("orders"), "GetOrder"),
            (Some("ORDERS"), "GetOrder"),
            (Some("com.example.orders"), "GetOrder"),
            (Some("Orders "), "GetOrder"),
            (None, "getOrder"),
        ] {
            let lookup = match service {
                Some(_) => named(service, operation),
                None => on.service(HttpProtocol::JsonEnvelope, None, operation),
            };
            assert_eq!(lookup, Lookup::Unsure, "{service:?} {operation:?}");
        }
        assert_eq!(named(Some("Carts"), "GetOrder"), Lookup::Missing);
        assert_eq!(
            on.service(HttpProtocol::JsonEnvelope, None, "ListOrders"),
            Lookup::Missing
        );
    }

    /// **A REST path a lenient server routes to a template Box doesn't match is unsure**: one
    /// with a `;` segment parameter, or a literal in another case.
    #[test]
    fn a_rest_path_matched_only_leniently_is_unsure() {
        let orders = routes(&["orders"]);
        let catalog = Arc::new(OperationCatalog::default());
        let mut rest = set(OperationProtocol::RestJson1);
        rest.operations[0].name = "CancelOrder".to_string();
        rest.operations[0].http = Some(HttpBinding {
            method: "POST".to_string(),
            uri: "/orders/{orderId}/cancel".to_string(),
        });
        catalog.install(&rest, &staged(&[]), &orders);
        let on = Arc::clone(&catalog).on(&orders);
        let cancel = Lookup::Found(("com.example#Orders".to_string(), "CancelOrder".to_string()));
        assert_eq!(
            on.rest_operation("POST", "/orders/ORD-1/cancel", ""),
            cancel
        );
        assert_eq!(
            on.rest_operation("POST", "/orders/ORD-1;v=1/cancel", ""),
            cancel,
            "a label keeps its parameter, and still matches"
        );
        for path in [
            "/orders/ORD-1/cancel;x=1",
            "/orders;x=1/ORD-1/cancel",
            "/orders/ORD-1/Cancel",
            "/ORDERS/ORD-1/cancel",
        ] {
            assert_eq!(
                on.rest_operation("POST", path, ""),
                Lookup::Unsure,
                "{path}"
            );
        }
        assert_eq!(
            on.rest_operation("POST", "/carts/C-1/cancel", ""),
            Lookup::Missing
        );
    }

    /// **`run` and `check` refuse the same models for the same reason**: both prepare through
    /// the catalog, which refuses a service another model declares differently and a namespace
    /// another service or an MCP server takes, naming each as what it is.
    #[test]
    fn preparing_refuses_a_redeclared_service_and_a_taken_namespace() {
        let catalog = OperationCatalog::default();
        let orders = set(OperationProtocol::AwsJson1_0);
        let mut warnings = Vec::new();
        let first = catalog
            .prepare(&orders, &[], &mut warnings)
            .expect("a first declaration prepares");
        assert!(first.fragment.is_some());
        catalog.install(&orders, &first, &routes(&["orders"]));
        let again = catalog
            .prepare(&orders, &[], &mut warnings)
            .expect("the same declaration prepares again");
        assert!(again.fragment.is_none(), "it stages nothing new");
        assert_eq!(again.typed, first.typed);

        let mut different = orders.clone();
        different.operations[0].readonly = false;
        let error = catalog
            .prepare(&different, &[], &mut warnings)
            .err()
            .expect("a differing declaration");
        assert!(
            error.contains("already declared by another model"),
            "{error}"
        );

        let mut clash = orders.clone();
        clash.service = "com_example#Orders".to_string();
        let error = catalog
            .prepare(&clash, &[], &mut warnings)
            .err()
            .expect("a taken namespace");
        assert!(error.contains("Smithy services"), "{error}");
        assert!(error.contains("com_example_Orders"), "{error}");
        assert!(!error.contains("MCP"), "{error}");

        let fresh = OperationCatalog::default();
        let error = fresh
            .prepare(&orders, &["com.example_Orders".to_string()], &mut warnings)
            .err()
            .expect("an MCP server's namespace");
        assert!(
            error.contains("`[mcp.com.example_Orders]`") && error.contains("Smithy service"),
            "{error}"
        );
    }

    /// **A catalog that can't be read identifies nothing for certain**: a poisoned lock answers
    /// every lookup so that the caller refuses.
    #[test]
    fn a_poisoned_catalog_fails_closed() {
        let catalog = Arc::new(OperationCatalog::default());
        let orders = routes(&["orders"]);
        catalog.install(
            &set(OperationProtocol::AwsJson1_0),
            &staged(&["GetOrder"]),
            &orders,
        );
        let poisoner = Arc::clone(&catalog);
        let _ = std::thread::spawn(move || {
            let _held = poisoner.services.write().unwrap();
            panic!("poison the catalog");
        })
        .join();
        assert!(matches!(
            catalog.lookup("com.example#Orders", "GetOrder"),
            Lookup::Ambiguous
        ));
        let on = Arc::clone(&catalog).on(&orders);
        assert_eq!(
            on.service(HttpProtocol::AwsJson, Some("Orders"), "GetOrder"),
            Lookup::Ambiguous
        );
        assert_eq!(on.rest_operation("GET", "/orders/1", ""), Lookup::Ambiguous);
        assert!(
            catalog
                .prepare(&set(OperationProtocol::AwsJson1_0), &[], &mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn a_percent_escape_decodes_as_a_server_reads_it() {
        assert_eq!(percent_decoded("%63ancel", true), b"cancel");
        assert_eq!(percent_decoded("a+b", true), b"a b");
        assert_eq!(percent_decoded("a+b", false), b"a+b");
        assert_eq!(percent_decoded("%zz%4", false), b"%zz%4");
        assert_eq!(percent_decoded("%2F", false), b"/");
    }

    #[test]
    fn an_untyped_operation_is_staged_without_a_body_and_a_call_prints_no_input() {
        let mut untyped = set(OperationProtocol::AwsJson1_0);
        untyped.operations[0].input_schema = None;
        let tools = tools_list(&untyped, &BTreeSet::new());
        assert_eq!(
            tools["result"]["tools"][0]["inputSchema"],
            serde_json::json!({"type": "object", "properties": {}})
        );
        assert!(typed_names(&untyped).is_empty());
        let typed = set(OperationProtocol::AwsJson1_0);
        let tools = tools_list(&typed, &BTreeSet::from(["GetOrder".to_string()]));
        assert_eq!(
            tools["result"]["tools"][0]["inputSchema"]["properties"],
            serde_json::json!({}),
            "an operation the lowering left out is staged without a body"
        );
        let tools = tools_list(&typed, &BTreeSet::new());
        assert!(
            tools
                .pointer("/result/tools/0/inputSchema/properties/body")
                .is_some()
        );
        let input = serde_json::json!({"paymentToken": "tok_live_secret"});
        let call = OperationCall {
            service: "com.example#Orders",
            operation: "GetOrder",
            input: Some(&input),
            readable: true,
        };
        let printed = format!("{call:?}");
        assert!(!printed.contains("tok_live_secret"), "{printed}");
        assert!(printed.contains("GetOrder"), "{printed}");
    }
}
