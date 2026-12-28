//! A reader of Smithy 2.0 JSON AST models into declared operation sets.
//!
//! | Smithy | Declared as |
//! | --- | --- |
//! | `service` shape and its protocol trait | one [`OperationSet`] with its [`OperationProtocol`] |
//! | each operation's `input` structure | the operation's input JSON Schema |
//! | `smithy.api#readonly` | `readonly`, which records read as `operation_type = "read"` |
//! | `smithy.api#sensitive`, on a member or its target | a sensitive pointer, left out of the schema |
//! | `smithy.api#http` under `restJson1` | the operation's method and URI template |
//!
//! A shape the reader cannot lower leaves its operation untyped, with a warning: the operation is
//! still its own action, with no `context.input.body`, and a rule that reads one refuses the box.
//! A float, a document, a timestamp that is not `@timestampFormat("date-time")`, any timestamp or
//! blob under `rpcv2Cbor` (which sends an epoch number and a byte string), or a member whose shape
//! recurses, is left out of the typed input rather than refusing its operation: the MCP lowering
//! types every number as a whole `Long`, those values have no Cedar type that reads them exactly,
//! and a recursive shape has no finite schema. A recursive member's value never reaches policy or
//! a record, since the members inside it are never read for `@sensitive`.
//!
//! A member is `required` only where a client must send it: Smithy makes every member of an
//! `@input` structure, and any `@clientOptional` member, optional to the client.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::operations::{DeclaredOperation, HttpBinding, OperationProtocol, OperationSet};

/// The most schema nodes one operation's input may lower to, mixin members included.
const MAX_SCHEMA_NODES: usize = 10_000;

/// The largest model text the reader reads.
pub(crate) const MAX_MODEL_BYTES: usize = 32 << 20;

/// The protocol traits the reader recognizes, in the order it prefers them.
const PROTOCOL_TRAITS: [(&str, OperationProtocol); 5] = [
    ("aws.protocols#awsJson1_0", OperationProtocol::AwsJson1_0),
    ("aws.protocols#awsJson1_1", OperationProtocol::AwsJson1_1),
    (
        "smithy.protocols#rpcv2Cbor",
        OperationProtocol::SmithyRpcCbor,
    ),
    ("aws.protocols#restJson1", OperationProtocol::RestJson1),
    ("aws.protocols#awsQuery", OperationProtocol::AwsQuery),
];

const SENSITIVE: &str = "smithy.api#sensitive";
const REQUIRED: &str = "smithy.api#required";
const INPUT: &str = "smithy.api#input";
const CLIENT_OPTIONAL: &str = "smithy.api#clientOptional";
const READONLY: &str = "smithy.api#readonly";
const HTTP: &str = "smithy.api#http";
const JSON_NAME: &str = "smithy.api#jsonName";
const TIMESTAMP_FORMAT: &str = "smithy.api#timestampFormat";
const HTTP_PAYLOAD: &str = "smithy.api#httpPayload";
/// Member traits that bind a REST member outside the body.
const OUTSIDE_THE_BODY: [&str; 6] = [
    "smithy.api#httpLabel",
    "smithy.api#httpQuery",
    "smithy.api#httpQueryParams",
    "smithy.api#httpHeader",
    "smithy.api#httpPrefixHeaders",
    "smithy.api#httpResponseCode",
];

/// One Smithy model, read as declared operation sets.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SmithyModel {
    /// One set per service shape the model defines.
    pub(crate) services: Vec<OperationSet>,
    /// What the reader left out: a service with no protocol it reads, or an operation it left
    /// untyped, with the reason.
    pub(crate) warnings: Vec<String>,
}

/// Read a Smithy 2.0 JSON AST model (`{"smithy": "2.0", "shapes": {...}}`), or say why it does not
/// read.
pub(crate) fn read_smithy_model(text: &str) -> Result<SmithyModel, String> {
    if text.len() > MAX_MODEL_BYTES {
        return Err(format!(
            "it is {} bytes, more than the {MAX_MODEL_BYTES} a model may be",
            text.len()
        ));
    }
    let model: Value = serde_json::from_str(text).map_err(|error| format!("not JSON: {error}"))?;
    let version = model
        .get("smithy")
        .and_then(Value::as_str)
        .ok_or_else(|| "it has no \"smithy\" version".to_string())?;
    // A 1.0 model spells shapes another way (`set`, enum traits, boxed numbers), so only 2.0 reads.
    if !(version == "2.0" || version == "2") {
        return Err(format!(
            "version {version:?} is not 2.0; convert the model with `smithy build`"
        ));
    }
    let shapes = model
        .get("shapes")
        .and_then(Value::as_object)
        .ok_or_else(|| "it has no \"shapes\" object".to_string())?;
    let reader = Reader {
        shapes,
        members: RefCell::default(),
    };
    let mut services = Vec::new();
    let mut warnings = Vec::new();
    for (id, shape) in shapes {
        if shape.get("type").and_then(Value::as_str) != Some("service") {
            continue;
        }
        if let Some(set) = reader.service(id, shape, &mut warnings) {
            services.push(set);
        }
    }
    if services.is_empty() {
        return Err(match warnings.first() {
            Some(warning) => format!("it defines no service Box reads: {warning}"),
            None => "it defines no service shape".to_string(),
        });
    }
    Ok(SmithyModel { services, warnings })
}

/// A structure's members, mixins included, or why they don't read.
type MembersRead = Result<Map<String, Value>, String>;

struct Reader<'a> {
    shapes: &'a Map<String, Value>,
    /// Each structure's members, mixins included, read once: a mixin diamond would otherwise
    /// read its shared mixins once per path.
    members: RefCell<BTreeMap<String, MembersRead>>,
}

/// The lowering of one shape: its schema, or `None` when it is left out of the typed input.
type Lowered = Result<Option<Value>, String>;

impl Reader<'_> {
    fn service(&self, id: &str, shape: &Value, warnings: &mut Vec<String>) -> Option<OperationSet> {
        let traits = shape.get("traits").and_then(Value::as_object);
        let protocols: Vec<OperationProtocol> = PROTOCOL_TRAITS
            .iter()
            .filter(|(name, _)| traits.is_some_and(|traits| traits.contains_key(*name)))
            .map(|(_, protocol)| *protocol)
            .collect();
        let Some(&protocol) = protocols.first() else {
            warnings.push(format!(
                "service {id:?} is left out: it carries no protocol trait Box reads (awsJson1_0, \
                 awsJson1_1, rpcv2Cbor, restJson1, awsQuery)"
            ));
            return None;
        };
        // A request in any protocol the service carries is its operation, but one schema types
        // the input: the preferred protocol's. A body in another protocol is not read.
        if protocols.len() > 1 {
            warnings.push(format!(
                "service {id:?} carries several protocol traits; Box types its bodies as {} only",
                protocol.as_str()
            ));
        }
        let rest = protocols.contains(&OperationProtocol::RestJson1);
        let mut operations = Vec::new();
        let mut names = BTreeSet::new();
        for operation_id in self.operations_of(shape) {
            let Some(name) = shape_name(&operation_id) else {
                continue;
            };
            if !names.insert(name.to_string()) {
                warnings.push(format!(
                    "service {id:?} operation {operation_id:?} is left out: another operation is \
                     also named {name:?}"
                ));
                continue;
            }
            let Some(operation) = self.shapes.get(&operation_id) else {
                warnings.push(format!(
                    "service {id:?} operation {operation_id:?} is left out: the model does not \
                     define it"
                ));
                continue;
            };
            operations.push(self.operation(id, name, operation, protocol, rest, warnings));
        }
        if operations.is_empty() {
            warnings.push(format!("service {id:?} is left out: it has no operation"));
            return None;
        }
        Some(OperationSet {
            service: id.to_string(),
            protocols,
            operations,
        })
    }

    /// A structure's members, with those of its mixins first, read once per shape. A mixin that
    /// `mixing`, the chain being read, already holds is refused.
    fn members_mixing(
        &self,
        id: &str,
        shape: &Value,
        mixing: &mut Vec<String>,
    ) -> Result<Map<String, Value>, String> {
        if let Some(read) = self.members.borrow().get(id) {
            return read.clone();
        }
        if mixing.iter().any(|open| open == id) || mixing.len() > 64 {
            return Err(format!("shape {id:?} mixes in itself"));
        }
        mixing.push(id.to_string());
        let mut members = Map::new();
        let mut mixed = Ok(());
        for mixin in shape
            .get("mixins")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(target) = target_of(mixin) else {
                continue;
            };
            match self
                .shapes
                .get(target)
                .ok_or_else(|| format!("shape {target:?} is not defined"))
                .and_then(|shape| self.members_mixing(target, shape, mixing))
            {
                Ok(inherited) => members.extend(inherited),
                Err(error) => {
                    mixed = Err(error);
                    break;
                }
            }
        }
        mixing.pop();
        let read = mixed.map(|()| {
            if let Some(own) = shape.get("members").and_then(Value::as_object) {
                members.extend(own.clone());
            }
            members
        });
        // A cycle is refused only on the chain that closes it, so only a read that completed is
        // kept for the next path.
        if mixing.is_empty() || read.is_ok() {
            self.members
                .borrow_mut()
                .insert(id.to_string(), read.clone());
        }
        read
    }

    /// The operation shape ids `service` binds, directly and through its resources, in order.
    fn operations_of(&self, service: &Value) -> Vec<String> {
        let mut found = Vec::new();
        let mut seen = BTreeSet::new();
        let mut resources = BTreeSet::new();
        self.collect(service, &mut found, &mut seen, &mut resources);
        found
    }

    fn collect(
        &self,
        shape: &Value,
        found: &mut Vec<String>,
        seen: &mut BTreeSet<String>,
        resources: &mut BTreeSet<String>,
    ) {
        let mut push = |target: Option<&str>| {
            if let Some(target) = target
                && seen.insert(target.to_string())
            {
                found.push(target.to_string());
            }
        };
        for key in ["operations", "collectionOperations"] {
            for reference in shape
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                push(target_of(reference));
            }
        }
        for key in ["create", "put", "read", "update", "delete", "list"] {
            push(shape.get(key).and_then(target_of));
        }
        for reference in shape
            .get("resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(target) = target_of(reference) else {
                continue;
            };
            if resources.insert(target.to_string())
                && let Some(resource) = self.shapes.get(target)
            {
                self.collect(resource, found, seen, resources);
            }
        }
    }

    fn operation(
        &self,
        service: &str,
        name: &str,
        shape: &Value,
        protocol: OperationProtocol,
        rest: bool,
        warnings: &mut Vec<String>,
    ) -> DeclaredOperation {
        let traits = shape.get("traits");
        let readonly = has_trait(traits, READONLY);
        // A service that carries restJson1 at all is reachable through its templates.
        let http = rest
            .then(|| traits.and_then(|traits| traits.get(HTTP)))
            .flatten()
            .and_then(|http| {
                Some(HttpBinding {
                    method: http.get("method")?.as_str()?.to_string(),
                    uri: http.get("uri")?.as_str()?.to_string(),
                })
            });
        let input = shape.get("input").and_then(target_of);
        let mut sensitive = Vec::new();
        let lowered = match input {
            None | Some("smithy.api#Unit") => Ok(Some(json!({"type": "object", "properties": {}}))),
            Some(target) => {
                let mut lowering = Lowering {
                    reader: self,
                    protocol,
                    stack: Vec::new(),
                    nodes: 0,
                    sensitive: &mut sensitive,
                };
                lowering.input(target)
            }
        };
        let (input_schema, untyped) = match lowered {
            // The gateway reads no form body as typed input, so a schema would only make every
            // call of the operation unreadable.
            Ok(Some(_)) if protocol == OperationProtocol::AwsQuery => (
                None,
                Some("an AWS Query form body is not read as typed input".to_string()),
            ),
            Ok(Some(schema)) if protocol != OperationProtocol::RestJson1 || http.is_some() => {
                (Some(schema), None)
            }
            Ok(Some(_)) => (None, Some("it has no smithy.api#http binding".to_string())),
            Ok(None) => (None, Some("its input has no member Box reads".to_string())),
            Err(reason) => (None, Some(reason)),
        };
        if let Some(reason) = &untyped {
            warnings.push(format!(
                "Smithy service {service:?} operation {name:?} is left untyped: {reason}"
            ));
            sensitive.clear();
        }
        DeclaredOperation {
            name: name.to_string(),
            input_schema,
            untyped,
            readonly,
            sensitive,
            http,
        }
    }
}

struct Lowering<'r, 'a> {
    reader: &'r Reader<'a>,
    protocol: OperationProtocol,
    stack: Vec<String>,
    nodes: usize,
    sensitive: &'r mut Vec<String>,
}

impl<'a> Lowering<'_, 'a> {
    /// The input structure's schema. Under `restJson1`, only the members the body carries.
    fn input(&mut self, target: &str) -> Lowered {
        let shape = self.shape(target)?;
        if shape.get("type").and_then(Value::as_str) != Some("structure") {
            return Err(format!("input {target:?} is not a structure"));
        }
        // A sensitive input is sensitive throughout, so no part of it reaches policy.
        if has_trait(shape.get("traits"), SENSITIVE) {
            return Err(format!("input {target:?} is @sensitive"));
        }
        if self.protocol == OperationProtocol::RestJson1 {
            let members = self.reader.members_mixing(target, shape, &mut Vec::new())?;
            if members
                .values()
                .any(|member| has_trait(member.get("traits"), HTTP_PAYLOAD))
            {
                return Err("an @httpPayload body is not read".to_string());
            }
        }
        // A member that recurses to the input is left out, as one that recurses anywhere is.
        self.stack.push(target.to_string());
        self.structure(target, shape, "", true)
            .map(|schema| schema.or_else(|| Some(json!({"type": "object", "properties": {}}))))
    }

    fn shape(&self, id: &str) -> Result<&'a Value, String> {
        let shapes: &'a Map<String, Value> = self.reader.shapes;
        shapes
            .get(id)
            .ok_or_else(|| format!("shape {id:?} is not defined"))
    }

    /// A structure's members, with those of its mixins first, each counted against the node bound.
    fn members(&mut self, id: &str, shape: &Value) -> Result<Map<String, Value>, String> {
        let members = self.reader.members_mixing(id, shape, &mut Vec::new())?;
        for _ in 0..members.len() {
            self.count()?;
        }
        Ok(members)
    }

    fn count(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_SCHEMA_NODES {
            return Err(format!(
                "its input lowers to more than {MAX_SCHEMA_NODES} nodes"
            ));
        }
        Ok(())
    }

    fn structure(&mut self, id: &str, shape: &Value, pointer: &str, top: bool) -> Lowered {
        let union = shape.get("type").and_then(Value::as_str) == Some("union");
        // Smithy makes an `@input` structure's members optional to the client, so a newer model
        // can drop `@required` from one and its clients omit the member.
        let client_optional = has_trait(shape.get("traits"), INPUT);
        let members = self.members(id, shape)?;
        let mut properties = Map::new();
        let mut required = Vec::new();
        for (name, member) in &members {
            let traits = member.get("traits");
            if top
                && self.protocol == OperationProtocol::RestJson1
                && OUTSIDE_THE_BODY.iter().any(|name| has_trait(traits, name))
            {
                continue;
            }
            let wire = match traits.and_then(|traits| traits.get(JSON_NAME)) {
                Some(Value::String(json_name)) if self.protocol == OperationProtocol::RestJson1 => {
                    json_name.clone()
                }
                _ => name.clone(),
            };
            let Some(target) = target_of(member) else {
                return Err(format!("member {id}${name} has no target"));
            };
            let member_pointer = format!("{pointer}/{}", escape(&wire));
            let target_traits = self
                .shape(target)
                .ok()
                .and_then(|shape| shape.get("traits"));
            if has_trait(traits, SENSITIVE) || has_trait(target_traits, SENSITIVE) {
                self.sensitive.push(member_pointer);
                continue;
            }
            let format = traits
                .and_then(|traits| traits.get(TIMESTAMP_FORMAT))
                .and_then(Value::as_str);
            let Some(schema) = self.target(target, &member_pointer, format)? else {
                continue;
            };
            if !union
                && !client_optional
                && has_trait(traits, REQUIRED)
                && !has_trait(traits, CLIENT_OPTIONAL)
            {
                required.push(Value::String(wire.clone()));
            }
            properties.insert(wire, schema);
        }
        let mut schema = json!({"type": "object", "properties": properties});
        if !required.is_empty() {
            schema["required"] = Value::Array(required);
        }
        Ok(Some(schema))
    }

    /// The schema of the shape `target`, reached at `pointer` below the input.
    fn target(&mut self, target: &str, pointer: &str, format: Option<&str>) -> Lowered {
        self.count()?;
        if let Some(prelude) = target.strip_prefix("smithy.api#") {
            match prelude {
                "String" => return Ok(Some(json!({"type": "string"}))),
                "Blob" => return Ok(blob(self.protocol)),
                "Boolean" | "PrimitiveBoolean" => return Ok(Some(json!({"type": "boolean"}))),
                "Byte" | "Short" | "Integer" | "Long" | "BigInteger" | "PrimitiveByte"
                | "PrimitiveShort" | "PrimitiveInteger" | "PrimitiveLong" => {
                    return Ok(Some(json!({"type": "integer"})));
                }
                "Float" | "Double" | "BigDecimal" | "PrimitiveFloat" | "PrimitiveDouble"
                | "Document" | "Unit" => return Ok(None),
                "Timestamp" => return Ok(timestamp(self.protocol, format, None)),
                _ => {}
            }
        }
        let shape = self.shape(target)?;
        let kind = shape
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("shape {target:?} has no type"))?;
        let traits = shape.get("traits");
        // A shape that recurses has no finite schema, so the member that reaches it again is left
        // out. Its value is stripped too, as a sensitive one is: the members inside it are never
        // read for `@sensitive`.
        if matches!(kind, "list" | "set" | "map" | "structure" | "union")
            && self.stack.iter().any(|open| open == target)
        {
            self.sensitive.push(member_of(pointer).to_string());
            return Ok(None);
        }
        Ok(match kind {
            "string" => Some(json!({"type": "string"})),
            "blob" => blob(self.protocol),
            "enum" => {
                let values: Vec<Value> = shape
                    .get("members")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .map(|(name, member)| {
                        member
                            .get("traits")
                            .and_then(|traits| traits.get("smithy.api#enumValue"))
                            .cloned()
                            .unwrap_or_else(|| Value::String(name.clone()))
                    })
                    .collect();
                Some(json!({"type": "string", "enum": values}))
            }
            "boolean" => Some(json!({"type": "boolean"})),
            "byte" | "short" | "integer" | "long" | "bigInteger" | "intEnum" => {
                Some(json!({"type": "integer"}))
            }
            "float" | "double" | "bigDecimal" | "document" => None,
            "timestamp" => timestamp(self.protocol, format, traits),
            "list" | "set" => {
                let member = shape
                    .get("member")
                    .ok_or_else(|| format!("list {target:?} has no member"))?;
                let item = target_of(member)
                    .ok_or_else(|| format!("list {target:?} has no member target"))?;
                let item_traits = member.get("traits");
                let item_pointer = format!("{pointer}/*");
                if has_trait(item_traits, SENSITIVE)
                    || has_trait(
                        self.shape(item).ok().and_then(|shape| shape.get("traits")),
                        SENSITIVE,
                    )
                {
                    self.sensitive.push(pointer.to_string());
                    return Ok(None);
                }
                let format = item_traits
                    .and_then(|traits| traits.get(TIMESTAMP_FORMAT))
                    .and_then(Value::as_str);
                self.enter(target)?;
                let items = self.target(item, &item_pointer, format);
                self.stack.pop();
                items?.map(|items| json!({"type": "array", "items": items}))
            }
            // A map's keys are data, so policy reads none of them by name. Its values are still
            // walked, so a sensitive member inside one is stripped from every value.
            "map" => {
                let mut sensitive = false;
                let mut value_target = None;
                for key in ["key", "value"] {
                    let member = shape
                        .get(key)
                        .ok_or_else(|| format!("map {target:?} has no {key}"))?;
                    let member_target = target_of(member)
                        .ok_or_else(|| format!("map {target:?} has no {key} target"))?;
                    sensitive |= has_trait(member.get("traits"), SENSITIVE)
                        || has_trait(
                            self.shape(member_target)
                                .ok()
                                .and_then(|shape| shape.get("traits")),
                            SENSITIVE,
                        );
                    if key == "value" {
                        value_target = Some(member_target);
                    }
                }
                // A map whose values recurse is left out and stripped, as a recursive member is.
                if sensitive
                    || value_target.is_some_and(|value| self.stack.iter().any(|open| open == value))
                {
                    self.sensitive.push(pointer.to_string());
                    return Ok(None);
                }
                if let Some(value_target) = value_target {
                    self.enter(target)?;
                    let walked = self.target(value_target, &format!("{pointer}/*"), None);
                    self.stack.pop();
                    walked?;
                }
                Some(json!({"type": "object", "properties": {}}))
            }
            "structure" | "union" => {
                self.enter(target)?;
                let lowered = self.structure(target, shape, pointer, false);
                self.stack.pop();
                lowered?
            }
            other => return Err(format!("shape {target:?} of type {other:?} is not read")),
        })
    }

    fn enter(&mut self, id: &str) -> Result<(), String> {
        if self.stack.iter().any(|open| open == id) {
            return Err(format!("shape {id:?} is recursive"));
        }
        self.stack.push(id.to_string());
        Ok(())
    }
}

/// A blob's schema: the base64 string a JSON protocol carries, or left out under Smithy RPC CBOR,
/// which carries a byte string no rule could compare.
fn blob(protocol: OperationProtocol) -> Option<Value> {
    (protocol != OperationProtocol::SmithyRpcCbor).then(|| json!({"type": "string"}))
}

/// A timestamp's schema: a typed `date-time` string when the wire carries one, else left out.
/// Smithy RPC CBOR ignores `@timestampFormat` and sends an epoch number, so there it is left out.
fn timestamp(
    protocol: OperationProtocol,
    member_format: Option<&str>,
    shape_traits: Option<&Value>,
) -> Option<Value> {
    if protocol == OperationProtocol::SmithyRpcCbor {
        return None;
    }
    let format = member_format.or_else(|| {
        shape_traits
            .and_then(|traits| traits.get(TIMESTAMP_FORMAT))
            .and_then(Value::as_str)
    });
    (format == Some("date-time")).then(|| json!({"type": "string", "format": "date-time"}))
}

fn has_trait(traits: Option<&Value>, name: &str) -> bool {
    traits
        .and_then(Value::as_object)
        .is_some_and(|traits| traits.contains_key(name))
}

fn target_of(reference: &Value) -> Option<&str> {
    reference.get("target").and_then(Value::as_str)
}

fn shape_name(id: &str) -> Option<&str> {
    id.split_once('#').map(|(_, name)| name)
}

/// The pointer of the member that holds `pointer`'s value: without its trailing list-item or
/// map-value `*` segments.
fn member_of(mut pointer: &str) -> &str {
    while let Some(member) = pointer.strip_suffix("/*") {
        pointer = member;
    }
    pointer
}

/// One JSON pointer segment.
fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The acme order service, as `smithy build` writes its JSON AST.
    const ACME: &str = include_str!("../tests/fixtures/acme-orders.smithy.json");

    fn with_protocol(trait_name: &str) -> String {
        ACME.replace("aws.protocols#awsJson1_0", trait_name)
    }

    fn operation<'a>(model: &'a SmithyModel, name: &str) -> &'a DeclaredOperation {
        model.services[0]
            .operations
            .iter()
            .find(|operation| operation.name == name)
            .unwrap_or_else(|| panic!("{name} is declared"))
    }

    #[test]
    fn the_acme_model_reads_as_one_aws_json_service() {
        let model = read_smithy_model(ACME).expect("the model reads");
        assert_eq!(model.services.len(), 1, "{:?}", model.warnings);
        let set = &model.services[0];
        assert_eq!(set.service, "com.example#Orders");
        assert_eq!(set.protocols, [OperationProtocol::AwsJson1_0]);
        let get = operation(&model, "GetOrder");
        assert!(get.readonly, "@readonly reads as read");
        assert_eq!(
            get.input_schema,
            Some(json!({
                "type": "object",
                "properties": {"orderId": {"type": "string"}}
            })),
            "an @input structure's @required member is client-optional"
        );
        let cancel = operation(&model, "CancelOrder");
        assert!(!cancel.readonly, "no @readonly reads as write");
        assert_eq!(cancel.sensitive, ["/paymentToken"]);
        let schema = cancel.input_schema.as_ref().unwrap();
        assert!(
            schema.pointer("/properties/paymentToken").is_none(),
            "{schema}"
        );
        assert_eq!(
            schema.pointer("/properties/reason/type"),
            Some(&json!("string"))
        );
        assert_eq!(
            schema.pointer("/properties/reasonCode/enum"),
            Some(&json!(["CUSTOMER_REQUEST", "FRAUD"]))
        );
        assert_eq!(
            schema.pointer("/properties/requestedAt"),
            Some(&json!({"type": "string", "format": "date-time"}))
        );
        assert_eq!(
            schema.pointer("/properties/items/items/properties/sku/type"),
            Some(&json!("string"))
        );
        assert!(
            schema.pointer("/properties/refundAmount").is_none(),
            "a float is left out of the typed input"
        );
    }

    #[test]
    fn each_protocol_trait_reads_as_its_protocol() {
        for (name, protocol) in [
            ("aws.protocols#awsJson1_0", OperationProtocol::AwsJson1_0),
            ("aws.protocols#awsJson1_1", OperationProtocol::AwsJson1_1),
            (
                "smithy.protocols#rpcv2Cbor",
                OperationProtocol::SmithyRpcCbor,
            ),
            ("aws.protocols#restJson1", OperationProtocol::RestJson1),
            ("aws.protocols#awsQuery", OperationProtocol::AwsQuery),
        ] {
            let model = read_smithy_model(&with_protocol(name)).expect(name);
            assert_eq!(model.services[0].protocols, [protocol], "{name}");
            assert!(model.warnings.iter().all(|w| !w.contains("several")));
        }
        let error =
            read_smithy_model(&with_protocol("smithy.api#documentation")).expect_err("no protocol");
        assert!(error.contains("no protocol trait"), "{error}");
    }

    /// **`@timestampFormat` holds only where the protocol honours it**: Smithy RPC CBOR sends an epoch
    /// number whatever the trait says, so a `date-time` member is left out there.
    #[test]
    fn a_date_time_timestamp_is_typed_only_where_the_wire_carries_one() {
        for (name, typed) in [
            ("aws.protocols#awsJson1_0", true),
            ("aws.protocols#restJson1", true),
            ("smithy.protocols#rpcv2Cbor", false),
        ] {
            let model = read_smithy_model(&with_protocol(name)).expect(name);
            let schema = operation(&model, "CancelOrder")
                .input_schema
                .clone()
                .expect("CancelOrder is typed");
            assert_eq!(
                schema.pointer("/properties/requestedAt").is_some(),
                typed,
                "{name}: {schema}"
            );
        }
    }

    /// A service that carries several protocol traits is declared in each, typed in the one Box
    /// prefers, and reachable through its URI templates whenever one of them is restJson1.
    #[test]
    fn a_service_with_several_protocol_traits_is_declared_in_each() {
        use OperationProtocol::{AwsJson1_1, AwsQuery, RestJson1, SmithyRpcCbor};
        for (traits, protocols) in [
            (
                r#""aws.protocols#awsQuery": {}, "aws.protocols#awsJson1_1": {}"#,
                vec![AwsJson1_1, AwsQuery],
            ),
            (
                r#""aws.protocols#restJson1": {}, "smithy.protocols#rpcv2Cbor": {}"#,
                vec![SmithyRpcCbor, RestJson1],
            ),
            (
                r#""aws.protocols#awsQuery": {}, "aws.protocols#restJson1": {}"#,
                vec![RestJson1, AwsQuery],
            ),
        ] {
            let model =
                read_smithy_model(&ACME.replace(r#""aws.protocols#awsJson1_0": {}"#, traits))
                    .expect(traits);
            assert_eq!(model.services[0].protocols, protocols, "{traits}");
            assert!(
                model
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(&format!(
                        "several protocol traits; Box types its bodies as {} only",
                        protocols[0].as_str()
                    ))),
                "{:?}",
                model.warnings
            );
            let get = operation(&model, "GetOrder");
            assert_eq!(
                get.http.is_some(),
                protocols.contains(&RestJson1),
                "{traits}"
            );
        }
    }

    #[test]
    fn rest_json_reads_http_bindings_and_only_body_members() {
        let model = read_smithy_model(&with_protocol("aws.protocols#restJson1")).unwrap();
        let get = operation(&model, "GetOrder");
        assert_eq!(
            get.http,
            Some(HttpBinding {
                method: "GET".to_string(),
                uri: "/orders/{orderId}".to_string()
            })
        );
        assert_eq!(
            get.input_schema,
            Some(json!({"type": "object", "properties": {}})),
            "the label is in the path, not the body"
        );
        let schema = operation(&model, "CancelOrder")
            .input_schema
            .clone()
            .unwrap();
        assert!(
            schema.pointer("/properties/cancelReason").is_some(),
            "jsonName applies"
        );
    }

    #[test]
    fn aws_query_operations_are_declared_untyped() {
        let model = read_smithy_model(&with_protocol("aws.protocols#awsQuery")).unwrap();
        let cancel = operation(&model, "CancelOrder");
        assert_eq!(cancel.input_schema, None);
        assert!(cancel.sensitive.is_empty());
        assert!(
            model
                .warnings
                .iter()
                .any(|warning| warning.contains("AWS Query form body")),
            "{:?}",
            model.warnings
        );
    }

    /// **A recursive member is left out, not its operation**: the rest of the input stays typed,
    /// and the recursive value is stripped, since the members inside it are never read for
    /// `@sensitive`.
    #[test]
    fn a_recursive_member_is_left_out_and_its_operation_stays_typed() {
        let model = read_smithy_model(ACME).unwrap();
        let tree = operation(&model, "ListCategoryTree");
        assert_eq!(
            tree.input_schema,
            Some(json!({
                "type": "object",
                "properties": {"root": {
                    "type": "object", "properties": {"name": {"type": "string"}}
                }}
            })),
            "{:?}",
            model.warnings
        );
        assert_eq!(tree.sensitive, ["/root/children"]);
        // A member that recurses to the input itself, through a list and through a map.
        let text = model_of(
            json!({"type": "structure", "members": {
                "table": {"target": "smithy.api#String"},
                "again": {"target": "test#OpInput"},
                "items": {"target": "test#Items"},
                "byKey": {"target": "test#ByKey"}
            }}),
            json!({
                "test#Items": {"type": "list", "member": {"target": "test#OpInput"}},
                "test#ByKey": {"type": "map",
                    "key": {"target": "smithy.api#String"},
                    "value": {"target": "test#OpInput"}}
            }),
        );
        let read = read_smithy_model(&text).unwrap();
        let op = &read.services[0].operations[0];
        assert_eq!(
            op.input_schema,
            Some(json!({"type": "object", "properties": {"table": {"type": "string"}}})),
            "{:?}",
            read.warnings
        );
        let mut stripped = op.sensitive.clone();
        stripped.sort();
        assert_eq!(stripped, ["/again", "/byKey", "/items"]);
    }

    /// **`@required` is required only where a client must send it**: not on an `@input`
    /// structure's members, nor on a `@clientOptional` member; still on a nested structure's.
    #[test]
    fn required_holds_only_where_a_client_must_send_the_member() {
        let text = model_of(
            json!({"type": "structure", "traits": {"smithy.api#input": {}}, "members": {
                "id": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}},
                "inner": {"target": "test#Inner"}
            }}),
            json!({"test#Inner": {"type": "structure", "members": {
                "sku": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}},
                "note": {"target": "smithy.api#String", "traits": {
                    "smithy.api#required": {}, "smithy.api#clientOptional": {}
                }}
            }}}),
        );
        let read = read_smithy_model(&text).unwrap();
        let schema = read.services[0].operations[0].input_schema.clone().unwrap();
        assert!(schema.get("required").is_none(), "{schema}");
        assert_eq!(
            schema.pointer("/properties/inner/required"),
            Some(&json!(["sku"]))
        );
        // Without `@input`, a top-level `@required` member is required.
        let plain = text.replace(r#""smithy.api#input":{}"#, "");
        assert_ne!(plain, text);
        let read = read_smithy_model(&plain).unwrap();
        let schema = read.services[0].operations[0].input_schema.clone().unwrap();
        assert_eq!(schema.pointer("/required"), Some(&json!(["id"])));
    }

    /// **A blob is typed only where the wire carries text**: a JSON protocol sends base64, Smithy
    /// RPC CBOR a byte string no rule could compare, so there it is left out.
    #[test]
    fn a_blob_is_left_out_under_rpc_cbor() {
        let text = model_of(
            json!({"type": "structure", "members": {
                "id": {"target": "smithy.api#String"},
                "data": {"target": "smithy.api#Blob"},
                "file": {"target": "test#File"}
            }}),
            json!({"test#File": {"type": "blob"}}),
        );
        let json_schema = read_smithy_model(&text).unwrap().services[0].operations[0]
            .input_schema
            .clone()
            .unwrap();
        assert!(json_schema.pointer("/properties/data").is_some());
        assert!(json_schema.pointer("/properties/file").is_some());
        let cbor = text.replace("aws.protocols#awsJson1_0", "smithy.protocols#rpcv2Cbor");
        let cbor_schema = read_smithy_model(&cbor).unwrap().services[0].operations[0]
            .input_schema
            .clone()
            .unwrap();
        assert_eq!(
            cbor_schema,
            json!({"type": "object", "properties": {"id": {"type": "string"}}})
        );
    }

    /// **A mixin diamond reads in linear time**: each shape's members are read once, and they
    /// count against the node bound.
    #[test]
    fn a_mixin_diamond_reads_each_shape_once() {
        let depth = 40;
        let mut shapes = serde_json::Map::new();
        for level in 0..depth {
            let mixins = if level + 1 < depth {
                json!([{"target": format!("test#L{}", level + 1)}, {"target": format!("test#R{}", level + 1)}])
            } else {
                json!([])
            };
            for side in ["L", "R"] {
                shapes.insert(
                    format!("test#{side}{level}"),
                    json!({"type": "structure", "mixins": mixins, "members": {
                        format!("{side}{level}"): {"target": "smithy.api#String"}
                    }, "traits": {"smithy.api#mixin": {}}}),
                );
            }
        }
        let text = model_of(
            json!({"type": "structure", "mixins": [{"target": "test#L0"}], "members": {}}),
            Value::Object(shapes),
        );
        let started = std::time::Instant::now();
        let read = read_smithy_model(&text).expect("the model reads");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let schema = read.services[0].operations[0].input_schema.clone().unwrap();
        assert_eq!(
            schema["properties"].as_object().unwrap().len(),
            2 * depth - 1,
            "every member, once"
        );
    }

    #[test]
    fn a_model_past_the_size_bound_is_refused() {
        let text = format!("{}{}", ACME, " ".repeat(MAX_MODEL_BYTES));
        let error = read_smithy_model(&text).expect_err("too large");
        assert!(error.contains("more than"), "{error}");
    }

    /// A one-service model whose `Op` takes `input`, with `shapes` beside it.
    fn model(input: Value, shapes: Value) -> String {
        let mut all = json!({
            "test#Svc": {
                "type": "service",
                "operations": [{"target": "test#Op"}],
                "traits": {"aws.protocols#awsJson1_0": {}}
            },
            "test#Op": {"type": "operation", "input": {"target": "test#OpInput"}},
            "test#OpInput": input
        });
        for (id, shape) in shapes.as_object().unwrap() {
            all[id] = shape.clone();
        }
        json!({"smithy": "2.0", "shapes": all}).to_string()
    }

    fn model_of(input: Value, shapes: Value) -> String {
        model(input, shapes)
    }

    #[test]
    fn a_sensitive_member_inside_a_map_value_is_stripped_from_every_value() {
        let text = model(
            json!({"type": "structure", "members": {
                "notes": {"target": "test#Notes"},
                "secrets": {"target": "test#Secrets"}
            }}),
            json!({
                "test#Notes": {"type": "map",
                    "key": {"target": "smithy.api#String"},
                    "value": {"target": "test#Note"}},
                "test#Note": {"type": "structure", "members": {
                    "text": {"target": "smithy.api#String"},
                    "pin": {"target": "smithy.api#String", "traits": {"smithy.api#sensitive": {}}}
                }},
                "test#Secrets": {"type": "map",
                    "key": {"target": "smithy.api#String"},
                    "value": {"target": "test#Secret"}},
                "test#Secret": {"type": "string", "traits": {"smithy.api#sensitive": {}}}
            }),
        );
        let model = read_smithy_model(&text).unwrap();
        let op = &model.services[0].operations[0];
        assert!(op.input_schema.is_some(), "{:?}", model.warnings);
        assert_eq!(op.sensitive, ["/notes/*/pin", "/secrets"]);
    }

    #[test]
    fn a_mixin_cycle_or_a_sensitive_input_leaves_the_operation_untyped() {
        let cycle = model(
            json!({"type": "structure", "mixins": [{"target": "test#A"}], "members": {}}),
            json!({
                "test#A": {"type": "structure", "mixins": [{"target": "test#B"}], "members": {}},
                "test#B": {"type": "structure", "mixins": [{"target": "test#A"}], "members": {}}
            }),
        );
        let read = read_smithy_model(&cycle).unwrap();
        assert_eq!(read.services[0].operations[0].input_schema, None);
        assert!(
            read.warnings
                .iter()
                .any(|warning| warning.contains("mixes in"))
        );

        let sensitive = model(
            json!({"type": "structure", "members": {
                "a": {"target": "smithy.api#String"}
            }, "traits": {"smithy.api#sensitive": {}}}),
            json!({}),
        );
        let read = read_smithy_model(&sensitive).unwrap();
        assert_eq!(read.services[0].operations[0].input_schema, None);
        assert!(
            read.warnings
                .iter()
                .any(|warning| warning.contains("@sensitive"))
        );
    }

    #[test]
    fn a_model_that_does_not_read_is_refused() {
        for text in [
            "",
            "[]",
            r#"{"smithy":"2.0"}"#,
            r#"{"smithy":"2.0","shapes":{}}"#,
        ] {
            assert!(read_smithy_model(text).is_err(), "{text:?}");
        }
        // A version Box doesn't read is refused even when its service would read; a 1.0 model
        // spells shapes another way.
        for version in ["3.0", "2.1", "20", "1.0"] {
            let text = ACME.replacen(
                r#""smithy": "2.0""#,
                &format!(r#""smithy": "{version}""#),
                1,
            );
            let error = read_smithy_model(&text).expect_err(version);
            assert!(error.contains("is not 2.0"), "{version}: {error}");
        }
        for version in ["2.0", "2"] {
            let text = ACME.replacen(
                r#""smithy": "2.0""#,
                &format!(r#""smithy": "{version}""#),
                1,
            );
            read_smithy_model(&text).expect(version);
        }
    }
}
