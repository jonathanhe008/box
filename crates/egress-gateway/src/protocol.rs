//! The protocol view of one HTTP request: the service and the operation it names.
//!
//! | Protocol | Named by |
//! | --- | --- |
//! | `aws-json` | an `X-Amz-Target: <service>.<operation>` header |
//! | `smithy-rpc-cbor` | its `Smithy-Protocol` header and a path ending `/service/S/operation/O` |
//! | `aws-query` | `Action=<operation>` in a form body or the query string |
//! | `json-envelope` | the members a route's [`JsonEnvelope`] names, in a JSON object body |
//! | `unknown` | none of the above |

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::HeaderMap;

/// The largest body the view reads a call name from: a form's `Action` or an envelope's members.
pub(crate) const MAX_NAMED_BODY_BYTES: usize = 1 << 20;

/// The largest body the view checks against its protocol's format; a larger one is `too_large`.
const MAX_TYPED_BODY_BYTES: usize = 64 << 10;

/// The longest service or operation name the view keeps.
const MAX_NAME_BYTES: usize = 255;

/// How deep a body the view follows before it calls the body malformed.
const MAX_BODY_DEPTH: usize = 64;

/// The `Smithy-Protocol` value of Smithy RPC CBOR, as its clients send it.
const SMITHY_CBOR_PROTOCOL: &str = "rpc-v2-cbor";

/// The UTF-8 byte order mark, which a JSON reader may skip before the first value.
const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The protocol one request speaks, as `context.input.protocol` spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpProtocol {
    /// AWS JSON 1.0 or 1.1: `X-Amz-Target` names the operation.
    AwsJson,
    /// Smithy RPC CBOR: the path names the service and the operation.
    SmithyRpcCbor,
    /// AWS Query: `Action=` in a form body or the query string names the operation.
    AwsQuery,
    /// A JSON object body whose members, declared for its route, name the operation.
    JsonEnvelope,
    /// None of the protocols above.
    Unknown,
}

impl HttpProtocol {
    /// The spelling a rule reads.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwsJson => "aws-json",
            Self::SmithyRpcCbor => "smithy-rpc-cbor",
            Self::AwsQuery => "aws-query",
            Self::JsonEnvelope => "json-envelope",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether Box read the request body in its protocol's format, as `context.input.body_state`
/// spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyState {
    /// The body reads in its protocol's format.
    Parsed,
    /// The request carries no body.
    Empty,
    /// The body is larger than Box reads.
    TooLarge,
    /// The body has a content coding Box does not decode.
    Encoded,
    /// The body does not read in its protocol's format.
    Malformed,
    /// The protocol carries no body format Box reads.
    Untyped,
}

impl BodyState {
    /// The spelling a rule reads.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::Empty => "empty",
            Self::TooLarge => "too_large",
            Self::Encoded => "encoded",
            Self::Malformed => "malformed",
            Self::Untyped => "untyped",
        }
    }
}

/// The top-level body members that carry the call on a route that declares a JSON envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonEnvelope {
    /// The member whose string value names the operation.
    pub operation: String,
    /// The member whose string value names the service, when the route declares one.
    pub service: Option<String>,
    /// The member that holds the operation's input, when the route declares one.
    pub input: Option<String>,
}

/// What the view reads from one request, as the workload sent it.
#[derive(Clone, Copy)]
pub struct RequestParts<'a> {
    /// The canonical request path, without its query.
    pub path: &'a str,
    /// The query string, without the leading `?`.
    pub query: &'a str,
    /// The request headers, before any credential is attached.
    pub headers: &'a HeaderMap,
    /// The request body, before any credential is attached; empty when the body is unread.
    pub body: &'a [u8],
    /// Whether a body streamed past the gateway unread.
    pub unread_body: bool,
}

/// The secret-free protocol view of one HTTP request, read before a credential is attached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolView {
    protocol: HttpProtocol,
    service: Option<String>,
    operation: Option<String>,
    body_state: BodyState,
    digest: Option<[u8; 32]>,
    ambiguity: Option<&'static str>,
}

impl ProtocolView {
    /// Identify `request`, reading its body as `envelope` when its route declares one.
    #[must_use]
    pub fn classify(request: RequestParts<'_>, envelope: Option<&JsonEnvelope>) -> Self {
        let mut ambiguity = None;
        for name in ["x-amz-target", "smithy-protocol"] {
            if repeated(request.headers, name) {
                ambiguity = Some("a protocol header is repeated with different values");
            }
        }
        let encoded = is_encoded(request.headers);
        // A JSON reader may skip a byte order mark, so the view reads past one as a server would.
        let body = request
            .body
            .strip_prefix(BYTE_ORDER_MARK)
            .unwrap_or(request.body);
        let has_body = request.unread_body || !request.body.is_empty();
        let readable = (!encoded && !request.unread_body && body.len() <= MAX_NAMED_BODY_BYTES)
            .then_some(body);
        // On an envelope route the body names the call, so a body Box can't read is refused.
        if envelope.is_some()
            && has_body
            && readable.is_none_or(|body| first_non_space(body) != Some(b'{'))
        {
            ambiguity.get_or_insert(
                "an envelope route's body is coded, too large, or not a JSON object, so Box \
                 cannot read the call it names",
            );
        }
        // A form body Box can't read may hold an `Action`, so no `Action` names the call.
        let form_unread = has_body && readable.is_none() && is_form(request.headers);

        let signals = aws_signals(request, readable, form_unread, &mut ambiguity);
        // The envelope is read only on a route that declares it, and only from a JSON object body.
        let read = envelope.zip(readable).and_then(|(envelope, body)| {
            (first_non_space(body) == Some(b'{')).then(|| read_envelope(body, envelope))
        });
        if read.as_ref().is_some_and(|read| read.repeated) {
            ambiguity.get_or_insert(
                "the envelope repeats a member its route names, or names one in another case",
            );
        }
        // On an envelope route the envelope names the call; any AWS signal must name the same one,
        // and one beside an envelope that names no operation disagrees with it.
        let operations: BTreeSet<Option<&str>> = signals
            .iter()
            .map(|signal| Some(signal.operation.as_str()))
            .chain(read.as_ref().map(|read| read.operation.as_deref()))
            .collect();
        let services: BTreeSet<&str> = signals
            .iter()
            .filter_map(|signal| signal.service.as_deref())
            .chain(read.as_ref().and_then(|read| read.service.as_deref()))
            .collect();
        if operations.len() > 1 || services.len() > 1 {
            ambiguity.get_or_insert("the request names its operation more than one way");
        }

        let (protocol, service, operation) = match &read {
            Some(read) => (
                HttpProtocol::JsonEnvelope,
                read.service
                    .clone()
                    .or_else(|| signals.iter().find_map(|signal| signal.service.clone())),
                read.operation.clone(),
            ),
            None => (
                signals
                    .first()
                    .map_or(HttpProtocol::Unknown, |signal| signal.protocol),
                signals.iter().find_map(|signal| signal.service.clone()),
                signals.first().map(|signal| signal.operation.clone()),
            ),
        };

        let body_state = if request.unread_body {
            BodyState::TooLarge
        } else if request.body.is_empty() {
            BodyState::Empty
        } else if encoded {
            BodyState::Encoded
        } else if read.as_ref().is_some_and(|read| !read.well_formed) {
            BodyState::Malformed
        } else if body.len() > MAX_TYPED_BODY_BYTES {
            BodyState::TooLarge
        } else {
            match protocol {
                HttpProtocol::AwsQuery | HttpProtocol::Unknown => BodyState::Untyped,
                HttpProtocol::AwsJson | HttpProtocol::JsonEnvelope if is_json_object(body) => {
                    BodyState::Parsed
                }
                HttpProtocol::SmithyRpcCbor if cbor::is_map(body) => BodyState::Parsed,
                _ => BodyState::Malformed,
            }
        };
        Self {
            protocol,
            service,
            operation,
            body_state,
            digest: None,
            ambiguity,
        }
    }

    /// The same view, carrying the keyed HMAC-SHA-256 of the body as the workload sent it.
    #[cfg(feature = "tls-intercept")]
    #[must_use]
    pub(crate) fn with_body_digest(mut self, digest: [u8; 32]) -> Self {
        self.digest = Some(digest);
        self
    }

    /// The protocol the request speaks.
    #[must_use]
    pub fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// The service the request names: a shape id's name, or a dotted name's last segment.
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// The operation the request names.
    #[must_use]
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }

    /// Whether Box read the body in its protocol's format.
    #[must_use]
    pub fn body_state(&self) -> BodyState {
        self.body_state
    }

    /// The HMAC-SHA-256 of a non-empty body as the workload sent it, under the gateway's
    /// [`BodyDigestKey`](crate::BodyDigestKey), when the gateway held the body and has a key.
    #[must_use]
    pub fn body_digest(&self) -> Option<&[u8; 32]> {
        self.digest.as_ref()
    }

    /// Why the gateway refuses the request before any decision, when it names two calls.
    #[must_use]
    pub fn ambiguity(&self) -> Option<&'static str> {
        self.ambiguity
    }
}

/// Whether the body carries a content coding other than `identity`; `amz-1.0` is an AWS marker for
/// an uncoded body.
fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .any(|coding| {
            !(coding.is_empty()
                || coding.eq_ignore_ascii_case("identity")
                || coding.eq_ignore_ascii_case("amz-1.0"))
        })
}

/// Whether any `Content-Type` the request carries says its body is an
/// `application/x-www-form-urlencoded` form, whose `Action` names an AWS Query operation.
pub(crate) fn is_form(headers: &HeaderMap) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .any(|(_, value)| {
            value
                .trim()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        })
}

/// Whether more than one `name` header with differing values is present.
fn repeated(headers: &HeaderMap, name: &str) -> bool {
    let mut values = headers
        .iter()
        .filter(|(present, _)| present.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim());
    let Some(first) = values.next() else {
        return false;
    };
    values.any(|value| value != first)
}

/// One place the request names its operation.
struct Signal {
    protocol: HttpProtocol,
    service: Option<String>,
    operation: String,
}

/// The operations the request's AWS protocol signals name, in the order a protocol is reported.
// A server reads one signal of its own choosing, so the caller refuses two that disagree.
fn aws_signals(
    request: RequestParts<'_>,
    body: Option<&[u8]>,
    form_unread: bool,
    ambiguity: &mut Option<&'static str>,
) -> Vec<Signal> {
    let mut signals = Vec::new();

    // AWS JSON: `X-Amz-Target: <prefix>.<Operation>`. A value that names no operation is no
    // signal: no server routes by it.
    if let Some(target) = request.headers.get("x-amz-target")
        && let Some((prefix, operation)) = target.trim().rsplit_once('.')
        && is_identifier(operation)
        && let Some(service) = service_name(prefix)
    {
        signals.push(Signal {
            protocol: HttpProtocol::AwsJson,
            service: Some(service.to_string()),
            operation: operation.to_string(),
        });
    }

    // Smithy RPC CBOR: `.../service/<Service>/operation/<Operation>`.
    let segments: Vec<&str> = request.path.split('/').collect();
    if let Some(protocol) = request.headers.get("smithy-protocol")
        && protocol.trim().eq_ignore_ascii_case(SMITHY_CBOR_PROTOCOL)
        && let [.., "service", service, "operation", operation] = segments.as_slice()
        && let Some(service) = service_name(service)
        && is_identifier(operation)
    {
        signals.push(Signal {
            protocol: HttpProtocol::SmithyRpcCbor,
            service: Some(service.to_string()),
            operation: (*operation).to_string(),
        });
    }

    // AWS Query: `Action=<Operation>` in a form body or the query string. Two different values
    // name two calls; a value that is no name names none.
    if form_unread {
        return signals;
    }
    let mut actions = BTreeSet::new();
    if is_form(request.headers)
        && let Some(body) = body
    {
        actions.extend(form_values(body, "Action"));
    }
    actions.extend(form_values(request.query.as_bytes(), "Action"));
    if actions.len() > 1 {
        ambiguity.get_or_insert("the request names more than one Action");
    } else if let Some(action) = actions.pop_first()
        && is_identifier(&action)
    {
        signals.push(Signal {
            protocol: HttpProtocol::AwsQuery,
            service: None,
            operation: action,
        });
    }
    signals
}

/// Whether `left` and `right` are equal under Unicode simple case folding, rune by rune, as Go's
/// `strings.EqualFold` compares them: `ſ` folds with `s` and the Kelvin sign with `k`, and no
/// character folds to several.
pub(crate) fn simple_fold_eq(left: &str, right: &str) -> bool {
    let mut left = left.chars();
    let mut right = right.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if char_fold_eq(a, b) => {}
            _ => return false,
        }
    }
}

/// Whether two characters share a simple case fold: equal, or with one same single-character
/// lowercase or uppercase mapping.
fn char_fold_eq(a: char, b: char) -> bool {
    fn single(mut mapped: impl Iterator<Item = char>) -> Option<char> {
        let first = mapped.next()?;
        mapped.next().is_none().then_some(first)
    }
    a == b
        || single(a.to_lowercase()).is_some_and(|lower| single(b.to_lowercase()) == Some(lower))
        || single(a.to_uppercase()).is_some_and(|upper| single(b.to_uppercase()) == Some(upper))
}

/// The name a service is reported and compared by, or `None`: a shape id's name after `#`, else a
/// dotted name's last segment, so `com.example#Orders`, `com.example.Orders`, and `Orders` agree.
fn service_name(text: &str) -> Option<&str> {
    let (namespace, name) = match text.split_once('#') {
        Some((namespace, name)) => (Some(namespace), name),
        None => match text.rsplit_once('.') {
            Some((namespace, name)) => (Some(namespace), name),
            None => (None, text),
        },
    };
    (text.len() <= MAX_NAME_BYTES
        && is_identifier(name)
        && namespace.is_none_or(|namespace| namespace.split('.').all(is_identifier)))
    .then_some(name)
}

/// Whether `name` is a Smithy identifier: a letter or `_`, then letters, digits, and `_`.
fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_NAME_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// The operation an envelope's operation member names: a shape id `namespace#Name` names
/// `Name`; identifiers joined by `.` or `/`, such as `tasks/cancel`, name themselves.
fn envelope_operation(text: &str) -> Option<String> {
    let name = if text.contains('#') {
        service_name(text)?
    } else {
        let joined = text.len() <= MAX_NAME_BYTES && text.split(['.', '/']).all(is_identifier);
        joined.then_some(text)?
    };
    Some(name.to_string())
}

fn first_non_space(body: &[u8]) -> Option<u8> {
    body.iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
}

/// Every value of `key` in an `application/x-www-form-urlencoded` text, decoded as the gateway
/// decodes a query key.
fn form_values(text: &[u8], key: &str) -> Vec<String> {
    // An escape spells one byte in three, so a longer or shorter key can't decode to `key`.
    let lengths = key.len()..=key.len() * 3;
    text.split(|byte| *byte == b'&')
        .filter_map(|pair| {
            let (name, value) = match pair.iter().position(|byte| *byte == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &[][..]),
            };
            (lengths.contains(&name.len())
                && credentials::decode_query_key(&String::from_utf8_lossy(name)) == key)
                .then(|| credentials::decode_query_key(&String::from_utf8_lossy(value)))
        })
        .collect()
}

/// Whether `body` is one JSON object, no deeper than the view follows, in which no object repeats
/// a key, checked in one pass that keeps only each object's keys.
fn is_json_object(body: &[u8]) -> bool {
    let mut reader = serde_json::Deserializer::from_slice(body);
    matches!(JsonShape(1).deserialize(&mut reader), Ok(true)) && reader.end().is_ok()
}

/// Checks one JSON value at a depth, yielding whether it is an object.
struct JsonShape(usize);

impl<'de> DeserializeSeed<'de> for JsonShape {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonShape {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_str<E>(self, _: &str) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<bool, A::Error> {
        if self.0 > MAX_BODY_DEPTH {
            return Err(serde::de::Error::custom("too deep"));
        }
        while items.next_element_seed(JsonShape(self.0 + 1))?.is_some() {}
        Ok(false)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<bool, A::Error> {
        if self.0 > MAX_BODY_DEPTH {
            return Err(serde::de::Error::custom("too deep"));
        }
        let mut keys = std::collections::HashSet::new();
        while let Some(key) = members.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("a repeated key"));
            }
            members.next_value_seed(JsonShape(self.0 + 1))?;
        }
        Ok(true)
    }
}

/// What a declared envelope's members say, read from a body that opens as a JSON object.
struct EnvelopeRead {
    operation: Option<String>,
    service: Option<String>,
    /// Whether the body is a JSON object whose operation member is a name, and whose service and
    /// input members, when present, are a name and an object or an array.
    well_formed: bool,
    /// Whether the body names one of the declared members twice.
    repeated: bool,
}

/// Read the members `envelope` names from `body`. Every other member is skipped unread, so a large
/// body costs one pass.
fn read_envelope(body: &[u8], envelope: &JsonEnvelope) -> EnvelopeRead {
    let mut reader = serde_json::Deserializer::from_slice(body);
    let members = EnvelopeMembers(envelope)
        .deserialize(&mut reader)
        .ok()
        .filter(|_| reader.end().is_ok());
    let Some(members) = members else {
        return EnvelopeRead {
            operation: None,
            service: None,
            well_formed: false,
            repeated: false,
        };
    };
    let operation = match &members.operation {
        Some(Member::Text(text)) => envelope_operation(text),
        _ => None,
    };
    let (service, service_reads) = match &members.service {
        None => (None, true),
        Some(Member::Text(text)) => match service_name(text) {
            Some(name) => (Some(name.to_string()), true),
            None => (None, false),
        },
        Some(_) => (None, false),
    };
    // JSON-RPC 2.0 passes `params` by name or by position.
    let input_reads = matches!(members.input, None | Some(Member::Object | Member::Array));
    EnvelopeRead {
        well_formed: operation.is_some() && service_reads && input_reads,
        operation,
        service,
        repeated: members.repeated,
    }
}

/// One declared member's value, kept only as far as the view reads it.
enum Member {
    Text(String),
    Object,
    Array,
    Other,
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MemberVisitor)
    }
}

struct MemberVisitor;

impl<'de> Visitor<'de> for MemberVisitor {
    type Value = Member;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_str<E>(self, text: &str) -> Result<Member, E> {
        Ok(Member::Text(text.to_string()))
    }

    fn visit_string<E>(self, text: String) -> Result<Member, E> {
        Ok(Member::Text(text))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_unit<E>(self) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Member, A::Error> {
        while items.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Member::Array)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Member, A::Error> {
        while members.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Member::Object)
    }
}

/// The declared members of one envelope body.
struct Members {
    operation: Option<Member>,
    service: Option<Member>,
    input: Option<Member>,
    repeated: bool,
}

/// Reads the top-level object of an envelope body, keeping only the members it declares.
struct EnvelopeMembers<'a>(&'a JsonEnvelope);

impl<'de> DeserializeSeed<'de> for EnvelopeMembers<'_> {
    type Value = Members;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Members, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EnvelopeMembers<'_> {
    type Value = Members;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
        let envelope = self.0;
        let mut members = Members {
            operation: None,
            service: None,
            input: None,
            repeated: false,
        };
        let declared = [
            Some(envelope.operation.as_str()),
            envelope.service.as_deref(),
            envelope.input.as_deref(),
        ];
        // A key spelled with an escape is the key a server reads, so it is compared decoded.
        while let Some(key) = map.next_key::<String>()? {
            let slot = if key == envelope.operation {
                &mut members.operation
            } else if envelope.service.as_deref() == Some(key.as_str()) {
                &mut members.service
            } else if envelope.input.as_deref() == Some(key.as_str()) {
                &mut members.input
            } else {
                // A server that matches members without case (Go's `encoding/json` does, and the
                // last one wins) reads this one as a declared member, so it repeats one.
                members.repeated |= declared
                    .iter()
                    .flatten()
                    .any(|member| simple_fold_eq(member, &key));
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            let value = map.next_value::<Member>()?;
            members.repeated |= slot.replace(value).is_some();
        }
        Ok(members)
    }
}

/// A bounded CBOR (RFC 8949) checker that builds nothing but each map's keys.
mod cbor {
    use std::borrow::Cow;
    use std::collections::HashSet;

    use super::MAX_BODY_DEPTH;

    /// Whether `bytes` is exactly one CBOR map that Smithy RPC CBOR could carry: no byte string, no
    /// repeated or non-text key, and no deeper than the view follows.
    pub(super) fn is_map(bytes: &[u8]) -> bool {
        let mut reader = Reader { bytes, at: 0 };
        matches!(reader.item(0), Some(Item::Map)) && reader.at == bytes.len()
    }

    struct Reader<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    /// What one checked item was, kept only as far as a map's key needs.
    enum Item<'a> {
        Map,
        Text(Cow<'a, [u8]>),
        Other,
    }

    /// The end of an indefinite-length item.
    const BREAK: u8 = 0xff;

    impl<'a> Reader<'a> {
        fn byte(&mut self) -> Option<u8> {
            let byte = *self.bytes.get(self.at)?;
            self.at += 1;
            Some(byte)
        }

        fn take(&mut self, count: usize) -> Option<&'a [u8]> {
            let end = self.at.checked_add(count)?;
            let slice = self.bytes.get(self.at..end)?;
            self.at = end;
            Some(slice)
        }

        fn argument(&mut self, info: u8) -> Option<Option<u64>> {
            Some(Some(match info {
                0..=23 => u64::from(info),
                24 => u64::from(self.byte()?),
                25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
                26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
                27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
                31 => return Some(None),
                _ => return None,
            }))
        }

        fn length(&self, length: u64) -> Option<usize> {
            let length = usize::try_from(length).ok()?;
            (length <= self.bytes.len().saturating_sub(self.at)).then_some(length)
        }

        /// Each item of a definite `count`, or up to a break when `count` is `None`.
        fn each(
            &mut self,
            count: Option<u64>,
            mut item: impl FnMut(&mut Self) -> Option<()>,
        ) -> Option<()> {
            match count {
                Some(count) => {
                    for _ in 0..self.length(count)? {
                        item(self)?;
                    }
                }
                None => {
                    while self.bytes.get(self.at) != Some(&BREAK) {
                        item(self)?;
                    }
                    self.at += 1;
                }
            }
            Some(())
        }

        fn item(&mut self, depth: usize) -> Option<Item<'a>> {
            if depth > MAX_BODY_DEPTH {
                return None;
            }
            let initial = self.byte()?;
            let (major, info) = (initial >> 5, initial & 0x1f);
            match major {
                0 | 1 => {
                    self.argument(info)??;
                    Some(Item::Other)
                }
                // A byte string has no JSON spelling a rule could compare exactly: a blob's base64
                // text would read as an ordinary string. So the body does not read.
                2 => None,
                3 => {
                    let text = self.text(info)?;
                    std::str::from_utf8(&text).ok()?;
                    Some(Item::Text(text))
                }
                4 => {
                    let count = self.argument(info)?;
                    self.each(count, |reader| reader.item(depth + 1).map(drop))?;
                    Some(Item::Other)
                }
                5 => {
                    let mut keys = HashSet::new();
                    let count = self.argument(info)?;
                    self.each(count, |reader| {
                        let Item::Text(key) = reader.item(depth + 1)? else {
                            return None;
                        };
                        reader.item(depth + 1)?;
                        // A repeated key reads two ways, so the map is malformed.
                        keys.insert(key).then_some(())
                    })?;
                    Some(Item::Map)
                }
                // A tag annotates the item it wraps.
                6 => {
                    self.argument(info)??;
                    self.item(depth + 1)
                }
                _ => {
                    match info {
                        20..=23 => {}
                        25 => drop(self.take(2)?),
                        26 => drop(self.take(4)?),
                        27 => drop(self.take(8)?),
                        _ => return None,
                    }
                    Some(Item::Other)
                }
            }
        }

        /// The bytes of a definite or indefinite text string, borrowed when definite.
        fn text(&mut self, info: u8) -> Option<Cow<'a, [u8]>> {
            match self.argument(info)? {
                Some(length) => {
                    let length = self.length(length)?;
                    Some(Cow::Borrowed(self.take(length)?))
                }
                None => {
                    let mut bytes = Vec::new();
                    while self.bytes.get(self.at) != Some(&BREAK) {
                        let initial = self.byte()?;
                        if initial >> 5 != 3 {
                            return None;
                        }
                        let length = self.argument(initial & 0x1f)??;
                        let length = self.length(length)?;
                        bytes.extend_from_slice(self.take(length)?);
                    }
                    self.at += 1;
                    Some(Cow::Owned(bytes))
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_map_of_scalars_reads() {
            // {"orderId": "ORD-1", "count": 2, "neg": -3, "ok": true}
            let mut bytes = vec![0xa4];
            bytes.extend([0x67]);
            bytes.extend(b"orderId");
            bytes.extend([0x65]);
            bytes.extend(b"ORD-1");
            bytes.extend([0x65]);
            bytes.extend(b"count");
            bytes.push(0x02);
            bytes.extend([0x63]);
            bytes.extend(b"neg");
            bytes.push(0x22);
            bytes.extend([0x62]);
            bytes.extend(b"ok");
            bytes.push(0xf5);
            assert!(is_map(&bytes));
            // A byte string would read as text a rule compares, so the body does not read.
            bytes[0] = 0xa5;
            bytes.extend([0x64]);
            bytes.extend(b"blob");
            bytes.extend([0x42, 0x01, 0x02]);
            assert!(!is_map(&bytes));
        }

        #[test]
        fn indefinite_items_and_floats_read() {
            // {_ "a": [_ 1.5, 1.0], "t": 1(1700000000)}
            let mut bytes = vec![0xbf, 0x61, b'a', 0x9f, 0xf9, 0x3e, 0x00, 0xfb];
            bytes.extend(1.0f64.to_be_bytes());
            bytes.extend([0xff, 0x61, b't', 0xc1, 0x1a]);
            bytes.extend(1_700_000_000u32.to_be_bytes());
            bytes.push(0xff);
            assert!(is_map(&bytes));
            // {_ (_ "o" "k"): 1, "ok": 2}: an indefinite key repeats a definite one.
            let repeated = [
                0xbf, 0x7f, 0x61, b'o', 0x61, b'k', 0xff, 0x01, 0x62, b'o', b'k', 0x02, 0xff,
            ];
            assert!(!is_map(&repeated), "an indefinite key is compared decoded");
        }

        #[test]
        fn a_truncated_repeated_or_trailing_item_is_refused() {
            assert!(!is_map(&[0xa1, 0x61, b'a']), "truncated");
            assert!(
                !is_map(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]),
                "repeated key"
            );
            assert!(!is_map(&[0xa0, 0x02]), "trailing bytes");
            assert!(!is_map(&[0xa1, 0x01, 0x02]), "a non-text key");
            assert!(!is_map(&[0x81, 0x01]), "an array");
            assert!(
                !is_map(&[0xa1, 0x62, 0xc3, 0x28, 0x01]),
                "a key that is no UTF-8"
            );
            assert!(!is_map(&[
                0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
            ]));
            // A map around 200 nested one-item arrays around one integer: complete, and too deep.
            let nested = |levels: usize| {
                let mut bytes = vec![0xa1, 0x61, b'a'];
                bytes.extend(std::iter::repeat_n(0x81, levels));
                bytes.push(0x01);
                bytes
            };
            assert!(!is_map(&nested(200)), "too deep");
            assert!(
                is_map(&nested(MAX_BODY_DEPTH - 1)),
                "as deep as the reader follows"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The envelope a route of in-process tools declares: `Operation`, `Service`, and `Input`.
    fn orders_envelope() -> JsonEnvelope {
        JsonEnvelope {
            operation: "Operation".to_string(),
            service: Some("Service".to_string()),
            input: Some("Input".to_string()),
        }
    }

    /// The envelope of a JSON-RPC 2.0 route.
    fn json_rpc_envelope() -> JsonEnvelope {
        JsonEnvelope {
            operation: "method".to_string(),
            service: None,
            input: Some("params".to_string()),
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        HeaderMap::from_pairs(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string())),
        )
    }

    fn view(
        path: &str,
        query: &str,
        pairs: &[(&str, &str)],
        body: &[u8],
        envelope: Option<&JsonEnvelope>,
    ) -> ProtocolView {
        let headers = headers(pairs);
        ProtocolView::classify(
            RequestParts {
                path,
                query,
                headers: &headers,
                body,
                unread_body: false,
            },
            envelope,
        )
    }

    fn classify(path: &str, query: &str, pairs: &[(&str, &str)], body: &[u8]) -> ProtocolView {
        view(path, query, pairs, body, None)
    }

    fn enveloped(pairs: &[(&str, &str)], body: &[u8]) -> ProtocolView {
        view("/", "", pairs, body, Some(&orders_envelope()))
    }

    #[test]
    fn aws_json_names_its_service_and_operation_in_x_amz_target() {
        let view = classify(
            "/",
            "",
            &[
                ("Content-Type", "application/x-amz-json-1.0"),
                ("X-Amz-Target", "DynamoDB_20120810.DeleteTable"),
            ],
            br#"{"TableName":"orders"}"#,
        );
        assert_eq!(view.protocol(), HttpProtocol::AwsJson);
        assert_eq!(view.service(), Some("DynamoDB_20120810"));
        assert_eq!(view.operation(), Some("DeleteTable"));
        assert_eq!(view.body_state(), BodyState::Parsed);
        assert!(view.ambiguity().is_none());

        let dotted = classify(
            "/",
            "",
            &[("X-Amz-Target", "com.example.Orders.CancelOrder")],
            b"{}",
        );
        assert_eq!(
            dotted.service(),
            Some("Orders"),
            "a service is its shape name"
        );
        assert_eq!(dotted.operation(), Some("CancelOrder"));

        // A target that names no operation is no signal: no server routes by it.
        for target in ["Orders", "Orders.", ".CancelOrder", "Orders.Cancel Order"] {
            let view = classify("/", "", &[("X-Amz-Target", target)], b"{}");
            assert_eq!(view.protocol(), HttpProtocol::Unknown, "{target:?}");
            assert_eq!(view.operation(), None, "{target:?}");
            assert!(view.ambiguity().is_none(), "{target:?}");
        }
    }

    /// **The envelope of in-process tools, which send no `X-Amz-Target`, names the call.** The
    /// shape is exactly `{"Operation":..., "Service":..., "Input":...}`.
    #[test]
    fn a_declared_envelope_names_the_operation_and_service_of_a_body_with_no_target() {
        let view = enveloped(
            &[("Content-Type", "application/json")],
            br#"{"Operation":"com.example#CancelOrder","Service":"com.example#Orders","Input":{"orderId":"ORD-1"}}"#,
        );
        assert_eq!(view.protocol(), HttpProtocol::JsonEnvelope);
        assert_eq!(view.service(), Some("Orders"));
        assert_eq!(view.operation(), Some("CancelOrder"));
        assert_eq!(view.body_state(), BodyState::Parsed);
        assert!(view.ambiguity().is_none());

        // A bare name names itself, and an absent `Input` is an empty input.
        let bare = enveloped(&[], br#"{"Operation":"GetOrder","Service":"Orders"}"#);
        assert_eq!(bare.operation(), Some("GetOrder"));
        assert_eq!(bare.service(), Some("Orders"));
        assert_eq!(bare.body_state(), BodyState::Parsed);

        // The members are matched by name exactly, in any order, beside any others.
        let reordered = enveloped(
            &[],
            br#"{"Input":{},"trace":[1,2],"Service":"com.example#Orders","Operation":"com.example#GetOrder"}"#,
        );
        assert_eq!(reordered.operation(), Some("GetOrder"));
        // A member a server could read as a declared one, because it differs only in case, is
        // refused as a repeat would be.
        let lowercase = enveloped(&[], br#"{"operation":"GetOrder"}"#);
        assert!(lowercase.ambiguity().is_some());
        for body in [
            r#"{"Operation":"GetOrder","OPERATION":"CancelOrder"}"#,
            r#"{"Operation":"GetOrder","ſervice":"com.example#Orders"}"#,
            r#"{"Operation":"GetOrder","operatioN":"x"}"#,
            r#"{"Operation":"GetOrder","\u017Fervice":"x"}"#,
            r#"{"Operation":"GetOrder","INPUT":{}}"#,
        ] {
            let view = enveloped(&[], body.as_bytes());
            assert!(view.ambiguity().is_some(), "{body}");
        }
        let unrelated = enveloped(&[], br#"{"Operation":"GetOrder","Inputs":{}}"#);
        assert!(unrelated.ambiguity().is_none());
    }

    /// The fold Box compares envelope members with is Go's simple fold, rune by rune.
    #[test]
    fn simple_case_folding_matches_go_equal_fold() {
        for (left, right) in [
            ("Operation", "OPERATION"),
            ("service", "\u{17F}ervice"),
            ("kind", "\u{212A}ind"),
            ("\u{212B}", "\u{e5}"),
            ("Σ", "σ"),
            ("ς", "σ"),
        ] {
            assert!(simple_fold_eq(left, right), "{left} {right}");
        }
        for (left, right) in [("ß", "SS"), ("Operation", "Operations"), ("a", "b")] {
            assert!(!simple_fold_eq(left, right), "{left} {right}");
        }
    }

    #[test]
    fn a_json_rpc_envelope_names_its_method() {
        let envelope = json_rpc_envelope();
        let view = view(
            "/rpc",
            "",
            &[],
            br#"{"jsonrpc":"2.0","id":7,"method":"tasks/cancel","params":{"id":"T-1"}}"#,
            Some(&envelope),
        );
        assert_eq!(view.protocol(), HttpProtocol::JsonEnvelope);
        assert_eq!(view.service(), None);
        assert_eq!(view.operation(), Some("tasks/cancel"));
        assert_eq!(view.body_state(), BodyState::Parsed);

        // JSON-RPC passes `params` by position too.
        let positional = self::view(
            "/rpc",
            "",
            &[],
            br#"{"jsonrpc":"2.0","id":8,"method":"tasks/cancel","params":["T-1"]}"#,
            Some(&envelope),
        );
        assert_eq!(positional.operation(), Some("tasks/cancel"));
        assert_eq!(positional.body_state(), BodyState::Parsed);
    }

    /// **An AWS signal beside an envelope that names no operation is refused**, so a server that
    /// reads the header can't run an operation the envelope never named.
    #[test]
    fn an_aws_signal_beside_an_envelope_that_names_no_operation_is_refused() {
        for body in [
            &br#"{"operation":"CancelOrder"}"#[..],
            br#"{"Operation":7}"#,
            br#"{"Service":"Orders"}"#,
        ] {
            let view = enveloped(&[("X-Amz-Target", "Orders.GetOrder")], body);
            assert!(
                view.ambiguity().is_some(),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(view.operation(), None, "the envelope names the operation");
        }
        // The envelope's service must agree with the signal's even when it names no operation.
        let services = view(
            "/",
            "Action=GetOrder",
            &[],
            br#"{"Operation":"GetOrder","Service":"com.example#Carts"}"#,
            Some(&orders_envelope()),
        );
        assert!(services.ambiguity().is_none(), "Action names no service");
        let disagree = enveloped(
            &[("X-Amz-Target", "Orders.GetOrder")],
            br#"{"Operation":"GetOrder","Service":"com.example#Carts"}"#,
        );
        assert!(disagree.ambiguity().is_some());
    }

    #[test]
    fn an_envelope_member_of_the_wrong_kind_leaves_the_body_malformed() {
        for (body, operation) in [
            (&br#"{"Service":"Orders","Input":{}}"#[..], None),
            (br#"{"Operation":7}"#, None),
            (br#"{"Operation":""}"#, None),
            (br#"{"Operation":"a\u0000b"}"#, None),
            (br#"{"Operation":{"name":"CancelOrder"}}"#, None),
            (
                br#"{"Operation":"CancelOrder","Service":7}"#,
                Some("CancelOrder"),
            ),
            (
                br#"{"Operation":"CancelOrder","Input":"x"}"#,
                Some("CancelOrder"),
            ),
            (
                br#"{"Operation":"CancelOrder","Input":7}"#,
                Some("CancelOrder"),
            ),
            (br#"{"Operation":"CancelOrder","#, None),
        ] {
            let view = enveloped(&[], body);
            let shown = String::from_utf8_lossy(body);
            assert_eq!(view.protocol(), HttpProtocol::JsonEnvelope, "{shown}");
            assert_eq!(view.operation(), operation, "{shown}");
            assert_eq!(view.body_state(), BodyState::Malformed, "{shown}");
            assert!(view.ambiguity().is_none(), "{shown}");
        }
        let service = enveloped(&[], br#"{"Operation":"CancelOrder","Service":7}"#);
        assert_eq!(service.service(), None);

        // A name is kept up to its bound.
        let named = |length: usize| {
            enveloped(
                &[],
                format!(r#"{{"Operation":"{}"}}"#, "a".repeat(length)).as_bytes(),
            )
        };
        assert_eq!(named(MAX_NAME_BYTES).body_state(), BodyState::Parsed);
        assert_eq!(named(MAX_NAME_BYTES + 1).operation(), None);
        assert_eq!(named(MAX_NAME_BYTES + 1).body_state(), BodyState::Malformed);
    }

    #[test]
    fn an_envelope_that_repeats_a_member_is_refused() {
        for body in [
            &br#"{"Operation":"GetOrder","Operation":"CancelOrder"}"#[..],
            br#"{"Operation":"GetOrder","Service":"Orders","Service":"Other"}"#,
            br#"{"Operation":"GetOrder","Input":{},"Input":{}}"#,
            // An escape spells the key a server reads.
            br#"{"Operation":"GetOrder","\u004fperation":"CancelOrder"}"#,
        ] {
            let view = enveloped(&[], body);
            assert!(
                view.ambiguity().is_some(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        let escaped = enveloped(&[], br#"{"\u004fperation":"CancelOrder"}"#);
        assert_eq!(escaped.operation(), Some("CancelOrder"));
        // A member it does not name may repeat, and the body then does not read.
        let other = enveloped(&[], br#"{"Operation":"GetOrder","x":1,"x":2}"#);
        assert!(other.ambiguity().is_none());
        assert_eq!(other.operation(), Some("GetOrder"));
        assert_eq!(other.body_state(), BodyState::Malformed);
    }

    #[test]
    fn an_envelope_is_never_read_on_a_route_that_declares_none() {
        let body = br#"{"Operation":"CancelOrder","Service":"Orders","Input":{}}"#;
        let view = classify("/", "", &[("Content-Type", "application/json")], body);
        assert_eq!(view.protocol(), HttpProtocol::Unknown);
        assert_eq!(view.operation(), None);
        assert_eq!(view.service(), None);
        assert_eq!(view.body_state(), BodyState::Untyped);

        // Nor from a body that is not a JSON object, nor from one Box cannot decode; on an
        // envelope route either could name a call Box can't see, so it is refused, as a coded
        // form body is.
        for (pairs, body) in [
            (&[][..], &br#"["Operation"]"#[..]),
            (&[], b"Operation=CancelOrder"),
            (&[], b"  "),
            (&[], br#""CancelOrder""#),
            (
                &[("Content-Encoding", "gzip")],
                br#"{"Operation":"CancelOrder"}"#,
            ),
        ] {
            let view = enveloped(pairs, body);
            assert_eq!(view.protocol(), HttpProtocol::Unknown);
            assert_eq!(view.operation(), None);
            assert!(
                view.ambiguity()
                    .is_some_and(|reason| reason.contains("envelope route")),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
        let encoded = enveloped(
            &[("Content-Encoding", "gzip")],
            br#"{"Operation":"CancelOrder"}"#,
        );
        assert_eq!(encoded.body_state(), BodyState::Encoded);
        assert_eq!(
            enveloped(&[], b"").ambiguity(),
            None,
            "an empty body names nothing"
        );
        // Off an envelope route the same bodies are read as before.
        let off = classify("/", "", &[("Content-Encoding", "gzip")], b"{}");
        assert_eq!(off.ambiguity(), None);
    }

    #[test]
    fn an_envelope_whose_aws_signal_disagrees_is_refused_and_one_that_agrees_stands() {
        let body =
            br#"{"Operation":"com.example#CancelOrder","Service":"com.example#Orders","Input":{}}"#;
        for target in [
            "Orders.GetOrder",
            "com.example.Other.CancelOrder",
            "Other.CancelOrder",
        ] {
            let view = enveloped(&[("X-Amz-Target", target)], body);
            assert!(view.ambiguity().is_some(), "{target}");
        }
        let query = view("/", "Action=GetOrder", &[], body, Some(&orders_envelope()));
        assert!(query.ambiguity().is_some(), "an Action that disagrees");

        for target in ["Orders.CancelOrder", "com.example.Orders.CancelOrder"] {
            let agreed = enveloped(&[("X-Amz-Target", target)], body);
            assert!(agreed.ambiguity().is_none(), "{target}");
            assert_eq!(agreed.protocol(), HttpProtocol::JsonEnvelope);
            assert_eq!(agreed.service(), Some("Orders"));
            assert_eq!(agreed.operation(), Some("CancelOrder"));
        }
    }

    #[test]
    fn a_large_or_marked_envelope_still_names_its_operation() {
        let padded = |pad: usize| {
            format!(
                r#"{{"Operation":"CancelOrder","Input":{{"pad":"{}"}}}}"#,
                "a".repeat(pad)
            )
        };
        let large = enveloped(&[], padded(MAX_TYPED_BODY_BYTES).as_bytes());
        assert_eq!(large.operation(), Some("CancelOrder"));
        assert_eq!(large.body_state(), BodyState::TooLarge);
        assert!(large.ambiguity().is_none());
        // Past the bound Box reads a name from, the body could name any call, so it is refused.
        let unread = enveloped(&[], padded(MAX_NAMED_BODY_BYTES).as_bytes());
        assert_eq!(unread.operation(), None);
        assert!(unread.ambiguity().is_some());

        let marked = enveloped(&[], b"\xEF\xBB\xBF {\"Operation\":\"CancelOrder\"}");
        assert_eq!(marked.operation(), Some("CancelOrder"));
        assert_eq!(marked.body_state(), BodyState::Parsed);
    }

    #[test]
    fn smithy_rpc_cbor_names_its_service_and_operation_in_the_path() {
        // {"orderId": "ORD-1"}
        let mut body = vec![0xa1, 0x67];
        body.extend(b"orderId");
        body.push(0x65);
        body.extend(b"ORD-1");
        let view = classify(
            "/prefix/service/Orders/operation/GetOrder",
            "",
            &[
                ("Smithy-Protocol", SMITHY_CBOR_PROTOCOL),
                ("Content-Type", "application/cbor"),
            ],
            &body,
        );
        assert_eq!(view.protocol(), HttpProtocol::SmithyRpcCbor);
        assert_eq!(view.service(), Some("Orders"));
        assert_eq!(view.operation(), Some("GetOrder"));
        assert_eq!(view.body_state(), BodyState::Parsed);

        let garbled = classify(
            "/service/Orders/operation/GetOrder",
            "",
            &[("Smithy-Protocol", SMITHY_CBOR_PROTOCOL)],
            &[0xa1, 0x61],
        );
        assert_eq!(garbled.body_state(), BodyState::Malformed);
        // Only the CBOR protocol with a path that names the operation is a signal.
        for (path, protocol) in [
            ("/", SMITHY_CBOR_PROTOCOL),
            ("/service/Orders/operation/GetOrder", "json"),
        ] {
            let view = classify(path, "", &[("Smithy-Protocol", protocol)], b"");
            assert_eq!(view.protocol(), HttpProtocol::Unknown, "{path} {protocol}");
            assert!(view.ambiguity().is_none(), "{path} {protocol}");
        }
    }

    #[test]
    fn two_aws_signals_that_disagree_are_refused_and_two_that_agree_stand() {
        /// A path, its query, its headers, and its body.
        type Case<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str)>, &'a [u8]);
        let refused: [Case<'_>; 4] = [
            (
                "/service/Orders/operation/CancelOrder",
                "",
                vec![
                    ("X-Amz-Target", "Orders.GetOrder"),
                    ("Smithy-Protocol", SMITHY_CBOR_PROTOCOL),
                ],
                b"",
            ),
            (
                "/",
                "",
                vec![
                    ("X-Amz-Target", "Orders.GetOrder"),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                b"Action=CancelOrder",
            ),
            (
                "/",
                "Action=CancelOrder",
                vec![("X-Amz-Target", "Orders.GetOrder")],
                b"",
            ),
            (
                "/service/Other/operation/GetOrder",
                "",
                vec![
                    ("X-Amz-Target", "Orders.GetOrder"),
                    ("Smithy-Protocol", SMITHY_CBOR_PROTOCOL),
                ],
                b"",
            ),
        ];
        for (path, query, pairs, body) in refused {
            let view = classify(path, query, &pairs, body);
            assert!(view.ambiguity().is_some(), "{path}?{query} {pairs:?}");
        }
        let agreed = classify(
            "/",
            "Action=GetOrder",
            &[("X-Amz-Target", "Orders.GetOrder")],
            b"{}",
        );
        assert!(agreed.ambiguity().is_none());
        assert_eq!(agreed.protocol(), HttpProtocol::AwsJson);
        assert_eq!(agreed.operation(), Some("GetOrder"));
    }

    #[test]
    fn aws_query_names_its_operation_in_action() {
        let view = classify(
            "/",
            "",
            &[(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )],
            b"Action=DeleteQueue&Version=2012-11-05&QueueUrl=q",
        );
        assert_eq!(view.protocol(), HttpProtocol::AwsQuery);
        assert_eq!(view.service(), None);
        assert_eq!(view.operation(), Some("DeleteQueue"));
        assert_eq!(view.body_state(), BodyState::Untyped);

        let query = classify("/", "Action=DescribeThings&Version=1", &[], b"");
        assert_eq!(query.protocol(), HttpProtocol::AwsQuery);
        assert_eq!(query.operation(), Some("DescribeThings"));
        assert_eq!(query.body_state(), BodyState::Empty);

        let two = classify(
            "/",
            "Action=GetOrder",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"Action=CancelOrder",
        );
        assert!(two.ambiguity().is_some());

        // A form body is read only when it says it is one. Two different `Action` values name two
        // calls, and are refused.
        let unmarked = classify("/", "", &[], b"Action=CancelOrder");
        assert_eq!(unmarked.protocol(), HttpProtocol::Unknown);
        for query in [
            "Action=DeleteQueue%20&Action=ListQueues",
            "Action=DeleteQueue&Action=%ZZ",
        ] {
            let refused = classify("/", query, &[], b"");
            assert!(refused.ambiguity().is_some(), "{query}");
        }
        assert!(
            classify("/search", "q=Action", &[], b"")
                .ambiguity()
                .is_none()
        );

        // A server may read any `Content-Type` it is sent, so a form one later in the head counts.
        let second = classify(
            "/",
            "Action=ListQueues",
            &[
                ("Content-Type", "application/json"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"Action=DeleteQueue",
        );
        assert!(second.ambiguity().is_some(), "{second:?}");
    }

    /// **Only two calls are refused.** A request Box can't name a call for, or that names one
    /// call twice, goes to policy as it did before.
    #[test]
    fn a_request_that_names_no_call_or_one_call_twice_is_not_refused() {
        let form = ("Content-Type", "application/x-www-form-urlencoded");
        let gzip = ("Content-Encoding", "gzip");
        // An SDK that compresses a Query request sends a gzip form body; its `Action` is unread.
        for query in ["", "Action=ListQueues"] {
            let encoded = classify("/", query, &[form, gzip], b"\x1f\x8b\x08\x00");
            assert!(encoded.ambiguity().is_none(), "{query}: {encoded:?}");
            assert_eq!(encoded.protocol(), HttpProtocol::Unknown, "{query}");
            assert_eq!(encoded.operation(), None, "{query}");
            assert_eq!(encoded.body_state(), BodyState::Encoded, "{query}");
        }
        // A form body that streamed unread names no `Action` either.
        let headers = headers(&[form]);
        let streamed = ProtocolView::classify(
            RequestParts {
                path: "/",
                query: "Action=ListQueues",
                headers: &headers,
                body: b"",
                unread_body: true,
            },
            None,
        );
        assert!(streamed.ambiguity().is_none());
        assert_eq!(streamed.operation(), None);
        assert_eq!(streamed.body_state(), BodyState::TooLarge);
        // One `Action` repeated names one call; an `Action` that is no name names none.
        let twice = classify("/", "Action=ListQueues&Action=ListQueues", &[], b"");
        assert!(twice.ambiguity().is_none());
        assert_eq!(twice.operation(), Some("ListQueues"));
        for query in [
            "Action=DeleteQueue%20",
            "Action=view-page",
            "action=DeleteQueue",
        ] {
            let unnamed = classify("/", query, &[], b"");
            assert!(unnamed.ambiguity().is_none(), "{query}");
            assert_eq!(unnamed.protocol(), HttpProtocol::Unknown, "{query}");
        }
    }

    /// **`Action` is decoded as the gateway decodes a query key**, so a bad escape is kept and
    /// a sign is no hex digit.
    #[test]
    fn an_action_is_decoded_as_a_query_key_is() {
        let spelled = classify("/", "Act%69on=%44elete%51ueue", &[], b"");
        assert_eq!(spelled.operation(), Some("DeleteQueue"));
        let signed = classify("/", "Action=Get%+AOrder", &[], b"");
        assert_eq!(signed.operation(), None, "`%+A` is no escape: {signed:?}");
        assert!(signed.ambiguity().is_none());
    }

    /// **A body is read only up to a bound**: past 1 MiB no `Action` is read from it, and past
    /// 64 KiB its format is not checked.
    #[test]
    fn a_body_is_read_only_up_to_its_bound() {
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        let mut long = b"Action=DeleteQueue&Pad=".to_vec();
        long.resize(MAX_NAMED_BODY_BYTES + 1, b'a');
        let past = classify("/", "", &form, &long);
        assert_eq!(past.operation(), None);
        assert_eq!(past.body_state(), BodyState::TooLarge);
        long.truncate(MAX_NAMED_BODY_BYTES);
        assert_eq!(
            classify("/", "", &form, &long).operation(),
            Some("DeleteQueue")
        );
        // Past the typed bound even a body that would not read is only too large.
        let target = [("X-Amz-Target", "Orders.GetOrder")];
        let mut json = b"{\"a\":\"".to_vec();
        json.resize(MAX_TYPED_BODY_BYTES + 1, b'a');
        let typed = classify("/", "", &target, &json);
        assert_eq!(typed.body_state(), BodyState::TooLarge);
        assert_eq!(typed.operation(), Some("GetOrder"));
    }

    /// **An envelope names a call only with a name**: free text never reaches a view, so it
    /// never reaches a record.
    #[test]
    fn an_envelope_names_only_identifiers_and_shape_ids() {
        let body = br#"{"Operation":"BODYVALUE-SECRETISH-4242 any text","Service":"customer-ssn 123-45-6789"}"#;
        let free = enveloped(&[], body);
        assert_eq!(free.operation(), None);
        assert_eq!(free.service(), None);
        assert_eq!(free.body_state(), BodyState::Malformed);
        for operation in [
            "com.ex-ample#CancelOrder",
            "#CancelOrder",
            "com.example#Cancel.Order",
            "a#b#c",
            "tasks//cancel",
            "Cancel Order",
        ] {
            let body = format!(r#"{{"Operation":"{operation}"}}"#);
            let view = enveloped(&[], body.as_bytes());
            assert_eq!(view.operation(), None, "{operation}");
            assert_eq!(view.body_state(), BodyState::Malformed, "{operation}");
        }
        for (operation, named) in [
            ("com.example#CancelOrder", "CancelOrder"),
            ("tasks/cancel", "tasks/cancel"),
            ("rpc.discover", "rpc.discover"),
        ] {
            let body = format!(r#"{{"Operation":"{operation}"}}"#);
            assert_eq!(
                enveloped(&[], body.as_bytes()).operation(),
                Some(named),
                "{operation}"
            );
        }
    }

    /// **One service has one spelling**, whichever signal names it.
    #[test]
    fn a_service_is_named_by_its_shape_name() {
        for service in ["Orders", "com.example.Orders", "com.example#Orders"] {
            let body = format!(r#"{{"Operation":"CancelOrder","Service":"{service}"}}"#);
            assert_eq!(
                enveloped(&[], body.as_bytes()).service(),
                Some("Orders"),
                "{service}"
            );
            let target = format!("{service}.CancelOrder");
            if !service.contains('#') {
                let view = classify("/", "", &[("X-Amz-Target", target.as_str())], b"{}");
                assert_eq!(view.service(), Some("Orders"), "{target}");
            }
        }
        let cbor = classify(
            "/service/com.example.Orders/operation/CancelOrder",
            "",
            &[("Smithy-Protocol", SMITHY_CBOR_PROTOCOL)],
            b"",
        );
        assert_eq!(cbor.service(), Some("Orders"));
        // A spelling that is no name names no service.
        for target in ["Ord-ers.CancelOrder", "9Orders.CancelOrder"] {
            let view = classify("/", "", &[("X-Amz-Target", target)], b"{}");
            assert_eq!(view.protocol(), HttpProtocol::Unknown, "{target}");
        }
    }

    #[test]
    fn every_body_state_is_reached() {
        let target = [("X-Amz-Target", "Orders.GetOrder")];
        let state =
            |pairs: &[(&str, &str)], body: &[u8]| classify("/", "", pairs, body).body_state();
        assert_eq!(state(&target, br#"{"orderId":"a"}"#), BodyState::Parsed);
        assert_eq!(state(&target, b""), BodyState::Empty);
        let large = format!(r#"{{"orderId":"{}"}}"#, "a".repeat(MAX_TYPED_BODY_BYTES));
        assert_eq!(state(&target, large.as_bytes()), BodyState::TooLarge);
        let nested =
            |levels: usize| format!(r#"{{"a":{}1{}}}"#, "[".repeat(levels), "]".repeat(levels));
        assert_eq!(
            state(&target, nested(MAX_BODY_DEPTH - 1).as_bytes()),
            BodyState::Parsed
        );
        assert_eq!(
            state(&target, nested(MAX_BODY_DEPTH + 1).as_bytes()),
            BodyState::Malformed,
            "deeper than the view follows"
        );
        for encoding in ["gzip", "deflate", "br", "identity, gzip"] {
            let pairs = [target[0], ("Content-Encoding", encoding)];
            assert_eq!(
                state(&pairs, br#"{"orderId":"a"}"#),
                BodyState::Encoded,
                "{encoding}"
            );
        }
        let amz = [target[0], ("Content-Encoding", "amz-1.0")];
        assert_eq!(
            state(&amz, br#"{"orderId":"a"}"#),
            BodyState::Parsed,
            "amz-1.0 is identity"
        );
        assert_eq!(state(&target, b"{not json"), BodyState::Malformed);
        assert_eq!(state(&target, b"[1]"), BodyState::Malformed);
        assert_eq!(
            state(&target, br#"{"a":1,"a":2}"#),
            BodyState::Malformed,
            "a repeated key"
        );
        assert_eq!(state(&[], b"hello"), BodyState::Untyped);
    }

    #[test]
    fn a_repeated_protocol_header_is_refused_only_when_its_values_differ() {
        let differ = classify(
            "/",
            "",
            &[
                ("X-Amz-Target", "Orders.GetOrder"),
                ("X-Amz-Target", "Orders.CancelOrder"),
            ],
            b"{}",
        );
        assert!(differ.ambiguity().is_some());
        let same = classify(
            "/",
            "",
            &[
                ("X-Amz-Target", "Orders.GetOrder"),
                ("x-amz-target", "Orders.GetOrder"),
            ],
            b"{}",
        );
        assert!(
            same.ambiguity().is_none(),
            "one value repeated reads one way"
        );
    }

    #[test]
    fn an_ordinary_request_names_nothing() {
        let view = classify(
            "/chat",
            "stream=true",
            &[("Content-Type", "application/json")],
            br#"{"model":"m","messages":[]}"#,
        );
        assert_eq!(view.protocol(), HttpProtocol::Unknown);
        assert_eq!(view.service(), None);
        assert_eq!(view.operation(), None);
        assert_eq!(view.body_state(), BodyState::Untyped);
        assert_eq!(view.body_digest(), None, "only the gateway digests a body");
        assert!(view.ambiguity().is_none());
    }
}
