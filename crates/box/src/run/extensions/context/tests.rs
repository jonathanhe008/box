use std::sync::Mutex;

use egress_gateway::{ContextCapability as _, ContextEdits, Target};
use ingress::Withheld as _;

use super::*;

/// The value the tests set, which no record or answer may hold.
const VALUE: &str = "txn-value-4f1e9a";

/// The route every test declares, unless it names its own.
const ROUTE: &str = "orders.acme.example";

/// A door over `invocations`, and the records it writes.
fn door(invocations: &Arc<ingress::Invocations>) -> (ContextDoor, Arc<Mutex<Vec<ControlRecord>>>) {
    let records = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&records);
    let controls: ControlSink = Arc::new(move |record| kept.lock().unwrap().push(record));
    let door = ContextDoor::new(KeyedDigest::new(), controls);
    door.read_invocations(Arc::clone(invocations));
    (door, records)
}

/// The parameters of a `context/set` of `header` on [`ROUTE`], with `extra` fields; a `null`
/// `value` declares.
fn item(id: &str, header: &str, value: Option<&str>, extra: Value) -> Value {
    let mut item = json!({
        "id": id,
        "header": header,
        "scope": {"routes": [ROUTE]},
    });
    if let Some(value) = value {
        item["value"] = json!(value);
    }
    if let (Some(item), Value::Object(extra)) = (item.as_object_mut(), extra) {
        item.extend(extra);
    }
    json!({ "item": item })
}

/// Declare `header` on `routes`, required or not.
fn declare(door: &ContextDoor, peer: &Peer, header: &str, routes: &[&str], required: bool) {
    door.set(
        peer,
        json!({"item": {"id": format!("declare-{header}"), "header": header,
                        "scope": {"routes": routes}, "required": required}}),
    )
    .expect("declared");
}

/// The edits of a request to `host` on port 443 and `path`.
fn edits(door: &ContextDoor, host: &str, path: &str) -> Result<ContextEdits, String> {
    let mut target = Target::new(host, 443);
    target.path = path.to_string();
    door.on_request(&target, None)
}

/// Each edit as `strip <name>` or `set <name>=<value>`.
fn spelled(edits: &ContextEdits) -> Vec<String> {
    edits
        .strips
        .iter()
        .map(|name| format!("strip {name}"))
        .chain(
            edits
                .sets
                .iter()
                .map(|(name, value)| format!("set {name}={}", value.as_str())),
        )
        .collect()
}

/// The edits of a request to [`ROUTE`], spelled.
fn on_route(door: &ContextDoor) -> Vec<String> {
    spelled(&edits(door, ROUTE, "/").expect("edited"))
}

/// **A declared header is stripped from every request on its routes before any item exists**, so
/// the workload's own copy never reaches the route; a host the routes don't match is not edited.
#[test]
fn a_declared_header_is_stripped_before_any_item_exists() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "Txn-Token", &[ROUTE], false);
    door.seal();
    assert_eq!(on_route(&door), ["strip txn-token"]);
    assert!(
        edits(&door, "paste.example", "/")
            .expect("edited")
            .strips
            .is_empty()
    );
    let records = format!("{:?}", records.lock().unwrap());
    assert!(
        records.contains("declared header txn-token; routes orders.acme.example; optional"),
        "{records}"
    );
}

/// **An item replaces the workload's copy, and its record carries a keyed digest, never the value
/// or its plain SHA-256**; a second set with the same id replaces the first, and the allow decision
/// gets a note naming the item.
#[test]
fn an_item_replaces_the_workloads_copy_and_records_a_keyed_digest() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    door.seal();
    assert_eq!(
        door.set(&peer, item("fwd", "Txn-Token", Some(VALUE), json!({})))
            .expect("set"),
        json!({})
    );
    let edited = edits(&door, ROUTE, "/v1").expect("edited");
    assert_eq!(
        spelled(&edited),
        ["strip txn-token", &format!("set txn-token={VALUE}")]
    );
    assert_eq!(
        edited.note.as_deref(),
        Some("context: txn-token from item fwd of acme")
    );
    assert_eq!(
        edited
            .routes
            .iter()
            .map(DestinationPattern::as_written)
            .collect::<Vec<_>>(),
        [ROUTE]
    );
    door.set(&peer, item("fwd", "txn-token", Some("second"), json!({})))
        .expect("replaced");
    assert_eq!(on_route(&door), ["strip txn-token", "set txn-token=second"]);
    door.clear(&peer, json!({"id": "fwd"})).expect("cleared");
    assert_eq!(
        on_route(&door),
        ["strip txn-token"],
        "the declaration outlives it"
    );
    let records = format!("{:?}", records.lock().unwrap());
    assert!(!records.contains(VALUE), "{records}");
    assert!(
        !records.contains(&crate::run::telemetry::sha256(VALUE)),
        "{records}"
    );
    assert!(records.contains(&door.digests.of(VALUE)), "{records}");
    assert!(door.digests.of(VALUE).starts_with("hmac-sha256:"));
    assert_ne!(
        KeyedDigest::new().of(VALUE),
        door.digests.of(VALUE),
        "another run's digest of the same value differs"
    );
}

/// **A value goes only on a declared route, and a header is declared only before the extensions
/// finish starting**, so no item can name a route whose workload copies were not stripped from the
/// first request.
#[test]
fn an_undeclared_route_and_a_late_declaration_are_refused() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    let refusal = door
        .set(
            &peer,
            item(
                "a",
                "txn-token",
                Some(VALUE),
                json!({"scope": {"routes": ["paste.example"]}}),
            ),
        )
        .expect_err("undeclared route");
    assert!(
        refusal
            .message
            .contains("not declared on the route `paste.example`"),
        "{}",
        refusal.message
    );
    let refusal = door
        .set(&peer, item("a", "x-other", Some(VALUE), json!({})))
        .expect_err("undeclared header");
    assert!(
        refusal.message.contains("not declared"),
        "{}",
        refusal.message
    );
    door.seal();
    let refusal = door
        .set(&peer, item("late", "x-late", None, json!({})))
        .expect_err("declared late");
    assert!(
        refusal.message.contains("before `initialized`"),
        "{}",
        refusal.message
    );
    assert!(edits(&door, ROUTE, "/").unwrap().strips == ["txn-token"]);
}

/// **A route is a destination pattern, matched on host, port, and path**: a route with a port or a
/// path covers only those requests, and the request's port and path decide.
#[test]
fn a_route_matches_the_port_and_path_of_the_request() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(
        &door,
        &peer,
        "txn-token",
        &["orders.acme.example/v1/"],
        false,
    );
    door.seal();
    assert_eq!(
        spelled(&edits(&door, ROUTE, "/v1/orders").unwrap()),
        ["strip txn-token"]
    );
    assert!(edits(&door, ROUTE, "/v2/orders").unwrap().strips.is_empty());
    let mut other_port = Target::new(ROUTE, 8443);
    other_port.path = "/v1/orders".to_string();
    assert!(
        door.on_request(&other_port, None)
            .unwrap()
            .strips
            .is_empty()
    );
}

/// **A value is refused on a request a route re-routes to a backend**, which the context route does
/// not name; a strip alone still applies.
#[test]
fn a_value_is_refused_on_a_rerouted_request() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    door.seal();
    let target = Target::new(ROUTE, 443);
    let backend = Target::new("gw.example", 443);
    assert_eq!(
        door.on_request(&target, Some(&backend)).unwrap().strips,
        ["txn-token"]
    );
    door.set(&peer, item("fwd", "txn-token", Some(VALUE), json!({})))
        .expect("set");
    let refusal = door
        .on_request(&target, Some(&backend))
        .expect_err("re-routed");
    assert!(
        refusal.contains("re-routed to the backend gw.example"),
        "{refusal}"
    );
    assert!(!refusal.contains(VALUE));
}

/// **A required header is refused without a live item, from the first request, and stays so after
/// its item is cleared or expires.**
#[test]
fn a_required_header_is_refused_without_a_live_item() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], true);
    door.seal();
    let refused = |door: &ContextDoor| edits(door, ROUTE, "/").expect_err("required");
    assert_eq!(
        refused(&door),
        "context_required: the header `txn-token` is required on orders.acme.example, and no \
         live box-wide item is set"
    );
    door.set(&peer, item("need", "txn-token", Some(VALUE), json!({})))
        .expect("set");
    assert_eq!(
        on_route(&door),
        ["strip txn-token", &format!("set txn-token={VALUE}")]
    );
    door.clear(&peer, json!({"id": "need"})).expect("cleared");
    refused(&door);
    door.set(
        &peer,
        item(
            "need",
            "txn-token",
            Some(VALUE),
            json!({"expires_at": "2001-01-01T00:00:00Z"}),
        ),
    )
    .expect("set, already expired");
    refused(&door);
    let records = format!("{:?}", records.lock().unwrap());
    assert!(records.contains("cleared by acme"), "{records}");
}

/// **The one open invocation's item wins over the box-wide item; while several are open, a required
/// header with an item of its own invocation is refused, and any other gets the box-wide item.**
#[test]
fn the_open_invocations_item_wins_and_several_open_refuse_a_required_header() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    declare(&door, &peer, "x-session", &[ROUTE], true);
    door.seal();
    let first = invocations.open_for_tests();
    door.set(
        &peer,
        item("wide", "txn-token", Some("box-wide"), json!({})),
    )
    .expect("set");
    door.set(&peer, item("s", "x-session", Some("s"), json!({})))
        .expect("set");
    let mine = json!({"scope": {"routes": [ROUTE], "invocation": first}});
    door.set(&peer, item("mine", "txn-token", Some("first-only"), mine))
        .expect("set");
    assert_eq!(
        on_route(&door),
        [
            "strip txn-token",
            "strip x-session",
            "set txn-token=first-only",
            "set x-session=s"
        ]
    );
    let second = invocations.open_for_tests();
    assert_eq!(
        on_route(&door),
        [
            "strip txn-token",
            "strip x-session",
            "set txn-token=box-wide",
            "set x-session=s"
        ],
        "an optional header, and a required one no open invocation has its own item for, get the \
         box-wide item"
    );
    let own = json!({"scope": {"routes": [ROUTE], "invocation": first}});
    door.set(&peer, item("s-first", "x-session", Some("s-first"), own))
        .expect("set");
    let refusal = edits(&door, ROUTE, "/").expect_err("ambiguous");
    assert!(
        refusal.starts_with("context_required:") && refusal.contains("several inbound requests"),
        "{refusal}"
    );
    invocations.close_for_tests(&second);
    assert_eq!(
        on_route(&door),
        [
            "strip txn-token",
            "strip x-session",
            "set txn-token=first-only",
            "set x-session=s-first"
        ]
    );
}

/// **An invocation's items go when it closes**, so no closed caller's value stays held, and the next
/// invocation gets the box-wide item.
#[test]
fn a_closed_invocations_items_are_dropped() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    door.seal();
    let first = invocations.open_for_tests();
    door.withheld(&first, &[("txn-token".to_string(), VALUE.to_string())]);
    let scope = json!({"scope": {"routes": [ROUTE], "invocation": first}});
    door.set(&peer, item("a", "txn-token", Some(VALUE), scope))
        .expect("set");
    assert_eq!(door.snapshot().items.len(), 1);
    invocations.close_for_tests(&first);
    door.closed(&first);
    assert!(
        door.snapshot().items.is_empty(),
        "the item went with its invocation"
    );
    assert!(door.withheld.lock().unwrap().is_empty());
    let _second = invocations.open_for_tests();
    assert_eq!(on_route(&door), ["strip txn-token"]);
}

/// **A `derived` provenance must name a header the box withheld from the item's invocation**, and
/// its record says the extension stated it.
#[test]
fn a_derived_provenance_names_a_header_withheld_from_its_invocation() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    door.seal();
    let first = invocations.open_for_tests();
    door.withheld(&first, &[("txn-token".to_string(), VALUE.to_string())]);
    let derived = |from: &str, invocation: Option<&str>| {
        json!({"scope": {"routes": [ROUTE], "invocation": invocation},
               "provenance": {"kind": "derived", "from": from}})
    };
    door.set(
        &peer,
        item(
            "ok",
            "txn-token",
            Some(VALUE),
            derived("inbound:Txn-Token", Some(&first)),
        ),
    )
    .expect("derived from a withheld header");
    for (extra, reason) in [
        (derived("inbound:x-other", Some(&first)), "did not withhold"),
        (
            derived("inbound:txn-token", Some("inv-other")),
            "did not withhold",
        ),
        (
            derived("inbound:txn-token", None),
            "needs `scope.invocation`",
        ),
        (derived("txn-token", Some(&first)), "is not `inbound:`"),
        (
            json!({"provenance": {"kind": "derived", "from": "inbound:txn-token",
                                  "digest": "sha256:00"}}),
            "not one context item",
        ),
        (
            json!({"provenance": {"kind": "attested", "issuer": "i"}}),
            "not one context item",
        ),
    ] {
        let refusal = door
            .set(&peer, item("bad", "txn-token", Some(VALUE), extra))
            .expect_err(reason);
        assert!(
            refusal.message.contains(reason),
            "{reason}: {}",
            refusal.message
        );
    }
    let records = format!("{:?}", records.lock().unwrap());
    assert!(
        records.contains("derived from inbound:Txn-Token, stated by acme"),
        "{records}"
    );
}

/// **Box refuses an item that names a reserved header or one a credential places, an unusable or
/// over-long value, a route that is unparseable or matches every host, a bad invocation or expiry,
/// and a declaration with item-only fields**, with `-33005`, and records each without the value.
#[test]
fn an_item_box_cannot_set_is_refused_and_recorded_without_its_value() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    door.reserve(["X-Api-Key".to_string()]);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    let long = "v".repeat(MAXIMUM_VALUE_BYTES + 1);
    let controlled = format!("{VALUE}\r\nx-injected: 1");
    let routes = |routes: &[&str]| json!({"scope": {"routes": routes}});
    let value = Some(VALUE);
    for (params, reason) in [
        (
            item("a", "Authorization", value, json!({})),
            "carries a credential",
        ),
        (
            item("a", "x-amz-date", value, json!({})),
            "AWS request signing",
        ),
        (item("a", "host", value, json!({})), "names the destination"),
        (
            item("a", "transfer-encoding", value, json!({})),
            "message framing",
        ),
        (
            item("a", "x-api-key", value, json!({})),
            "placed by a configured credential",
        ),
        (
            item("a", "bad header", value, json!({})),
            "not an HTTP header",
        ),
        (
            item("a", "txn-token", Some(&controlled), json!({})),
            "control character",
        ),
        (
            item("a", "txn-token", Some("a\u{7f}b"), json!({})),
            "control character",
        ),
        (item("a", "txn-token", Some(""), json!({})), "is empty"),
        (
            item("a", "txn-token", Some("   "), json!({})),
            "only whitespace",
        ),
        (
            item("a", "txn-token", Some(&long), json!({})),
            "longer than 8192",
        ),
        (item("a", "txn-token", None, routes(&[])), "1 to 16"),
        (
            item("a", "txn-token", None, routes(&["*"])),
            "matches every host",
        ),
        (
            item("a", "txn-token", None, routes(&["*.*"])),
            "invalid wildcard",
        ),
        (
            item("a", "txn-token", None, routes(&["*.*.*"])),
            "invalid wildcard",
        ),
        (
            item("a", "txn-token", None, routes(&["host.*.internal"])),
            "misplaced wildcard",
        ),
        (
            item(
                "a",
                "txn-token",
                None,
                json!({"scope": {"routes": (0..17).map(|n| format!("h{n}.acme.example")).collect::<Vec<_>>()}}),
            ),
            "1 to 16",
        ),
        (
            item(
                "a",
                "txn-token",
                value,
                json!({"scope": {"routes": [ROUTE], "invocation": "inv 0"}}),
            ),
            "scope.invocation",
        ),
        (
            item(
                "a",
                "txn-token",
                value,
                json!({"expires_at": "2026-12-18T09:30:00+01:00"}),
            ),
            "RFC 3339",
        ),
        (
            item("a", "txn-token", value, json!({"required": true})),
            "when the header is declared",
        ),
        (
            item(
                "a",
                "txn-token",
                None,
                json!({"expires_at": "2026-12-18T09:30:00Z"}),
            ),
            "a declaration names only",
        ),
        (
            json!({"item": {"id": "a", "value": VALUE}}),
            "not one context item",
        ),
    ] {
        let refusal = door.set(&peer, params).expect_err(reason);
        assert_eq!(refusal.code, CONTEXT_REFUSED, "{reason}");
        assert!(
            refusal.message.contains(reason),
            "{reason}: {}",
            refusal.message
        );
        assert!(!refusal.message.contains(VALUE), "{}", refusal.message);
    }
    door.seal();
    assert!(edits(&door, ROUTE, "/").unwrap().sets.is_empty());
    let records = format!("{:?}", records.lock().unwrap());
    assert!(!records.contains(VALUE), "{records}");
    assert!(records.contains("set by acme"), "{records}");
}

/// **The box holds at most 1024 live items and 64 declarations**, and a value holds no tab, as a
/// credential holds none.
#[test]
fn the_box_bounds_its_items_and_declarations() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (peer, _reader) = Peer::for_tests("acme");
    declare(&door, &peer, "txn-token", &[ROUTE], false);
    door.set(&peer, item("tab", "txn-token", Some("a\tb"), json!({})))
        .expect_err("a tab is refused, as in a credential");
    for index in 0..MAXIMUM_ITEMS {
        door.set(
            &peer,
            item(&format!("i{index}"), "txn-token", Some("v"), json!({})),
        )
        .expect("set");
    }
    let refusal = door
        .set(&peer, item("over", "txn-token", Some("v"), json!({})))
        .expect_err("full");
    assert!(
        refusal.message.contains("1024 live items"),
        "{}",
        refusal.message
    );

    let (door, _records) = self::door(&invocations);
    for index in 0..MAXIMUM_DECLARATIONS {
        declare(&door, &peer, &format!("x-h{index}"), &[ROUTE], false);
    }
    let refusal = door
        .set(&peer, item("over", "x-over", None, json!({})))
        .expect_err("full");
    assert!(
        refusal.message.contains("64 declarations"),
        "{}",
        refusal.message
    );
}

/// **Only the extension that set an item clears it.**
#[test]
fn only_the_owner_clears_an_item() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, _records) = door(&invocations);
    let (owner, _owner_reader) = Peer::for_tests("acme");
    let (other, _other_reader) = Peer::for_tests("other");
    declare(&door, &owner, "txn-token", &[ROUTE], false);
    door.set(&owner, item("fwd", "txn-token", Some(VALUE), json!({})))
        .expect("set");
    let refusal = door
        .clear(&other, json!({"id": "fwd"}))
        .expect_err("not its item");
    assert_eq!(refusal.code, CONTEXT_REFUSED);
    assert_eq!(
        on_route(&door),
        ["strip txn-token", &format!("set txn-token={VALUE}")]
    );
}

/// **A withheld header's record names it and its value's keyed digest, never the value**, and says
/// when no extension took it.
#[test]
fn a_withheld_record_names_the_header_and_its_keyed_digest() {
    let invocations = Arc::new(ingress::Invocations::new());
    let (door, records) = door(&invocations);
    door.withheld("inv-1", &[("txn-token".to_string(), VALUE.to_string())]);
    let records = records.lock().unwrap();
    let [record] = records.as_slice() else {
        panic!("one record: {records:?}");
    };
    let record = format!("{record:?}");
    assert!(record.contains("ContextWithheld"), "{record}");
    assert!(record.contains("subject: Some(\"inv-1\")"), "{record}");
    assert!(record.contains(&door.digests.of(VALUE)), "{record}");
    assert!(
        !record.contains(&crate::run::telemetry::sha256(VALUE)),
        "{record}"
    );
    assert!(
        record.contains("withheld txn-token; no extension took them"),
        "{record}"
    );
    assert!(!record.contains(VALUE), "{record}");
}

/// **In a run with no extension, a withheld value goes nowhere, and only the first request that
/// withholds each name is recorded** through the run's collector.
#[tokio::test]
async fn a_run_with_no_extension_records_each_withheld_name_once() {
    let collector = Arc::new(
        telemetry::open(telemetry::TelemetryConfig::for_box("demo")).expect("a collector"),
    );
    let kept = Arc::new(Mutex::new(Vec::new()));
    let keeping = Arc::clone(&kept);
    assert!(
        collector.observe_records(Arc::new(move |record: &telemetry::ObservedRecord<'_>| {
            keeping.lock().unwrap().extend(record.otlp_json());
        })),
        "the test observes the run's records"
    );
    let withheld = record_withheld(&collector, KeyedDigest::new());
    let token = || vec![("txn-token".to_string(), VALUE.to_string())];
    for invocation in ["inv-2", "inv-3", "inv-4"] {
        withheld.withheld(invocation, &token());
    }
    let kept = kept.lock().unwrap();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let kept = kept.join("\n");
    assert!(kept.contains("context_withheld"), "{kept}");
    assert!(
        kept.contains("withheld txn-token; no extension took them"),
        "{kept}"
    );
    assert!(kept.contains("hmac-sha256:"), "{kept}");
    assert!(!kept.contains(VALUE), "{kept}");
}

#[test]
fn an_expiry_is_read_as_utc() {
    assert_eq!(
        parse_utc("1970-01-01T00:00:01Z"),
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
    );
    assert_eq!(
        parse_utc("2026-12-18T09:30:00.5Z"),
        Some(SystemTime::UNIX_EPOCH + Duration::new(1_797_586_200, 500_000_000))
    );
    assert_eq!(
        parse_utc("2024-02-29T00:00:00Z"),
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_709_164_800))
    );
    for refused in [
        "2026-12-18T09:30:00",
        "2026-12-18 09:30:00Z",
        "2026-12-18T09:30:00+00:00",
        "2025-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2026-12-18T09:30:00.Z",
        "2026-12-18T09:30:00.1234567890Z",
    ] {
        assert_eq!(parse_utc(refused), None, "{refused}");
    }
}
