//! The hub against real processes: `/bin/sh` scripts that speak the protocol.

use std::path::Path;
use std::sync::Mutex;

use telemetry::{Collector, DecisionRecord, TelemetryConfig};

use super::*;

/// The hub under test, the collector its control records go through, and each control record the
/// collector made, as OTLP/JSON.
struct Harness {
    hub: Arc<ExtensionHub>,
    collector: Arc<Collector>,
    controls: Arc<Mutex<Vec<Value>>>,
}

/// A hub whose control records go through a collector with no target, whose observer feeds the
/// hub and keeps each control record.
fn hub() -> Harness {
    let collector = Arc::new(telemetry::open(TelemetryConfig::for_box("demo")).expect("open"));
    let recording = Arc::clone(&collector);
    let hub = ExtensionHub::new(
        "box-0123456789abcdef",
        "demo",
        collector.run_id(),
        Arc::new(move |record| recording.control(record)),
    );
    let controls = Arc::new(Mutex::new(Vec::new()));
    let (feed, kept) = (Arc::clone(&hub.feed), Arc::clone(&controls));
    let _ = collector.observe_records(Arc::new(move |record: &ObservedRecord<'_>| {
        feed.offer(record);
        if record.decision().is_none() {
            let json = serde_json::from_str(&record.otlp_json().expect("a rendered record"))
                .expect("one JSON record");
            kept.lock().unwrap().push(json);
        }
    }));
    Harness {
        hub,
        collector,
        controls,
    }
}

/// `script`, run by `/bin/sh` as the extension `name`, with `$DIR` naming `directory`.
fn launch(name: &str, script: &str, directory: &Path, required: bool) -> Launch {
    Launch {
        name: name.to_string(),
        program: "/bin/sh".into(),
        arguments: vec!["-c".to_string(), script.to_string()],
        environment: credentials::PassLists::new(["DIR"], Vec::<String>::new())
            .expect("a pass list")
            .compose([("DIR".into(), directory.as_os_str().to_owned())]),
        grant: None,
        required,
        program_sha256: "sha256:00".to_string(),
        checked: None,
    }
}

/// Send `initialize` for `capabilities`, and keep Box's answer in `$DIR/initialize`.
fn initialize(capabilities: &str) -> String {
    format!(
        "printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":\
         {{\"protocolVersion\":1,\"name\":\"probe\",\"capabilities\":{capabilities}}}}}'\n\
         read -r answer; printf '%s\\n' \"$answer\" > \"$DIR/initialize\"\n"
    )
}

/// Send one request line, and keep Box's answer in `$DIR/<file>`.
fn request(line: &str, file: &str) -> String {
    format!(
        "printf '%s\\n' '{line}'\nread -r answer; printf '%s\\n' \"$answer\" > \"$DIR/{file}\"\n"
    )
}

const INITIALIZED: &str = "printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}'\n";

/// Copy fd 3 to `$DIR/frames` until Box ends it.
const COPY_FRAMES: &str = "cat <&3 > \"$DIR/frames\"\n";

fn answer(directory: &Path, file: &str) -> Value {
    let text = std::fs::read_to_string(directory.join(file))
        .unwrap_or_else(|error| panic!("{file}: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{file}: {error}: {text}"))
}

/// The string value of the attribute `key` of the OTLP/JSON `record`, if it has one.
fn attribute(record: &Value, key: &str) -> Option<String> {
    record["attributes"]
        .as_array()?
        .iter()
        .find(|pair| pair["key"] == key)?["value"]["stringValue"]
        .as_str()
        .map(str::to_string)
}

/// Each extension control record: its operation, outcome, and reason or detail.
fn operations(records: &Mutex<Vec<Value>>) -> Vec<(String, String, String)> {
    records
        .lock()
        .unwrap()
        .iter()
        .filter_map(|record| {
            let operation = attribute(record, "strands.box.control.operation")?;
            operation.starts_with("extension_").then(|| {
                (
                    operation,
                    attribute(record, "strands.box.control.outcome").unwrap_or_default(),
                    attribute(record, "strands.box.control.reason")
                        .or_else(|| attribute(record, "strands.box.control.detail"))
                        .unwrap_or_default(),
                )
            })
        })
        .collect()
}

fn deny() -> DecisionRecord {
    DecisionRecord::deny(
        "Box::Action::\"shell:exec\"",
        "cat",
        "<default-deny>",
        "no permit matched",
    )
    .caused_by(telemetry::DecisionCause::NoMatch)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_started_extension_is_granted_feed_and_receives_each_decision_on_fd_3() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}{}{INITIALIZED}{COPY_FRAMES}",
        initialize("[\"feed\",\"example\",\"frobnicate\"]"),
        request(
            r#"{"jsonrpc":"2.0","id":2,"method":"feed/subscribe","params":{"id":"all","kinds":["decision"]}}"#,
            "subscribe"
        ),
    );
    let Harness {
        hub,
        collector,
        controls: records,
    } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("the extension starts");
    collector.record(deny());
    hub.stop().await;

    let initialized = answer(directory.path(), "initialize");
    assert_eq!(initialized["id"], 1);
    let result = &initialized["result"];
    assert_eq!(result["protocolVersion"], 1);
    assert_eq!(result["granted"], json!(["feed"]));
    assert_eq!(
        result["refused"],
        json!([
            {"capability": "example", "reason": "not supported by this box"},
            {"capability": "frobnicate", "reason": "not supported by this box"},
        ])
    );
    assert_eq!(result["box"]["id"], "box-0123456789abcdef");
    assert_eq!(result["box"]["run"], collector.run_id());
    assert_eq!(answer(directory.path(), "subscribe")["result"], json!({}));

    let frames = std::fs::read_to_string(directory.path().join("frames")).unwrap();
    let frames: Vec<Value> = frames
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames.len(), 1, "{frames:?}");
    assert_eq!(frames[0]["sub"], "all");
    assert_eq!(
        attribute(&frames[0]["record"], "strands.box.policy.resource").as_deref(),
        Some("cat")
    );

    let recorded = operations(&records);
    assert_eq!(
        recorded,
        [
            (
                "extension_started".to_string(),
                "ok".to_string(),
                "granted: feed".to_string()
            ),
            (
                "extension_stopped".to_string(),
                "ok".to_string(),
                "the box stopped".to_string()
            ),
        ]
    );
    let started = records.lock().unwrap().iter().find_map(|record| {
        (attribute(record, "strands.box.control.operation").as_deref() == Some("extension_started"))
            .then(|| attribute(record, "strands.box.control.digest"))
    });
    assert_eq!(
        started,
        Some(Some("sha256:00".to_string())),
        "the start names the program's digest"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_extension_that_never_sends_initialized_refuses_the_start() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}while read -r line; do :; done\n",
        initialize("[\"feed\"]")
    );
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    let started = std::time::Instant::now();
    let refusal = hub
        .start(
            launch("probe", &script, directory.path(), true),
            Duration::from_millis(500),
        )
        .await
        .expect_err("the start is refused");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(refusal.code(), ::diagnostics::Code::B0125.into());
    assert_eq!(
        refusal.to_string(),
        "the required extension `probe` did not start: it did not send `initialized` within 500ms"
    );
    assert_eq!(
        operations(&records),
        [(
            "extension_stopped".to_string(),
            "refused".to_string(),
            "it did not send `initialized` within 500ms".to_string()
        )]
    );
    hub.stop().await;
    assert_eq!(
        operations(&records).len(),
        1,
        "a refused start is reported once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_extension_that_is_not_required_and_fails_lets_the_start_continue() {
    let directory = tempfile::tempdir().unwrap();
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(
        launch("probe", "exit 3", directory.path(), false),
        START_DEADLINE,
    )
    .await
    .expect("the box continues without the extension");
    let recorded = operations(&records);
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].0, "extension_stopped");
    assert_eq!(recorded[0].1, "refused");
    assert!(
        recorded[0].2.contains("exit status: 3") || recorded[0].2.contains("stdout"),
        "{recorded:?}"
    );
    assert_eq!(hub.broadcast("box/stopping", &json!({})), 0, "nothing runs");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_cannot_start_refuses_a_required_extension() {
    let directory = tempfile::tempdir().unwrap();
    let mut missing = launch("probe", "", directory.path(), true);
    missing.program = directory.path().join("absent");
    let Harness { hub, .. } = hub();
    let refusal = hub
        .start(missing, START_DEADLINE)
        .await
        .expect_err("refused");
    assert!(refusal.to_string().contains("did not start"), "{refusal}");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_protocol_version_refuses_a_required_extension() {
    let directory = tempfile::tempdir().unwrap();
    let script = request(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":2,"capabilities":["feed"]}}"#,
        "initialize",
    ) + "while read -r line; do :; done\n";
    let Harness { hub, .. } = hub();
    let refusal = hub
        .start(
            launch("probe", &script, directory.path(), true),
            START_DEADLINE,
        )
        .await
        .expect_err("refused");
    assert!(
        refusal.to_string().contains("this box speaks 1"),
        "{refusal}"
    );
    let answered = answer(directory.path(), "initialize");
    assert_eq!(answered["error"]["code"], -32602, "{answered}");
}

/// **A method of a capability `initialize` did not grant is refused, and so is a method no
/// capability answers**, and once the extension runs, a malformed line is answered and the
/// extension keeps running.
#[tokio::test(flavor = "multi_thread")]
async fn a_method_outside_the_grants_is_refused_by_its_code() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}{}{}{INITIALIZED}{}{COPY_FRAMES}",
        initialize("[\"feed\"]"),
        request(
            r#"{"jsonrpc":"2.0","id":2,"method":"feed/subscribe","params":{"id":"a","kinds":["decision"]}}"#,
            "subscribe"
        ),
        request(
            r#"{"jsonrpc":"2.0","id":3,"method":"example/answer","params":{}}"#,
            "unanswered"
        ),
        request(
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"feed/subscribe\",\r\"params\":{}}",
            "carriage"
        ),
    );
    let mut narrowed = launch("probe", &script, directory.path(), true);
    narrowed.grant = Some(Vec::new());
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(narrowed, START_DEADLINE)
        .await
        .expect("an extension granted nothing still starts");
    // The malformed line follows `initialized`, so its answer comes once the box runs.
    let carriage = directory.path().join("carriage");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::fs::metadata(&carriage).map_or(true, |file| file.len() == 0)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    hub.stop().await;
    assert_eq!(
        operations(&records),
        [
            (
                "extension_started".to_string(),
                "ok".to_string(),
                "granted: none".to_string()
            ),
            (
                "extension_stopped".to_string(),
                "ok".to_string(),
                "the box stopped".to_string()
            ),
        ],
        "the extension ran until the box stopped it, past its malformed line"
    );

    assert_eq!(
        answer(directory.path(), "initialize")["result"]["refused"],
        json!([{"capability": "feed", "reason": "not granted by the operator"}])
    );
    assert_eq!(
        answer(directory.path(), "subscribe")["error"]["code"],
        -33001
    );
    assert_eq!(
        answer(directory.path(), "unanswered")["error"]["code"],
        -32601
    );
    assert_eq!(
        answer(directory.path(), "carriage")["error"]["code"],
        -32600
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_before_initialize_is_refused_and_initialized_before_it_ends_the_start() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}{INITIALIZED}while read -r line; do :; done\n",
        request(
            r#"{"jsonrpc":"2.0","id":1,"method":"feed/subscribe","params":{"id":"a","kinds":["decision"]}}"#,
            "early"
        ),
    );
    let Harness { hub, .. } = hub();
    let refusal = hub
        .start(
            launch("probe", &script, directory.path(), true),
            START_DEADLINE,
        )
        .await
        .expect_err("refused");
    assert_eq!(answer(directory.path(), "early")["error"]["code"], -32600);
    assert!(
        refusal
            .to_string()
            .contains("it sent `initialized` before `initialize`"),
        "{refusal}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_extension_that_exits_while_the_box_runs_is_reported_once() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}{INITIALIZED}read -r line\nexit 0\n",
        initialize("[\"feed\"]")
    );
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("started");
    // The script exits once it reads a line: the `box/stopping` the broadcast sends.
    assert_eq!(hub.broadcast("box/stopping", &json!({})), 1);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while operations(&records).len() < 2 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    hub.stop().await;
    let recorded = operations(&records);
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    assert_eq!(recorded[1].0, "extension_stopped");
    assert_eq!(recorded[1].1, "refused");
    assert!(recorded[1].2.contains("exited"), "{recorded:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_extension_that_ignores_the_stop_is_killed_after_its_grace() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "echo $$ > \"$DIR/pid\"\n{}{INITIALIZED}trap '' TERM\nexec 0</dev/null 3<&-\n\
         while :; do sleep 1; done\n",
        initialize("[]")
    );
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("started");
    let pid: i32 = std::fs::read_to_string(directory.path().join("pid"))
        .expect("the script's pid")
        .trim()
        .parse()
        .expect("a pid");
    let started = std::time::Instant::now();
    hub.stop().await;
    // SAFETY: signal 0 only asks whether the process is there.
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    assert!(
        !alive,
        "the extension that ignored the stop was killed and reaped"
    );
    assert!(started.elapsed() >= STOP_GRACE, "{:?}", started.elapsed());
    assert!(
        started.elapsed() < STOP_GRACE * 3,
        "{:?}",
        started.elapsed()
    );
    let recorded = operations(&records);
    assert_eq!(
        recorded.last().map(|(_, _, detail)| detail.as_str()),
        Some("the box stopped; it was killed after 5 s"),
        "{recorded:?}"
    );
}

/// **Each capability `grant` accepts has a module, and each module a name `grant` accepts**, so
/// a new capability is refused at load until both name it.
#[test]
fn the_capabilities_grant_accepts_are_the_modules_the_hub_registers() {
    let hub = ExtensionHub::new("box-0123456789abcdef", "demo", "run", Arc::new(|_| {}));
    let modules: Vec<&str> = hub
        .registry
        .capabilities
        .iter()
        .map(|capability| capability.name())
        .collect();
    assert_eq!(modules, crate::record::config::extension::CAPABILITIES);
    for name in modules {
        assert_ne!(
            crate::record::config::extension::disclosed(name),
            "an unknown capability"
        );
    }
}

/// Whether `pid` runs: a process that is gone or a zombie that waits for its reaper does not.
fn runs(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// **A stop ends every process the extension started**, so no host program the operator
/// configured outlives the run and its lock: a child the script leaves running when it exits is
/// gone once the stop returns.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_ends_the_processes_the_extension_left_behind() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "sleep 300 </dev/null >/dev/null 2>&1 3<&- &\necho $! > \"$DIR/child\"\n{}{INITIALIZED}\
         while read -r line; do :; done\nexit 0\n",
        initialize("[\"feed\"]")
    );
    let Harness { hub, .. } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("started");
    let child: i32 = std::fs::read_to_string(directory.path().join("child"))
        .expect("the child's pid")
        .trim()
        .parse()
        .expect("a pid");
    assert!(runs(child), "the child runs while the extension runs");
    hub.stop().await;
    assert!(!runs(child), "the child the extension left was ended");
}

/// **An extension that exits on its own while the box runs takes its children with it.**
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn an_extension_that_exits_while_the_box_runs_leaves_no_child() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "sleep 300 </dev/null >/dev/null 2>&1 3<&- &\necho $! > \"$DIR/child\"\n{}{INITIALIZED}\
         read -r line\nexit 0\n",
        initialize("[\"feed\"]")
    );
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("started");
    let child: i32 = std::fs::read_to_string(directory.path().join("child"))
        .expect("the child's pid")
        .trim()
        .parse()
        .expect("a pid");
    assert_eq!(hub.broadcast("box/stopping", &json!({})), 1);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while (operations(&records).len() < 2 || runs(child)) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!runs(child), "the child the extension left was ended");
    hub.stop().await;
}

/// **The program starts with its composed environment and nothing of the box's own**, and its
/// stderr lines reach the box's messages, not the terminal directly.
#[tokio::test(flavor = "multi_thread")]
async fn the_program_receives_only_its_composed_environment() {
    assert!(
        std::env::var_os("HOME").is_some(),
        "the test process has a HOME the program must not inherit"
    );
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "env > \"$DIR/env\"\necho 'a line for the operator' >&2\n{}{INITIALIZED}",
        initialize("[]")
    );
    let Harness { hub, .. } = hub();
    hub.start(
        launch("probe", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("started");
    hub.stop().await;
    let environment = std::fs::read_to_string(directory.path().join("env")).unwrap();
    let mut names: Vec<&str> = environment
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        // The shell itself sets these.
        .filter(|name| !matches!(*name, "PWD" | "SHLVL" | "_" | "OLDPWD"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["DIR", "PATH"], "{environment}");
}

/// **The extension receives a withheld value only when it is granted `context`**: refused
/// `context`, it never sees the value; granted it, it gets `context/needed`, and the record counts
/// one taker.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_extension_granted_context_receives_a_withheld_value() {
    for grant in [vec!["feed".to_string()], vec!["context".to_string()]] {
        let directory = tempfile::tempdir().unwrap();
        let script = format!(
            "{}{INITIALIZED}cat > \"$DIR/lines\"\n",
            initialize("[\"context\"]")
        );
        let Harness {
            hub,
            controls: records,
            ..
        } = hub();
        let mut launched = launch("acme", &script, directory.path(), true);
        launched.grant = Some(grant.clone());
        hub.start(launched, START_DEADLINE).await.expect("started");
        hub.withheld().withheld(
            "inv-1",
            &[("txn-token".to_string(), "value-7c2e".to_string())],
        );
        hub.stop().await;
        let lines = std::fs::read_to_string(directory.path().join("lines")).unwrap();
        let withheld: Vec<String> = records
            .lock()
            .unwrap()
            .iter()
            .filter(|record| {
                attribute(record, "strands.box.control.operation").as_deref()
                    == Some("context_withheld")
            })
            .filter_map(|record| attribute(record, "strands.box.control.detail"))
            .collect();
        if grant == ["feed"] {
            assert!(!lines.contains("value-7c2e"), "{lines}");
            assert_eq!(withheld, ["withheld txn-token; no extension took them"]);
            continue;
        }
        let needed: Value = lines
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|line| line["method"] == "context/needed")
            .unwrap_or_else(|| panic!("no context/needed: {lines}"));
        assert_eq!(
            needed["params"],
            json!({"invocation": "inv-1", "inbound": {"txn-token": "value-7c2e"}})
        );
        assert_eq!(withheld, ["withheld txn-token; handed to 1 extension"]);
    }
}

/// Wait at most 10 s for `$DIR/<file>` to hold a line.
async fn written(directory: &Path, file: &str) {
    let path = directory.join(file);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::fs::metadata(&path).map_or(true, |file| file.len() == 0) {
        assert!(
            std::time::Instant::now() < deadline,
            "{file} was not written"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ticket(id: &str, ttl: Duration) -> egress_gateway::ApprovalTicket {
    egress_gateway::ApprovalTicket {
        id: id.to_string(),
        action: r#"notes::Action::"delete""#.to_string(),
        resource: "notes/delete".to_string(),
        rule_id: "ask-delete".to_string(),
        question: "Delete note 7?".to_string(),
        input: json!({"id": 7}),
        ttl,
    }
}

/// Each approval control record: its operation, outcome, reason or detail, and invocation.
fn approval_records(records: &Mutex<Vec<Value>>) -> Vec<(String, String, String, Option<String>)> {
    records
        .lock()
        .unwrap()
        .iter()
        .filter_map(|record| {
            let operation = attribute(record, "strands.box.control.operation")?;
            operation.starts_with("approval_").then(|| {
                (
                    operation,
                    attribute(record, "strands.box.control.outcome").unwrap_or_default(),
                    attribute(record, "strands.box.control.reason")
                        .or_else(|| attribute(record, "strands.box.control.detail"))
                        .unwrap_or_default(),
                    attribute(record, "strands.box.invocation.id"),
                )
            })
        })
        .collect()
}

/// An approval extension: it keeps the request in `$DIR/request`, waits `$PAUSE` seconds, then
/// answers it with `$DECISION` twice, keeping Box's answers in `$DIR/first` and `$DIR/second`.
fn approver(directory: &Path, decision: &str, pause: &str) -> Launch {
    let script = format!(
        "{}{INITIALIZED}read -r request; printf '%s\\n' \"$request\" > \"$DIR/request\"\n\
         id=$(printf '%s' \"$request\" | sed -n 's/.*\"id\":\"\\(apr-[^\"]*\\)\".*/\\1/p')\n\
         sleep \"$PAUSE\"\n\
         line=\"{{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":2,\\\"method\\\":\\\"approval/answer\\\",\
         \\\"params\\\":{{\\\"id\\\":\\\"$id\\\",\\\"decision\\\":\\\"$DECISION\\\",\
         \\\"approver\\\":\\\"ana\\\"}}}}\"\n\
         printf '%s\\n' \"$line\"; read -r answer; printf '%s\\n' \"$answer\" > \"$DIR/first\"\n\
         printf '%s\\n' \"$line\"; read -r answer; printf '%s\\n' \"$answer\" > \"$DIR/second\"\n\
         while read -r line; do :; done\n",
        initialize("[\"approval\"]"),
    );
    let mut launch = launch("approver", &script, directory, true);
    // `approval` is granted only when the operator names it.
    launch.grant = Some(vec!["approval".to_string()]);
    launch.environment =
        credentials::PassLists::new(["DIR", "DECISION", "PAUSE"], Vec::<String>::new())
            .expect("a pass list")
            .compose([
                ("DIR".into(), directory.as_os_str().to_owned()),
                ("DECISION".into(), decision.into()),
                ("PAUSE".into(), pause.into()),
            ]);
    launch
}

/// **An approval takes exactly one answer**: the first resolves the held call, and a second one
/// for the same id is refused with -33003.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_takes_one_answer_and_refuses_a_second() {
    for (decision, expected) in [
        (
            "allow",
            egress_gateway::ApprovalVerdict::Approved {
                approver: "ana".to_string(),
            },
        ),
        (
            "deny",
            egress_gateway::ApprovalVerdict::Rejected {
                approver: "ana".to_string(),
            },
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let Harness {
            hub,
            controls: records,
            ..
        } = hub();
        hub.start(approver(directory.path(), decision, "0"), START_DEADLINE)
            .await
            .expect("the approver starts");
        let verdict = hub
            .approval_gate(Arc::new(ingress::Invocations::new()))
            .wait(ticket("apr-test-1", Duration::from_secs(30)))
            .await;
        assert_eq!(verdict, expected);
        written(directory.path(), "second").await;
        hub.stop().await;

        let request = answer(directory.path(), "request");
        assert_eq!(request["method"], "approval/request");
        let params = &request["params"];
        assert_eq!(params["id"], "apr-test-1");
        assert_eq!(params["action"], r#"notes::Action::"delete""#);
        assert_eq!(params["resource"], "notes/delete");
        assert_eq!(params["rule_id"], "ask-delete");
        assert_eq!(params["question"], "Delete note 7?");
        assert_eq!(params["input"], json!({"id": 7}));
        assert!(
            params["expires_at"]
                .as_str()
                .is_some_and(|time| time.ends_with('Z')),
            "{params}"
        );
        assert_eq!(params.get("invocation"), None, "no invocation was open");
        assert_eq!(answer(directory.path(), "first")["result"], json!({}));
        assert_eq!(
            answer(directory.path(), "second")["error"]["code"],
            -33003,
            "a second answer is refused"
        );
        assert_eq!(hub.approvals.waiting(), 0);
        let recorded = approval_records(&records);
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(
            (recorded[0].0.as_str(), recorded[0].1.as_str()),
            ("approval_requested", "ok"),
        );
        assert_eq!(recorded[1].0, "approval_resolved");
        assert_eq!(
            recorded[1].1,
            if decision == "allow" { "ok" } else { "refused" }
        );
    }
}

/// **An approval request names the one inbound request open as the call is held**, and both of
/// its records name it too; with two open, none is named.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_names_the_one_invocation_open_as_the_call_is_held() {
    for open in [1, 2] {
        let directory = tempfile::tempdir().unwrap();
        let Harness {
            hub,
            controls: records,
            ..
        } = hub();
        hub.start(approver(directory.path(), "allow", "0"), START_DEADLINE)
            .await
            .expect("the approver starts");
        let invocations = Arc::new(ingress::Invocations::new());
        let gate = hub.approval_gate(Arc::clone(&invocations));
        let ids: Vec<String> = (0..open).map(|_| invocations.open_for_tests()).collect();
        let verdict = gate
            .wait(ticket("apr-test-inv", Duration::from_secs(30)))
            .await;
        assert!(
            matches!(verdict, egress_gateway::ApprovalVerdict::Approved { .. }),
            "{verdict:?}"
        );
        for id in &ids {
            invocations.close_for_tests(id);
        }
        written(directory.path(), "second").await;
        hub.stop().await;

        let named = (open == 1).then(|| ids[0].clone());
        let params = &answer(directory.path(), "request")["params"];
        assert_eq!(
            params.get("invocation").and_then(Value::as_str),
            named.as_deref(),
            "{open} open: {params}"
        );
        let stamps: Vec<Option<String>> = approval_records(&records)
            .into_iter()
            .map(|(_, _, _, invocation)| invocation)
            .collect();
        assert_eq!(stamps, [named.clone(), named], "{open} open");
    }
}

/// **An approval no one answers in time expires**, and the late answer is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_approval_expires_and_a_late_answer_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(approver(directory.path(), "allow", "1"), START_DEADLINE)
        .await
        .expect("the approver starts");
    let started = std::time::Instant::now();
    let verdict = hub
        .approval_gate(Arc::new(ingress::Invocations::new()))
        .wait(ticket("apr-test-2", Duration::from_millis(300)))
        .await;
    assert_eq!(verdict, egress_gateway::ApprovalVerdict::Expired);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the deadline ends the wait"
    );
    written(directory.path(), "first").await;
    hub.stop().await;
    assert_eq!(answer(directory.path(), "first")["error"]["code"], -33003);
    assert!(
        approval_records(&records)
            .iter()
            .any(
                |(operation, _, reason, _)| operation == "approval_resolved" && reason == "expired"
            )
    );
}

/// **A wait the gateway drops is withdrawn**: as when the workload leaves, the approval leaves
/// the waiting set, its end is recorded as `withdrawn`, and the approver's later answer is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_the_gateway_drops_is_recorded_withdrawn() {
    let directory = tempfile::tempdir().unwrap();
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(approver(directory.path(), "allow", "1"), START_DEADLINE)
        .await
        .expect("the approver starts");
    let wait = hub
        .approval_gate(Arc::new(ingress::Invocations::new()))
        .wait(ticket("apr-test-gone", Duration::from_secs(30)));
    // The gateway stops waiting before the approver answers.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), wait)
            .await
            .is_err()
    );
    assert_eq!(
        hub.approvals().waiting(),
        0,
        "the approval left the waiting set"
    );
    written(directory.path(), "first").await;
    hub.stop().await;
    assert_eq!(answer(directory.path(), "first")["error"]["code"], -33003);
    assert!(
        approval_records(&records)
            .iter()
            .any(
                |(operation, outcome, reason, _)| operation == "approval_resolved"
                    && outcome == "refused"
                    && reason == "withdrawn"
            ),
        "{:?}",
        approval_records(&records)
    );
}

/// **A stopping box ends every held call unavailable at once, and refuses the late answer**: a
/// wait the approver would answer only after its pause ends when the box closes its approvals, a
/// wait asked for after that never waits, and the approver's later `allow` is refused.
#[tokio::test(flavor = "multi_thread")]
async fn closing_the_approvals_ends_every_held_call_and_refuses_a_late_answer() {
    let directory = tempfile::tempdir().unwrap();
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(approver(directory.path(), "allow", "2"), START_DEADLINE)
        .await
        .expect("the approver starts");
    let gate = hub.approval_gate(Arc::new(ingress::Invocations::new()));
    let waiting = tokio::spawn(gate.wait(ticket("apr-test-close", Duration::from_secs(60))));
    written(directory.path(), "request").await;
    let started = std::time::Instant::now();
    hub.approvals().close();
    let verdict = waiting.await.expect("the wait");
    assert_eq!(verdict, egress_gateway::ApprovalVerdict::Unavailable);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the close ends it"
    );
    let after = hub
        .approval_gate(Arc::new(ingress::Invocations::new()))
        .wait(ticket("apr-test-after", Duration::from_secs(60)))
        .await;
    assert_eq!(after, egress_gateway::ApprovalVerdict::Unavailable);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "and none waits after it"
    );
    written(directory.path(), "first").await;
    hub.stop().await;
    assert_eq!(
        answer(directory.path(), "first")["error"]["code"],
        -33003,
        "the late answer is refused"
    );
    assert!(
        approval_records(&records)
            .iter()
            .any(
                |(operation, _, reason, _)| operation == "approval_requested"
                    && reason == "the box is stopping"
            ),
        "{:?}",
        approval_records(&records)
    );
}

/// **An approver that stops while asked ends its approval as unavailable**, at once.
#[tokio::test(flavor = "multi_thread")]
async fn an_approver_that_stops_ends_its_pending_approval_unavailable() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!(
        "{}{INITIALIZED}read -r request; printf '%s\\n' \"$request\" > \"$DIR/request\"\nexit 0\n",
        initialize("[\"approval\"]"),
    );
    let Harness { hub, .. } = hub();
    hub.start(
        launch("approver", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("the approver starts");
    let started = std::time::Instant::now();
    let verdict = hub
        .approval_gate(Arc::new(ingress::Invocations::new()))
        .wait(ticket("apr-test-3", Duration::from_secs(60)))
        .await;
    assert_eq!(verdict, egress_gateway::ApprovalVerdict::Unavailable);
    assert!(started.elapsed() < Duration::from_secs(30));
    hub.stop().await;
}

/// **Only the extension an approval was sent to may answer it**: one not granted `approval` is
/// refused with -33001, and an answer to an id no one asked is refused with -33003.
#[tokio::test(flavor = "multi_thread")]
async fn an_unasked_or_unknown_answer_is_refused() {
    let answering = |capabilities: &str, file: &str| {
        format!(
            "{}{INITIALIZED}{}while read -r line; do :; done\n",
            initialize(capabilities),
            request(
                r#"{"jsonrpc":"2.0","id":2,"method":"approval/answer","params":{"id":"apr-none","decision":"allow","approver":"ana"}}"#,
                file
            ),
        )
    };
    for (capabilities, grant, file, code) in [
        ("[\"approval\"]", "approval", "unknown", -33003),
        ("[\"feed\"]", "feed", "ungranted", -33001),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let Harness { hub, .. } = hub();
        let mut extension = launch(
            "asked",
            &answering(capabilities, file),
            directory.path(),
            true,
        );
        extension.grant = Some(vec![grant.to_string()]);
        hub.start(extension, START_DEADLINE)
            .await
            .expect("the extension starts");
        written(directory.path(), file).await;
        hub.stop().await;
        assert_eq!(
            answer(directory.path(), file)["error"]["code"],
            code,
            "{file}"
        );
    }
}

/// **With no extension granted `approval`, a held call is refused at once**, and both records say so.
#[tokio::test(flavor = "multi_thread")]
async fn with_no_approver_a_held_call_is_unavailable_at_once() {
    let directory = tempfile::tempdir().unwrap();
    let script = format!("{}{INITIALIZED}{COPY_FRAMES}", initialize("[\"feed\"]"));
    let Harness {
        hub,
        controls: records,
        ..
    } = hub();
    hub.start(
        launch("audit", &script, directory.path(), true),
        START_DEADLINE,
    )
    .await
    .expect("the extension starts");
    let started = std::time::Instant::now();
    let verdict = hub
        .approval_gate(Arc::new(ingress::Invocations::new()))
        .wait(ticket("apr-test-4", Duration::from_secs(60)))
        .await;
    assert_eq!(verdict, egress_gateway::ApprovalVerdict::Unavailable);
    assert!(started.elapsed() < Duration::from_secs(1));
    hub.stop().await;
    let recorded = approval_records(&records);
    assert!(
        recorded.iter().any(
            |(operation, outcome, _, _)| operation == "approval_requested" && outcome == "refused"
        ),
        "{recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|(operation, _, reason, _)| operation == "approval_resolved"
                && reason == "unavailable"),
        "{recorded:?}"
    );
}
