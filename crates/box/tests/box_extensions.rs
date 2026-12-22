//! Extensions end to end: a real box, a real workload, and `box-extension-probe` as the host
//! program that speaks the extension protocol.
//!
//! | Promise | Test |
//! |---|---|
//! | A denied action reaches the extension's fd 3 as a decision frame | `an_extension_receives_each_decision_with_its_fields` |
//! | `initialize` grants `feed`, `policy`, `ingress`, `egress`, and `context`, and refuses every other capability by name | `an_extension_receives_each_decision_with_its_fields` |
//! | An HTTP ingress relays bytes exactly, names each request, taps it, and stamps a decision only while one request is open | `an_http_ingress_names_each_request_and_taps_it_byte_for_byte` |
//! | A stalled tap reader loses ingress bytes, counts them, and never slows the relay | `a_stalled_tap_reader_loses_ingress_bytes_and_never_slows_the_relay` |
//! | A required extension that never sends `initialized` refuses the box, and no workload starts | `a_required_extension_that_never_sends_initialized_starts_no_workload` |
//! | One that is not required and fails lets the workload start | `an_extension_that_is_not_required_and_fails_lets_the_workload_start` |
//! | A reader that stalls fd 3 never delays a decision, and the losses are counted | `a_stalled_fd_3_reader_never_delays_a_decision` |
//! | The program gets `HOME`, a fixed `PATH`, and only what `pass-env` names | `an_extension_receives_each_decision_with_its_fields` |
//! | A frame's record is the record the box stores | `an_extension_receives_each_decision_with_its_fields` |
//! | An extension dies with a box that is killed | `an_extension_dies_with_a_killed_box` |
//! | The `acme` example writes one audit line per decision | `the_acme_example_writes_one_audit_line_per_decision` |
//! | A forbid source denies, and each decision names its source, version, and digest | `an_extension_source_denies_and_each_decision_names_it` |
//! | A forbid source outlives the extension that set it | `a_stopped_extensions_source_stays_in_force` |
//! | A `permit` in a source is refused | `a_permit_in_an_extension_source_is_refused` |
//! | A withheld inbound header never reaches the agent, reaches the route an extension sets it on for its invocation, and no value is written anywhere | `a_withheld_inbound_header_reaches_its_route_and_never_the_agent` |
//!
//! The suite writes its own `box.toml` rather than the fixture's, because the fixture's creating run
//! runs `true(1)`, which some build images ship as a script.

#![cfg(unix)]

#[path = "support/fixture.rs"]
mod fixture;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The longest one run of a test box may take before the test fails.
const RUN_LIMIT: Duration = Duration::from_secs(180);

use serde_json::Value;

/// Return from a test that needs a real box, naming itself where none can be built.
macro_rules! needs_a_box {
    ($test:literal) => {
        if !fixture::namespace_launcher_is_usable() {
            eprintln!(
                "SKIPPED: {}: this host cannot build a box, so it asserted nothing",
                $test
            );
            return;
        }
    };
}

/// A policy that permits every Shell command except `cat`, which `no-cat` forbids.
const POLICY: &str = r#"
permit(principal, action == Box::Action::"shell:exec", resource);
@id("no-cat")
forbid(principal, action == Box::Action::"shell:exec", resource)
when { context.input.command like "cat*" };
"#;

/// One control-plane record: its operation, outcome, subject, and every attribute.
type ControlEntry = (String, String, String, Vec<(String, String)>);

fn probe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_box-extension-probe"))
}

/// A `strands-box run` that has started, killed when dropped before it finished.
struct Running {
    pid: i32,
    finished: Option<std::sync::mpsc::Receiver<std::io::Result<Output>>>,
    started: Instant,
}

impl Running {
    /// Spawn `command`, a `strands-box run`, with no stdin and its output captured.
    fn spawn(mut command: Command) -> Self {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn strands-box run");
        let pid = i32::try_from(child.id()).expect("a process id");
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(child.wait_with_output());
        });
        Self {
            pid,
            finished: Some(finished),
            started: Instant::now(),
        }
    }

    /// The run's output when it already ended, without waiting.
    fn exited(&mut self) -> Option<Output> {
        let output = self.finished.as_ref()?.try_recv().ok()?;
        self.finished = None;
        Some(output.expect("wait for strands-box run"))
    }

    /// Wait for the run to end, and fail rather than hang when it outlives [`RUN_LIMIT`].
    fn finish(mut self) -> Output {
        let left = RUN_LIMIT.saturating_sub(self.started.elapsed());
        let finished = self.finished.take().expect("a run finishes once");
        match finished.recv_timeout(left) {
            Ok(output) => output.expect("wait for strands-box run"),
            Err(_) => {
                // SAFETY: a signal to the child this test spawned and has not reaped.
                unsafe { libc::kill(self.pid, libc::SIGKILL) };
                panic!("strands-box run did not finish within {RUN_LIMIT:?}");
            }
        }
    }

    /// Kill the run, and fail with what it wrote, saying `why`.
    fn fail(mut self, why: &str) -> ! {
        // SAFETY: a signal to the child this test spawned and has not reaped.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
        let output = self
            .finished
            .take()
            .and_then(|finished| finished.recv_timeout(Duration::from_secs(30)).ok())
            .and_then(Result::ok);
        let (stdout, stderr) = output.map_or_else(Default::default, |output| {
            (
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        });
        panic!("{why}\nstdout: {stdout}\nstderr: {stderr}");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.finished.is_some() {
            // SAFETY: a signal to the child this test spawned, which a failed test left running.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
        }
    }
}

/// One box with one `[enterprise-extension.probe]` table, in its own operator home.
struct Probed {
    home: tempfile::TempDir,
    /// The operator's variables the probe reads, set in the environment of `strands-box run`.
    env: Vec<(String, String)>,
}

impl Probed {
    /// A box whose agent runs `script` in bash, beside `[enterprise-extension.probe]` with `keys`, and the
    /// operator variables `env` that its `pass-env` names.
    fn new(script: &str, keys: &str, env: &[(&str, &str)]) -> Self {
        Self::running(
            &[&probe().display().to_string()],
            POLICY,
            &["/bin/bash", "-c", script],
            keys,
            env,
        )
    }

    /// A box whose agent runs `agent` under `policy`, and whose extension runs `command`; `keys`
    /// follows the extension's table, so it may also add tables.
    fn running(
        command: &[&str],
        policy: &str,
        agent: &[&str],
        keys: &str,
        env: &[(&str, &str)],
    ) -> Self {
        let home = fixture::short_temporary_home();
        let mut probed = Self {
            home,
            env: Vec::new(),
        };
        let root = probed.root();
        for directory in [
            probed.workspace().join(".strands-box"),
            probed.agent_home().join(".tmp"),
            root.clone(),
        ] {
            std::fs::create_dir_all(&directory).expect("a fixture directory");
        }
        use std::os::unix::fs::PermissionsExt as _;
        for private in [&root, &probed.agent_home()] {
            std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700))
                .expect("a private directory");
        }
        let quoted = |text: &str| toml::Value::String(text.to_string()).to_string();
        probed.env = vec![
            (
                "BOX_EXTENSION_PROBE_FRAMES".to_string(),
                probed.frames_file().display().to_string(),
            ),
            (
                "BOX_EXTENSION_PROBE_LOG".to_string(),
                probed.log_file().display().to_string(),
            ),
            (
                "BOX_EXTENSION_PROBE_ENV".to_string(),
                probed.env_file().display().to_string(),
            ),
            // An operator credential no pass list names, which must never reach the program.
            ("OPERATOR_TOKEN".to_string(), "never-passed".to_string()),
        ];
        probed.env.extend(
            env.iter()
                .map(|(name, value)| (name.to_string(), value.to_string())),
        );
        let agent_home = probed.agent_home().display().to_string();
        // `grant` is required; a test that leaves it out grants each capability this build has.
        let keys = if keys.contains("grant =") {
            keys.to_string()
        } else {
            format!("grant = [\"feed\", \"policy\", \"ingress\", \"egress\"]\n{keys}")
        };
        let config = format!(
            "name = \"probed\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\n\
             [agent]\ncommand = {}\nworkspace = {}\n\
             env = {{ HOME = {}, TMPDIR = {} }}\n\n\
             [agent.filesystem]\nread = [{}]\nwrite = [{}]\n\n\
             [enterprise-extension.probe]\nprotocol = \"box.extension.v1\"\ncommand = {}\n\
             pass-env = [\"BOX_EXTENSION_PROBE_*\", \"ACME_AUDIT_LOG\"]\n{keys}\n",
            quoted(&root.display().to_string()),
            toml::Value::Array(
                agent
                    .iter()
                    .map(|word| toml::Value::String(word.to_string()))
                    .collect()
            ),
            quoted(&probed.workspace().display().to_string()),
            quoted(&agent_home),
            quoted(&format!("{agent_home}/.tmp")),
            quoted(&agent_home),
            quoted(&agent_home),
            toml::Value::Array(
                command
                    .iter()
                    .map(|word| toml::Value::String(word.to_string()))
                    .collect()
            ),
        );
        let dot = probed.workspace().join(".strands-box");
        std::fs::write(dot.join("box.toml"), config).expect("the configuration");
        std::fs::write(dot.join("policy.dw"), policy).expect("the policy");
        probed
    }

    fn operator_home(&self) -> PathBuf {
        self.home.path().canonicalize().expect("the home resolves")
    }

    fn workspace(&self) -> PathBuf {
        self.operator_home().join("workspace")
    }

    fn agent_home(&self) -> PathBuf {
        self.operator_home().join("agent-home")
    }

    fn root(&self) -> PathBuf {
        self.operator_home().join("boxes").join("probed")
    }

    fn frames_file(&self) -> PathBuf {
        self.operator_home().join("frames.jsonl")
    }

    fn log_file(&self) -> PathBuf {
        self.operator_home().join("control.jsonl")
    }

    fn env_file(&self) -> PathBuf {
        self.operator_home().join("probe-env")
    }

    /// Run the box once, and fail rather than hang when the run outlives [`RUN_LIMIT`].
    fn run(&self) -> Output {
        self.start().finish()
    }

    /// Start the box once, and return while it runs.
    fn start(&self) -> Running {
        let mut command = Command::new(fixture::box_binary());
        command
            .arg("run")
            .arg("--config")
            .arg(self.workspace().join(".strands-box").join("box.toml"))
            .arg("--")
            .env("HOME", self.operator_home())
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .current_dir(self.workspace());
        Running::spawn(command)
    }

    /// Each fd 3 frame the probe received.
    fn frames(&self) -> Vec<Value> {
        lines(&self.frames_file())
    }

    /// Each line Box wrote on the probe's stdin.
    fn control_lines(&self) -> Vec<Value> {
        lines(&self.log_file())
    }

    /// Each log record of the box's default telemetry file, as OTLP/JSON.
    fn stored_records(&self) -> Vec<Value> {
        let path = self
            .root()
            .join("private")
            .join("telemetry")
            .join("records.jsonl");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut found = Vec::new();
        for line in text.lines() {
            let parsed: Value = serde_json::from_str(line).expect("one OTLP request per line");
            for resource in parsed["resourceLogs"].as_array().into_iter().flatten() {
                for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                    found.extend(
                        scope["logRecords"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                }
            }
        }
        found
    }

    /// Each control-plane record of the box's default telemetry file.
    fn control_records(&self) -> Vec<ControlEntry> {
        let path = self
            .root()
            .join("private")
            .join("telemetry")
            .join("records.jsonl");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut found = Vec::new();
        for line in text.lines() {
            let parsed: Value = serde_json::from_str(line).expect("one OTLP request per line");
            for resource in parsed["resourceLogs"].as_array().into_iter().flatten() {
                for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                    if scope["scope"]["name"] != "strands-box.control" {
                        continue;
                    }
                    for entry in scope["logRecords"].as_array().into_iter().flatten() {
                        let attributes: Vec<(String, String)> = entry["attributes"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|attribute| {
                                (
                                    attribute["key"].as_str().unwrap_or_default().to_string(),
                                    attribute["value"]["stringValue"]
                                        .as_str()
                                        .unwrap_or_default()
                                        .to_string(),
                                )
                            })
                            .collect();
                        let read = |key: &str| {
                            attributes
                                .iter()
                                .find(|(name, _)| name == key)
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default()
                        };
                        found.push((
                            read("strands.box.control.operation"),
                            read("strands.box.control.outcome"),
                            read("strands.box.control.subject"),
                            attributes.clone(),
                        ));
                    }
                }
            }
        }
        found
    }
}

fn lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|error| panic!("{error}: {line}")))
        .collect()
}

fn attribute<'a>(attributes: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// The value of the attribute `key` of a frame's record, as a string, boolean, or integer.
fn field(frame: &Value, key: &str) -> Value {
    frame["record"]["attributes"]
        .as_array()
        .and_then(|attributes| attributes.iter().find(|pair| pair["key"] == key))
        .map_or(Value::Null, |pair| {
            let value = &pair["value"];
            value
                .get("stringValue")
                .or_else(|| value.get("boolValue"))
                .or_else(|| value.get("intValue"))
                .cloned()
                .unwrap_or(Value::Null)
        })
}

/// Whether a frame carries a decision record, rather than a control record.
fn is_decision(frame: &Value) -> bool {
    frame["record"]["eventName"] == "strands.box.policy.decision"
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The SHA-256 of the probe binary, as a control record spells it.
fn probe_digest() -> String {
    use sha2::{Digest as _, Sha256};
    let bytes = std::fs::read(probe()).expect("the probe binary");
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// **A decision the policy makes reaches the extension's fd 3 with each field it states**, the
/// handshake grants `feed` and refuses each other capability by name, and both ends of the
/// extension's life are recorded with the program's digest.
#[test]
fn an_extension_receives_each_decision_with_its_fields() {
    needs_a_box!("an_extension_receives_each_decision_with_its_fields");
    let probed = Probed::new(
        "zsh -c 'echo allowed; cat /etc/hostname'; echo done > \"$HOME/done\"",
        "",
        &[(
            "BOX_EXTENSION_PROBE_CAPABILITIES",
            "[\"feed\",\"policy\",\"ingress\",\"egress\",\"frobnicate\"]",
        )],
    );
    let output = probed.run();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        probed.agent_home().join("done").exists(),
        "the workload ran"
    );
    let messages = stderr(&output);
    assert!(
        messages.contains("note[B0217]: [enterprise-extension.probe]: runs ")
            && messages.contains(
                "outside every sandbox, with `HOME`, a fixed `PATH`, and ACME_AUDIT_LOG, \
                 BOX_EXTENSION_PROBE_*; may use feed (copies of the decision and control records it \
                 subscribes to), policy (deny policy it pushes"
            ),
        "{messages}"
    );
    assert!(
        messages.contains(
            "note[B0217]: [enterprise-extension.probe] started; granted: feed, policy, ingress, egress; \
             refused: frobnicate"
        ),
        "{messages}"
    );
    // The program's environment is composed: what its pass list names, and nothing else.
    let names = std::fs::read_to_string(probed.env_file()).expect("the probe's environment");
    let names: Vec<&str> = names.lines().collect();
    assert!(
        names.contains(&"BOX_EXTENSION_PROBE_FRAMES") && names.contains(&"HOME"),
        "{names:?}"
    );
    assert!(
        names.iter().all(|name| *name == "HOME"
            || *name == "PATH"
            || name.starts_with("BOX_EXTENSION_PROBE_")),
        "an operator variable no pass list names reached the program: {names:?}"
    );

    // The handshake: `feed` and the taps granted, the rest refused, and the box named.
    let control = probed.control_lines();
    let initialized = &control[0]["result"];
    assert_eq!(initialized["protocolVersion"], 1, "{control:?}");
    assert_eq!(
        initialized["granted"],
        serde_json::json!(["feed", "policy", "ingress", "egress"])
    );
    let refused: Vec<(&str, &str)> = initialized["refused"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|entry| {
            (
                entry["capability"].as_str().unwrap(),
                entry["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        ["frobnicate"].map(|capability| (capability, "not supported by this box"))
    );
    assert_eq!(initialized["box"]["name"], "probed");
    assert_eq!(control[1]["result"], serde_json::json!({}), "{control:?}");
    assert!(
        control.iter().any(|line| line["method"] == "box/stopping"),
        "the box says it stops: {control:?}"
    );

    // The denial, as the record the box stores: the frame is `sub`, `seq`, `lost`, and `record`.
    let frames = probed.frames();
    let denied = frames
        .iter()
        .find(|frame| is_decision(frame) && field(frame, "strands.box.policy.verdict") == "deny")
        .unwrap_or_else(|| panic!("no denial reached fd 3: {frames:#?}"));
    let mut keys: Vec<&str> = denied
        .as_object()
        .expect("a frame is an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["lost", "record", "seq", "sub"], "{denied}");
    assert_eq!(denied["sub"], "probe");
    assert!(
        denied["seq"].as_u64().is_some_and(|seq| seq >= 1),
        "{denied}"
    );
    assert_eq!(denied["lost"], 0, "{denied}");
    assert_eq!(field(denied, "strands.box.policy.action"), "shell:exec");
    assert_eq!(field(denied, "strands.box.policy.resource"), "cat");
    assert_eq!(field(denied, "strands.box.policy.cause"), "forbidden");
    assert_eq!(field(denied, "strands.box.policy.rule"), "no-cat");
    assert!(
        denied["record"]["timeUnixNano"].is_string() || denied["record"]["timeUnixNano"].is_u64(),
        "{denied}"
    );
    // The frame's record is the stored record: the same trace and span ids.
    let stored = probed.stored_records();
    assert!(
        stored
            .iter()
            .any(|record| record["spanId"] == denied["record"]["spanId"]
                && record["traceId"] == denied["record"]["traceId"]),
        "the denial's frame repeats a stored record"
    );
    assert!(
        frames.iter().any(|frame| is_decision(frame)
            && field(frame, "strands.box.policy.verdict") == "permit"
            && field(frame, "strands.box.policy.resource") == "echo"),
        "the permit reaches fd 3 too: {frames:#?}"
    );
    // Control frames: the workload's start and the box's stop.
    let operations: Vec<String> = frames
        .iter()
        .filter(|frame| !is_decision(frame))
        .filter_map(|frame| {
            field(frame, "strands.box.control.operation")
                .as_str()
                .map(str::to_string)
        })
        .collect();
    let operations: Vec<&str> = operations.iter().map(String::as_str).collect();
    for operation in ["extension_started", "workload_started", "box_stopped"] {
        assert!(
            operations.contains(&operation),
            "{operation}: {operations:?}"
        );
    }
    // Each frame of the one subscription is numbered in order.
    let numbers: Vec<u64> = frames
        .iter()
        .filter_map(|frame| frame["seq"].as_u64())
        .collect();
    assert_eq!(
        numbers,
        (1..=numbers.len() as u64).collect::<Vec<_>>(),
        "no frame was lost or reordered: {frames:#?}"
    );

    // The control records name the program's digest and the grants, then the stop.
    let records = probed.control_records();
    let started = records
        .iter()
        .find(|(operation, ..)| operation == "extension_started")
        .unwrap_or_else(|| panic!("no extension_started record: {records:?}"));
    assert_eq!(started.1, "ok");
    assert_eq!(started.2, "probe");
    assert_eq!(
        attribute(&started.3, "strands.box.control.digest"),
        Some(probe_digest().as_str())
    );
    assert_eq!(
        attribute(&started.3, "strands.box.control.detail"),
        Some("granted: feed, policy, ingress, egress")
    );
    let stopped = records
        .iter()
        .find(|(operation, ..)| operation == "extension_stopped")
        .unwrap_or_else(|| panic!("no extension_stopped record: {records:?}"));
    assert_eq!((stopped.1.as_str(), stopped.2.as_str()), ("ok", "probe"));
    assert_eq!(
        attribute(&stopped.3, "strands.box.control.detail"),
        Some("the box stopped")
    );

    // A second run reads back the record the first stored, with its extension table, and starts
    // the extension again.
    let again = probed.run();
    assert!(again.status.success(), "{}", stderr(&again));
    let starts = probed
        .control_records()
        .iter()
        .filter(|(operation, outcome, ..)| operation == "extension_started" && outcome == "ok")
        .count();
    assert_eq!(starts, 2, "each run starts the extension");
    let stored = std::fs::read_to_string(probed.root().join("private").join("box.toml"))
        .expect("the stored record");
    assert!(stored.contains("version = 47"), "{stored}");
    assert!(stored.contains("[enterprise-extension.probe]"), "{stored}");
}

/// **A required extension that never sends `initialized` refuses the box when its deadline
/// passes, and the workload never starts.**
#[test]
fn a_required_extension_that_never_sends_initialized_starts_no_workload() {
    needs_a_box!("a_required_extension_that_never_sends_initialized_starts_no_workload");
    let probed = Probed::new(
        "echo started > \"$HOME/started\"",
        "",
        &[("BOX_EXTENSION_PROBE_MODE", "no-initialized")],
    );
    let started = Instant::now();
    let output = probed.run();
    let messages = stderr(&output);
    assert!(!output.status.success(), "{messages}");
    assert!(
        started.elapsed() >= Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert!(
        messages.contains(
            "error[B0125]: the required extension `probe` did not start: it did not send \
             `initialized` within 30s"
        ),
        "{messages}"
    );
    assert!(
        !probed.agent_home().join("started").exists(),
        "no workload started"
    );
    let records = probed.control_records();
    assert!(
        records
            .iter()
            .all(|(operation, ..)| operation != "workload_started"),
        "{records:?}"
    );
    assert!(
        records.iter().any(
            |(operation, outcome, subject, _)| operation == "extension_stopped"
                && outcome == "refused"
                && subject == "probe"
        ),
        "{records:?}"
    );
}

/// **An extension that is not required and fails to start lets the workload start**, and says so.
#[test]
fn an_extension_that_is_not_required_and_fails_lets_the_workload_start() {
    needs_a_box!("an_extension_that_is_not_required_and_fails_lets_the_workload_start");
    let probed = Probed::new(
        "echo started > \"$HOME/started\"",
        "required = false",
        &[("BOX_EXTENSION_PROBE_MODE", "crash")],
    );
    let output = probed.run();
    let messages = stderr(&output);
    assert!(output.status.success(), "{messages}");
    assert!(probed.agent_home().join("started").exists(), "{messages}");
    assert!(
        messages.contains(
            "warning[B0901]: [enterprise-extension.probe] did not start, and the box continues without it"
        ),
        "{messages}"
    );
    let records = probed.control_records();
    assert!(
        records.iter().any(
            |(operation, outcome, ..)| operation == "extension_stopped" && outcome == "refused"
        ),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .any(|(operation, ..)| operation == "workload_started"),
        "{records:?}"
    );
}

/// **A reader that does not read fd 3 never delays a decision**: the probe reads nothing until
/// the box stops, with a queue of one frame, while the workload makes thousands of decisions.
/// The workload finishes, the frames that arrive count each frame dropped before them, and the
/// stop record counts every loss.
#[test]
fn a_stalled_fd_3_reader_never_delays_a_decision() {
    needs_a_box!("a_stalled_fd_3_reader_never_delays_a_decision");
    const DECISIONS: usize = 5000;
    let workload = format!(
        "s=''; for i in {{1..{DECISIONS}}}; do s+='cat /x; '; done; \
         zsh -c \"$s\" 2>/dev/null; echo done > \"$HOME/done\""
    );
    // The same workload beside an extension that reads every frame, on this host, now.
    let reading = Probed::new(&workload, "", &[]);
    let started = Instant::now();
    let output = reading.run();
    let baseline = started.elapsed();
    assert!(output.status.success(), "{}", stderr(&output));
    let probed = Probed::new(
        &workload,
        "",
        &[
            ("BOX_EXTENSION_PROBE_MODE", "stall-fd3"),
            ("BOX_EXTENSION_PROBE_QUEUE", "1"),
        ],
    );
    let started = Instant::now();
    let output = probed.run();
    let elapsed = started.elapsed();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        probed.agent_home().join("done").exists(),
        "the workload finished"
    );
    // A stall of even 2 ms per decision would add 10 s over the baseline.
    assert!(
        elapsed < baseline + baseline / 2 + Duration::from_secs(5),
        "stalled {elapsed:?} against a reading baseline of {baseline:?}"
    );

    let frames = probed.frames();
    let decisions: Vec<&Value> = frames.iter().filter(|frame| is_decision(frame)).collect();
    assert!(
        decisions.len() < DECISIONS,
        "a queue of one under a stalled reader drops frames: {} arrived",
        decisions.len()
    );
    let last_lost = frames
        .iter()
        .filter_map(|frame| frame["lost"].as_u64())
        .max()
        .unwrap_or(0);
    let records = probed.control_records();
    let stopped = records
        .iter()
        .find(|(operation, ..)| operation == "extension_stopped")
        .unwrap_or_else(|| panic!("no extension_stopped record: {records:?}"));
    let detail = attribute(&stopped.3, "strands.box.control.detail").unwrap_or_default();
    let counted: u64 = detail
        .split("; ")
        .find_map(|part| part.strip_suffix(" feed frames were lost"))
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("the stop counts the losses: {detail}"));
    assert!(counted >= last_lost && counted > 0, "{detail}: {last_lost}");
    // Each number up to the last one is a frame that arrived or one that was counted as lost.
    let last_seq = frames
        .iter()
        .filter_map(|frame| frame["seq"].as_u64())
        .max()
        .unwrap_or(0);
    assert!(
        last_seq <= frames.len() as u64 + counted,
        "{last_seq} numbered, {} arrived, {counted} lost",
        frames.len()
    );
    assert!(
        frames.len() as u64 + counted >= DECISIONS as u64,
        "each decision was offered: {} arrived, {counted} lost",
        frames.len()
    );
}

/// Whether the process `pid` is gone: no longer there, or a zombie no parent reaps.
#[cfg(target_os = "linux")]
fn is_gone(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z'))
    })
}

/// **An extension dies with a box that is killed**: with `SIGKILL` on `strands-box run`, no stop
/// reaches the extension, and the kernel ends it.
#[cfg(target_os = "linux")]
#[test]
fn an_extension_dies_with_a_killed_box() {
    needs_a_box!("an_extension_dies_with_a_killed_box");
    let pid_file = fixture::short_temporary_home();
    let pid_path = pid_file.path().join("pid");
    let probed = Probed::new(
        "SECONDS=0; while (( SECONDS < 90 )); do :; done",
        "",
        &[
            ("BOX_EXTENSION_PROBE_PID", &pid_path.display().to_string()),
            // Only the kernel's signal can end it: it outlives the end of its stdin and fd 3.
            ("BOX_EXTENSION_PROBE_MODE", "linger"),
        ],
    );
    let mut child = Command::new(fixture::box_binary())
        .arg("run")
        .arg("--config")
        .arg(probed.workspace().join(".strands-box").join("box.toml"))
        .arg("--")
        .env("HOME", probed.operator_home())
        .envs(probed.env.iter().map(|(name, value)| (name, value)))
        .current_dir(probed.workspace())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn strands-box run");
    let deadline = Instant::now() + Duration::from_secs(60);
    let extension = loop {
        if let Ok(pid) = std::fs::read_to_string(&pid_path)
            && !pid.is_empty()
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "the extension never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!is_gone(&extension), "the extension runs");
    child.kill().expect("SIGKILL strands-box run");
    child.wait().expect("reap strands-box run");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_gone(&extension) {
        assert!(
            Instant::now() < deadline,
            "the extension {extension} outlived its killed box"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// **The `acme` example runs as its README says and writes one audit line per decision**: the
/// committed directory, copied to `~/box-tutorial/acme` with only `<HOME>` replaced, runs with the
/// README's command and writes the verdict, action, resource, and rule of each decision.
#[test]
fn the_acme_example_writes_one_audit_line_per_decision() {
    needs_a_box!("the_acme_example_writes_one_audit_line_per_decision");
    let python = Path::new("/usr/bin/python3");
    if !python.exists() {
        eprintln!("SKIPPED: the_acme_example_writes_one_audit_line_per_decision: no {python:?}");
        return;
    }
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/enterprise-extension/acme");
    let home = fixture::short_temporary_home();
    let home = home.path().canonicalize().expect("the home resolves");
    let copy = home.join("box-tutorial").join("acme");
    std::fs::create_dir_all(&copy).expect("the tutorial directory");
    for file in ["acme-audit", "box.toml", "policy.dw", "README.md"] {
        std::fs::copy(example.join(file), copy.join(file)).expect("the example file");
    }
    let committed = std::fs::read_to_string(example.join("box.toml")).expect("the example");
    std::fs::write(
        copy.join("box.toml"),
        committed.replace("<HOME>", &home.display().to_string()),
    )
    .expect("the configuration");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(
        copy.join("acme-audit"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("chmod +x");
    let log = copy.join("audit.log");
    let output = Command::new(fixture::box_binary())
        .args(["run", "--config"])
        .arg(copy.join("box.toml"))
        .arg("--")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("ACME_AUDIT_LOG", &log)
        .current_dir(&home)
        .stdin(Stdio::null())
        .output()
        .expect("strands-box run");
    assert!(output.status.success(), "{}", stderr(&output));
    let lines = std::fs::read_to_string(&log).expect("the audit log");
    let decisions: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains(" verdict="))
        .collect();
    assert!(
        decisions.iter().any(|line| line.ends_with(
            "verdict=permit enforced=true action=shell:exec resource=echo rule=shell_commands"
        )),
        "{lines}"
    );
    assert!(
        decisions.iter().any(|line| line
            .ends_with("verdict=deny enforced=true action=shell:exec resource=cat rule=no-cat")),
        "{lines}"
    );
    assert!(
        lines.contains("acme-audit control box_stopped"),
        "the control records reach it too: {lines}"
    );
}

/// The `initialize` capabilities of a probe that sets a policy source.
const WITH_POLICY: (&str, &str) = ("BOX_EXTENSION_PROBE_CAPABILITIES", "[\"feed\",\"policy\"]");

/// The `policy/set` parameters of a forbid source named `fleet` at `version` that denies `echo`.
fn no_echo(version: &str) -> String {
    serde_json::json!({
        "name": "fleet",
        "version": version,
        "text": "@id(\"fleet.no-echo\")\nforbid (principal, action == Box::Action::\"shell:exec\", resource)\nwhen { context.input.command like \"echo*\" };",
    })
    .to_string()
}

/// **A forbid source an extension sets denies what the operator permits, and the decision names
/// the source, its version, and its digest**; the change is a `policy_installed` record that names
/// the source too.
#[test]
fn an_extension_source_denies_and_each_decision_names_it() {
    needs_a_box!("an_extension_source_denies_and_each_decision_names_it");
    let probed = Probed::new(
        "zsh -c 'echo denied' ; zsh -c 'printf permitted'; echo done > \"$HOME/done\"",
        "",
        &[
            WITH_POLICY,
            ("BOX_EXTENSION_PROBE_POLICY", &no_echo("2026-12-18.3")),
        ],
    );
    let output = probed.run();
    assert!(output.status.success(), "{}", stderr(&output));
    let control = probed.control_lines();
    let digest = reply(&control, 3)["result"]["digest"]
        .as_str()
        .unwrap_or_else(|| panic!("policy/set answers the digest: {control:?}"))
        .to_string();
    assert!(digest.starts_with("sha256:"), "{digest}");

    let frames = probed.frames();
    // The source the probe set before `initialized` governs the workload's first command: no
    // `echo` was ever permitted.
    assert!(
        !frames.iter().any(|frame| is_decision(frame)
            && field(frame, "strands.box.policy.resource") == "echo"
            && field(frame, "strands.box.policy.verdict") == "permit"),
        "{frames:#?}"
    );
    let denied = frames
        .iter()
        .find(|frame| is_decision(frame) && field(frame, "strands.box.policy.verdict") == "deny")
        .unwrap_or_else(|| panic!("no denial: {frames:#?}"));
    assert_eq!(field(denied, "strands.box.policy.rule"), "fleet.no-echo");
    assert_eq!(field(denied, "strands.box.policy.origin"), "probe/fleet");
    assert_eq!(
        field(denied, "strands.box.policy.origin_version"),
        "2026-12-18.3"
    );
    assert_eq!(field(denied, "strands.box.policy.origin_digest"), digest);
    let permitted = frames
        .iter()
        .find(|frame| is_decision(frame) && field(frame, "strands.box.policy.resource") == "printf")
        .unwrap_or_else(|| panic!("no permit: {frames:#?}"));
    assert_eq!(field(permitted, "strands.box.policy.verdict"), "permit");
    assert_eq!(
        field(permitted, "strands.box.policy.origin"),
        Value::Null,
        "the operator's permit names no source"
    );

    let installed = probed
        .control_records()
        .into_iter()
        .find(|(operation, outcome, _, attributes)| {
            operation == "policy_installed"
                && outcome == "ok"
                && attribute(attributes, "strands.box.control.origin") == Some("probe/fleet")
        })
        .unwrap_or_else(|| panic!("no policy_installed record names the source"));
    assert_eq!(
        attribute(&installed.3, "strands.box.control.origin_version"),
        Some("2026-12-18.3")
    );
    // The subject and digest list the operator's policy first, then the source.
    let subjects: Vec<_> = installed.2.split(", ").collect();
    assert!(
        subjects.len() == 2 && subjects[0].ends_with("policy.dw") && subjects[1] == "probe/fleet",
        "{installed:?}"
    );
    let digests: Vec<_> = attribute(&installed.3, "strands.box.control.digest")
        .unwrap_or_default()
        .split(", ")
        .collect();
    assert!(
        digests.len() == 2 && digests[0].starts_with("sha256:") && digests[1] == digest,
        "{installed:?}"
    );
}

/// The reply to the request `id` the probe sent, from the lines Box wrote on its stdin.
fn reply(control: &[Value], id: u64) -> &Value {
    control
        .iter()
        .find(|line| line["id"] == id)
        .unwrap_or_else(|| panic!("no reply to {id}: {control:?}"))
}

/// The attribute `key` of a stored record, as a string.
fn stored(record: &Value, key: &str) -> String {
    field(&serde_json::json!({ "record": record }), key)
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// **A forbid source outlives the extension that set it**: the extension exits once it has
/// started, and a call the source forbids is still denied after its stop is recorded.
///
/// The workload has no view of the extension, so it waits up to 3 seconds before the call; the
/// record order, not the wait, is what the test asserts.
#[test]
fn a_stopped_extensions_source_stays_in_force() {
    needs_a_box!("a_stopped_extensions_source_stays_in_force");
    let probed = Probed::new(
        "SECONDS=0; while (( SECONDS < 3 )); do :; done; zsh -c 'echo late'; \
         echo done > \"$HOME/done\"",
        "",
        &[
            WITH_POLICY,
            ("BOX_EXTENSION_PROBE_POLICY", &no_echo("1")),
            ("BOX_EXTENSION_PROBE_MODE", "exit-after-start"),
        ],
    );
    let output = probed.run();
    let messages = stderr(&output);
    assert!(output.status.success(), "{messages}");
    let records = probed.stored_records();
    let stopped = records
        .iter()
        .position(|record| stored(record, "strands.box.control.operation") == "extension_stopped")
        .unwrap_or_else(|| panic!("no extension_stopped record: {messages}"));
    let denied = records
        .iter()
        .position(|record| {
            stored(record, "strands.box.policy.verdict") == "deny"
                && stored(record, "strands.box.policy.rule") == "fleet.no-echo"
        })
        .unwrap_or_else(|| panic!("the late call was not denied by the source: {messages}"));
    assert!(
        stopped < denied,
        "the extension's stop is recorded before the denial ({stopped} < {denied}): {messages}"
    );
}

/// **A `permit` in a source is refused, and the box starts with the operator's policy alone.**
#[test]
fn a_permit_in_an_extension_source_is_refused() {
    needs_a_box!("a_permit_in_an_extension_source_is_refused");
    let widening = serde_json::json!({
        "name": "widen",
        "version": "1",
        "text": "permit (principal, action == Box::Action::\"fs:read\", resource);",
    })
    .to_string();
    let probed = Probed::new(
        "zsh -c 'printf permitted'; echo done > \"$HOME/done\"",
        "",
        &[WITH_POLICY, ("BOX_EXTENSION_PROBE_POLICY", &widening)],
    );
    let output = probed.run();
    assert!(output.status.success(), "{}", stderr(&output));
    let control = probed.control_lines();
    let refusal = &reply(&control, 3)["error"];
    assert_eq!(refusal["code"], -33002, "{control:?}");
    assert!(
        refusal["message"]
            .as_str()
            .is_some_and(|message| message.contains("holds only `forbid` rules")),
        "{refusal}"
    );
    assert!(
        refusal["data"]["findings"][0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("`probe/widen` holds a `permit`")),
        "{refusal}"
    );
    assert!(
        probed
            .control_records()
            .iter()
            .any(|(operation, outcome, _, attributes)| {
                operation == "policy_refused"
                    && outcome == "refused"
                    && attribute(attributes, "strands.box.control.origin") == Some("probe/widen")
                    && attribute(attributes, "strands.box.control.origin_version") == Some("1")
            }),
        "the refusal is recorded"
    );
    // The operator's policy alone decides: its permit for `printf` names no source.
    let frames = probed.frames();
    assert!(
        frames.iter().any(|frame| is_decision(frame)
            && field(frame, "strands.box.policy.resource") == "printf"
            && field(frame, "strands.box.policy.verdict") == "permit"
            && field(frame, "strands.box.policy.origin") == Value::Null),
        "{frames:#?}"
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// An HTTP ingress: invocation ids, and the ingress tap.
// ═══════════════════════════════════════════════════════════════════════════════

/// The port the HTTP probe listens on inside the agent's network.
const WORKLOAD_PORT: u16 = 18080;

/// A started box whose `box-http-probe` agent answers through an HTTP-mode ingress beside an
/// extension that runs `command`.
fn http_box(
    command: &[&str],
    policy: &str,
    keys: &str,
    env: &[(&str, &str)],
) -> (Probed, std::net::TcpStream, Running, u16) {
    http_box_with(command, policy, keys, env, "")
}

/// [`http_box`], with `ingress` added to its `[[agent.ingress]]` entry.
fn http_box_with(
    command: &[&str],
    policy: &str,
    keys: &str,
    env: &[(&str, &str)],
    ingress: &str,
) -> (Probed, std::net::TcpStream, Running, u16) {
    let port = WORKLOAD_PORT.to_string();
    ready_on_free_port(|listen| {
        let probed = Probed::running(
            command,
            policy,
            &[env!("CARGO_BIN_EXE_box-http-probe"), &port],
            &format!(
                "{keys}\n\n[experimental-features]\ningress = true\n\n[[agent.ingress]]\n\
                 listen = \"127.0.0.1:{listen}\"\nworkload_port = {WORKLOAD_PORT}\n\
                 protocol = \"http\"\n{ingress}"
            ),
            env,
        );
        let running = probed.start();
        (probed, running)
    })
}

/// Start a run with `start` on a free host port until its agent answers through the ingress: a
/// port another process took between the pick and the box's bind is picked again, and a run that
/// exits for any other reason fails at once.
fn ready_on_free_port<T>(
    start: impl Fn(u16) -> (T, Running),
) -> (T, std::net::TcpStream, Running, u16) {
    for _ in 0..5 {
        let listen = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
            listener.local_addr().expect("an address").port()
        };
        let (held, running) = start(listen);
        match connect_when_ready(listen, running) {
            Ok((caller, running)) => return (held, caller, running, listen),
            Err(output) if stderr(&output).contains("Address already in use") => {}
            Err(output) => panic!(
                "strands-box run exited before its agent answered: {}\nstderr: {}",
                output.status,
                stderr(&output)
            ),
        }
    }
    panic!("five free ports were each taken before the box bound them");
}

/// Write `request` on `stream` and read exactly `expected` back, within 30 s.
fn exchange(stream: &mut std::net::TcpStream, request: &[u8], expected: &[u8]) {
    use std::io::{Read as _, Write as _};
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    stream.write_all(request).expect("write the request");
    let mut reply = vec![0u8; expected.len()];
    stream.read_exact(&mut reply).unwrap_or_else(|error| {
        panic!("read {} bytes: {error}", expected.len());
    });
    assert!(
        reply == expected,
        "the caller receives the reply exactly: {:?}",
        String::from_utf8_lossy(&reply)
    );
}

/// A `200` with the body `text`, as the HTTP probe writes it.
fn sized(text: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    )
    .into_bytes()
}

/// The request that makes the HTTP probe exit, and its answer.
const EXIT: (&[u8], &[u8]) = (
    b"POST /exit HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye",
);

/// Connect to the ingress on `port` once the agent answers `/ready` through it, or answer the
/// run's output as soon as it exits.
fn connect_when_ready(
    port: u16,
    mut running: Running,
) -> Result<(std::net::TcpStream, Running), Output> {
    use std::io::{Read as _, Write as _};
    let deadline = Instant::now() + Duration::from_secs(120);
    let expected = sized("ready");
    loop {
        if let Some(output) = running.exited() {
            return Err(output);
        }
        if Instant::now() >= deadline {
            running.fail("the agent never answered");
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reply = vec![0u8; expected.len()];
            if stream
                .write_all(b"GET /ready HTTP/1.1\r\nHost: agent\r\n\r\n")
                .is_ok()
                && stream.read_exact(&mut reply).is_ok()
                && reply == expected
            {
                return Ok((stream, running));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Wait until a frame the probe received satisfies `found`.
fn wait_for_frame(probed: &Probed, what: &str, found: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(frame) = probed.frames().into_iter().find(|frame| found(frame)) {
            return frame;
        }
        assert!(Instant::now() < deadline, "no {what} frame arrived");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The request body of `invocation`, rebuilt from its `ingress.data` frames; with `gaps`, a frame
/// may start past a loss, else the frames must be contiguous.
fn ingress_body(frames: &[Value], invocation: &str, gaps: bool) -> Vec<u8> {
    use base64::Engine as _;
    let mut body = Vec::new();
    let mut next = 0;
    for frame in frames {
        if frame["type"] == "ingress.data" && frame["invocation"] == invocation {
            assert_eq!(frame["dir"], "request", "{frame}");
            let offset = frame["offset"].as_u64().expect("an offset");
            if gaps {
                assert!(offset >= next, "offsets rise past a loss: {frame}");
            } else {
                assert_eq!(offset, next, "contiguous offsets: {frame}");
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(frame["b64"].as_str().expect("b64"))
                .expect("base64");
            next = offset + bytes.len() as u64;
            body.extend(bytes);
        }
    }
    body
}

/// The `cat` decision frames that arrived between the `ingress.request` of the request to `path`
/// and that request's `ingress.close`, which are the decisions made while it was open.
fn cat_decisions_while_open(frames: &[Value], path: &str) -> Vec<Value> {
    let opened = frames
        .iter()
        .position(|f| f["type"] == "ingress.request" && f["path"] == path)
        .unwrap_or_else(|| panic!("no request to {path}"));
    let invocation = &frames[opened]["invocation"];
    let closed = frames
        .iter()
        .position(|f| f["type"] == "ingress.close" && f["invocation"] == *invocation)
        .unwrap_or_else(|| panic!("the request to {path} never closed"));
    frames[opened..closed]
        .iter()
        .filter(|f| is_decision(f) && field(f, "strands.box.policy.resource") == "cat")
        .cloned()
        .collect()
}

/// The `strands.box.invocation.id` of the stored record that `frame` repeats, found by span.
fn stored_invocation(probed: &Probed, frame: &Value) -> Option<String> {
    let stored = probed
        .stored_records()
        .into_iter()
        .find(|record| record["spanId"] == frame["record"]["spanId"])
        .expect("the frame repeats a stored record");
    stored["attributes"]
        .as_array()
        .and_then(|attributes| {
            attributes
                .iter()
                .find(|pair| pair["key"] == "strands.box.invocation.id")
        })
        .and_then(|pair| pair["value"]["stringValue"].as_str())
        .map(str::to_string)
}

/// **An HTTP ingress relays every byte exactly while it names each request and taps it**: two
/// keep-alive requests with a 4 MiB sized body and a chunked one, a decision made inside one
/// invocation, a decision made while two are open, a pipelined pair and a WebSocket upgrade that
/// each fall back to bytes alone. A decision names the invocation only while one is open, in the
/// stored record and in its feed frame alike.
#[test]
fn an_http_ingress_names_each_request_and_taps_it_byte_for_byte() {
    needs_a_box!("an_http_ingress_names_each_request_and_taps_it_byte_for_byte");
    let (probed, mut keep_alive, running, port) = http_box(
        &[&probe().display().to_string()],
        POLICY,
        "",
        &[
            ("BOX_EXTENSION_PROBE_CAPABILITIES", "[\"feed\",\"ingress\"]"),
            ("BOX_EXTENSION_PROBE_INGRESS", "1"),
        ],
    );

    // Two keep-alive requests: a 4 MiB sized body, then a chunked one.
    let large: Vec<u8> = (0..4 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let sum: u64 = large.iter().map(|&byte| u64::from(byte)).sum();
    let mut first = format!(
        "POST /echo HTTP/1.1\r\nHost: agent\r\nAuthorization: Bearer caller-token\r\n\
         X-Example-Session-Id: s-1\r\nContent-Length: {}\r\n\r\n",
        large.len()
    )
    .into_bytes();
    first.extend_from_slice(&large);
    exchange(
        &mut keep_alive,
        &first,
        &sized(&format!("got {} {sum}", large.len())),
    );
    let chunked = b"POST /echo HTTP/1.1\r\nHost: agent\r\nTransfer-Encoding: chunked\r\n\r\n\
                    4\r\nabcd\r\n3;ext=1\r\nefg\r\n0\r\n\r\n";
    let chunked_sum: u64 = b"abcdefg".iter().map(|&byte| u64::from(byte)).sum();
    exchange(
        &mut keep_alive,
        chunked,
        &sized(&format!("got 7 {chunked_sum}")),
    );
    // A decision inside one invocation, on the same connection.
    exchange(
        &mut keep_alive,
        b"POST /decide HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );

    // A decision while two invocations are open: `/hold` waits until `/release`.
    let mut held = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    {
        use std::io::Write as _;
        held.write_all(b"GET /hold HTTP/1.1\r\nHost: agent\r\n\r\n")
            .expect("write the held request");
    }
    wait_for_frame(&probed, "ingress.request for /hold", |frame| {
        frame["type"] == "ingress.request" && frame["path"] == "/hold"
    });
    let mut second = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut second,
        b"POST /decide?while=held HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );
    let mut release = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut release,
        b"GET /release HTTP/1.1\r\nHost: agent\r\n\r\n",
        &sized("released"),
    );
    exchange(&mut held, b"", &sized("held"));

    // A pipelined pair: both answered exactly, the second relayed as bytes alone.
    let mut pipelined = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut pipelined,
        b"GET /ready?pipelined=1 HTTP/1.1\r\nHost: agent\r\n\r\n\
          POST /echo HTTP/1.1\r\nHost: agent\r\nContent-Length: 3\r\n\r\nxyz",
        &[sized("ready"), sized("got 3 363")].concat(),
    );
    // While it lives, no decision is stamped, so it closes before the requests that follow.
    drop(pipelined);

    // A WebSocket upgrade: after the 101, bytes alone, both ways, exactly.
    let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut socket,
        b"GET /ws HTTP/1.1\r\nHost: agent\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    let frame = b"\x81\x05hello GET / HTTP/1.1\r\n\r\n";
    exchange(&mut socket, frame, frame);
    drop(socket);

    // A refused `h2c` upgrade: the two requests that follow on its connection are not read, so
    // the decisions they cause name no invocation, though the upgrade request is still open.
    let mut refused = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut refused,
        b"GET /ready?h2c=1 HTTP/1.1\r\nHost: agent\r\nConnection: Upgrade, HTTP2-Settings\r\n\
          Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
        &sized("ready"),
    );
    for _ in 0..2 {
        exchange(
            &mut refused,
            b"POST /decide?after=h2c HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
            &sized("decided"),
        );
    }
    drop(refused);

    let mut last = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(&mut last, EXIT.0, EXIT.1);
    drop((keep_alive, held, second, release, last));
    let output = running.finish();
    let messages = stderr(&output);
    assert!(output.status.success(), "{messages}");
    assert!(
        messages.contains("read as HTTP/1.1 with an invocation id per request"),
        "{messages}"
    );
    assert!(
        messages.contains("warning[B0705]: [ingress] a connection to the agent's port 18080"),
        "the pipelined connection is named: {messages}"
    );

    let frames = probed.frames();
    let tapped: Vec<Value> = frames
        .iter()
        .filter(|frame| {
            frame["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("ingress."))
        })
        .cloned()
        .collect();
    let numbers: Vec<u64> = tapped.iter().filter_map(|f| f["seq"].as_u64()).collect();
    assert_eq!(
        numbers,
        (1..=numbers.len() as u64).collect::<Vec<_>>(),
        "every tap frame arrived, numbered in order"
    );
    assert!(tapped.iter().all(|frame| frame["lost"] == 0));
    let requests: Vec<&Value> = tapped
        .iter()
        .filter(|frame| frame["type"] == "ingress.request")
        .collect();
    let invocation_of = |path: &str| -> Vec<String> {
        requests
            .iter()
            .filter(|frame| frame["path"] == path)
            .map(|frame| frame["invocation"].as_str().expect("an id").to_string())
            .collect()
    };
    let echoes = invocation_of("/echo");
    assert_eq!(
        echoes.len(),
        2,
        "the pipelined echo is not read: {requests:#?}"
    );
    let unique: std::collections::BTreeSet<&str> = requests
        .iter()
        .filter_map(|frame| frame["invocation"].as_str())
        .collect();
    assert_eq!(unique.len(), requests.len(), "one id per request");
    assert!(unique.iter().all(|id| id.starts_with("inv-")));

    // The head, with every header of the caller's, `authorization` included.
    let head = requests
        .iter()
        .find(|frame| frame["invocation"] == echoes[0])
        .expect("the first echo");
    assert_eq!(head["method"], "POST");
    assert_eq!(head["headers"]["authorization"], "Bearer caller-token");
    assert_eq!(head["headers"]["x-example-session-id"], "s-1");
    // The request bodies, without their coding, at ordered offsets; no response body is tapped.
    assert!(ingress_body(&tapped, &echoes[0], false) == large);
    assert_eq!(ingress_body(&tapped, &echoes[1], false), b"abcdefg");
    let answer = format!("got {} {sum}", large.len());
    let response = tapped
        .iter()
        .find(|f| f["type"] == "ingress.response" && f["invocation"] == echoes[0].as_str())
        .expect("the first echo's response head");
    assert_eq!(response["status"], 200);
    assert_eq!(
        response["headers"]["content-length"],
        answer.len().to_string()
    );
    // Every invocation closed; the upgraded and the pipelined one say why.
    let socket_invocation = &invocation_of("/ws")[0];
    let pipelined_invocation = &invocation_of("/ready?pipelined=1")[0];
    let refused_invocation = &invocation_of("/ready?h2c=1")[0];
    assert!(
        invocation_of("/decide?after=h2c").is_empty(),
        "nothing after the refused upgrade is read"
    );
    for id in &unique {
        let close = tapped
            .iter()
            .find(|f| f["type"] == "ingress.close" && f["invocation"] == *id)
            .unwrap_or_else(|| panic!("{id} closed"));
        if *id == socket_invocation {
            assert_eq!(close["reason"], "the connection was upgraded");
        } else if *id == pipelined_invocation {
            assert_eq!(
                close["reason"],
                "a request was sent before the one before it was answered"
            );
        } else if *id == refused_invocation {
            assert_eq!(
                close["reason"],
                "an upgrade or CONNECT request was answered without one"
            );
        } else {
            assert!(close.get("reason").is_none(), "{close}");
        }
    }
    assert!(tapped.iter().any(|f| f["type"] == "ingress.response"
        && f["invocation"] == socket_invocation.as_str()
        && f["status"] == 101));

    // Each request's own decisions: the one inside `/decide` names it, the one while `/hold` was
    // also open names none, and so do the two after the refused upgrade. Each stored record
    // carries the stamp its frame carries.
    let decide = invocation_of("/decide")[0].clone();
    for (path, stamps) in [
        ("/decide", vec![Value::String(decide)]),
        ("/decide?while=held", vec![Value::Null]),
        ("/ready?h2c=1", vec![Value::Null, Value::Null]),
    ] {
        let decisions = cat_decisions_while_open(&frames, path);
        let stamped: Vec<Value> = decisions
            .iter()
            .map(|f| field(f, "strands.box.invocation.id"))
            .collect();
        assert_eq!(stamped, stamps, "{path}");
        for decision in &decisions {
            assert_eq!(
                stored_invocation(&probed, decision),
                field(decision, "strands.box.invocation.id")
                    .as_str()
                    .map(str::to_string),
                "{path}: the stored record carries the frame's stamp"
            );
        }
    }

    let stored = std::fs::read_to_string(probed.root().join("private").join("box.toml"))
        .expect("the stored record");
    assert!(stored.contains("version = 48"), "{stored}");
    assert!(stored.contains("protocol = \"http\""), "{stored}");
}

/// **A tap whose reader stalls never slows the relay**: the probe reads no frame while a 96 MiB
/// body passes, which is more than its queue holds, and the request still completes in time. Once
/// the probe reads, a later frame reports the body bytes it lost, and every byte of the body
/// either arrived or was counted.
#[test]
fn a_stalled_tap_reader_loses_ingress_bytes_and_never_slows_the_relay() {
    needs_a_box!("a_stalled_tap_reader_loses_ingress_bytes_and_never_slows_the_relay");
    let stall = fixture::short_temporary_home();
    let reading = stall.path().join("read-now");
    let (probed, mut caller, running, port) = http_box(
        &[&probe().display().to_string()],
        POLICY,
        "",
        &[
            ("BOX_EXTENSION_PROBE_CAPABILITIES", "[\"ingress\"]"),
            ("BOX_EXTENSION_PROBE_INGRESS", "1"),
            ("BOX_EXTENSION_PROBE_MODE", "stall-fd3-until-file"),
            (
                "BOX_EXTENSION_PROBE_STALL_FILE",
                &reading.display().to_string(),
            ),
        ],
    );

    const MIB: usize = 1024 * 1024;
    const BODY: usize = 96 * MIB;
    let block: Vec<u8> = (0..MIB).map(|index| (index % 253) as u8).collect();
    let sum: u64 = block.iter().map(|&byte| u64::from(byte)).sum::<u64>() * (BODY / MIB) as u64;
    // A relay that waited on the tap would fail this test, not hang it.
    caller
        .set_write_timeout(Some(Duration::from_secs(90)))
        .expect("a write timeout");
    let started = Instant::now();
    {
        use std::io::Write as _;
        caller
            .write_all(
                format!("POST /echo HTTP/1.1\r\nHost: agent\r\nContent-Length: {BODY}\r\n\r\n")
                    .as_bytes(),
            )
            .expect("the head");
        for _ in 0..BODY / MIB {
            caller.write_all(&block).expect("a block of the body");
        }
    }
    exchange(&mut caller, b"", &sized(&format!("got {BODY} {sum}")));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(90),
        "the relay kept its pace with a stalled tap: {elapsed:?}"
    );
    // A decision made while the tap's queue is full and its reader still stalls.
    let started = Instant::now();
    exchange(
        &mut caller,
        b"POST /decide HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "a stalled tap never delays a decision: {:?}",
        started.elapsed()
    );

    // The probe reads now; the next request's frames report what was lost.
    std::fs::write(&reading, b"").expect("the signal to read");
    let deadline = Instant::now() + Duration::from_secs(60);
    let lost = loop {
        // Each further request is one more frame that reports any loss left unreported.
        exchange(
            &mut caller,
            b"GET /ready HTTP/1.1\r\nHost: agent\r\n\r\n",
            &sized("ready"),
        );
        if let Some(lost) = probed
            .frames()
            .into_iter()
            .find(|frame| frame["type"] == "ingress.lost")
        {
            break lost;
        }
        assert!(Instant::now() < deadline, "no ingress.lost frame arrived");
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut last = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(&mut last, EXIT.0, EXIT.1);
    drop((caller, last));
    let output = running.finish();
    assert!(output.status.success(), "{}", stderr(&output));

    let frames = probed.frames();
    let invocation = lost["invocation"].as_str().expect("an id");
    let lost_bytes: u64 = frames
        .iter()
        .filter(|f| f["type"] == "ingress.lost" && f["invocation"] == invocation)
        .map(|f| f["bytes"].as_u64().expect("bytes"))
        .sum();
    assert!(lost_bytes > 0, "{lost}");
    let arrived = ingress_body(&frames, invocation, true).len() as u64;
    assert_eq!(
        arrived + lost_bytes,
        BODY as u64,
        "every body byte arrived or was counted as lost"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["lost"].as_u64().is_some_and(|lost| lost > 0)),
        "later frames count the frames dropped before them"
    );
}

/// **The `acme` example names the invocation of each ingress request it taps**, and its audit
/// line for a decision made in that request carries the same id.
#[test]
fn the_acme_example_names_the_invocation_of_each_ingress_request() {
    needs_a_box!("the_acme_example_names_the_invocation_of_each_ingress_request");
    let python = Path::new("/usr/bin/python3");
    if !python.exists() {
        eprintln!(
            "SKIPPED: the_acme_example_names_the_invocation_of_each_ingress_request: no {python:?}"
        );
        return;
    }
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/enterprise-extension/acme");
    let program = example
        .join("acme-audit")
        .canonicalize()
        .expect("the example");
    let policy = std::fs::read_to_string(example.join("policy.dw")).expect("the example policy");
    let audit = fixture::short_temporary_home();
    let log = audit.path().join("audit.log");
    let (_probed, mut caller, running, _) = http_box(
        &["/usr/bin/python3", "-I", &program.display().to_string()],
        &policy,
        "grant = [\"feed\", \"ingress\"]",
        &[("ACME_AUDIT_LOG", &log.display().to_string())],
    );
    exchange(
        &mut caller,
        b"POST /decide HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );
    exchange(&mut caller, EXIT.0, EXIT.1);
    drop(caller);
    let output = running.finish();
    assert!(output.status.success(), "{}", stderr(&output));
    let lines = std::fs::read_to_string(&log).expect("the audit log");
    let invocation = lines
        .lines()
        .find_map(|line| {
            line.strip_prefix("acme-audit ingress invocation=")?
                .strip_suffix(" method=POST path=/decide")
        })
        .unwrap_or_else(|| panic!("the tapped request is audited: {lines}"));
    assert!(invocation.starts_with("inv-"), "{lines}");
    assert!(
        lines
            .lines()
            .any(|line| line.contains(&format!(" invocation={invocation} "))
                && line.ends_with(
                    "verdict=deny enforced=true action=shell:exec resource=cat rule=no-cat"
                )),
        "the decision names the request it was made in: {lines}"
    );
}

/// **An outbound call an inbound request causes carries the request's invocation**: the egress
/// tap stamps from the same registry the HTTP ingress opens requests in.
#[test]
fn an_egress_call_a_request_causes_carries_its_invocation() {
    needs_a_box!("an_egress_call_a_request_causes_carries_its_invocation");
    let service = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the service");
    let service_port = service.local_addr().expect("an address").port();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for stream in service.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|read| read == 1)
            {
                head.push(byte[0]);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let policy = format!(
        r#"
permit(principal, action == Box::Action::"shell:exec", resource);
permit(principal, action == Box::Action::"net:connect", resource)
when {{ context.input.host == "host.box.internal" && context.input.port == {service_port} }};
permit(principal, action == Box::Action::"http:request", resource)
when {{ context.input.host == "host.box.internal" && context.input.port == {service_port} }};
"#
    );
    let tapped = format!("[\"host.box.internal:{service_port}\"]");
    let (probed, mut caller, running, _) = http_box(
        &[&probe().display().to_string()],
        &policy,
        "",
        &[
            (
                "BOX_EXTENSION_PROBE_CAPABILITIES",
                "[\"ingress\",\"egress\"]",
            ),
            ("BOX_EXTENSION_PROBE_INGRESS", "1"),
            ("BOX_EXTENSION_PROBE_EGRESS_HOSTS", &tapped),
        ],
    );
    let path = format!("/call?port={service_port}");
    exchange(
        &mut caller,
        format!("GET {path} HTTP/1.1\r\nHost: agent\r\n\r\n").as_bytes(),
        &sized("HTTP/1.1 200 OK"),
    );
    exchange(&mut caller, EXIT.0, EXIT.1);
    drop(caller);
    let output = running.finish();
    assert!(output.status.success(), "{}", stderr(&output));

    let frames = probed.frames();
    let invocation = frames
        .iter()
        .find(|f| f["type"] == "ingress.request" && f["path"] == path.as_str())
        .map(|f| f["invocation"].clone())
        .unwrap_or_else(|| panic!("the request is tapped: {frames:#?}"));
    let call = frames
        .iter()
        .find(|f| f["type"] == "egress.request")
        .unwrap_or_else(|| panic!("the outbound call is tapped: {frames:#?}"));
    assert_eq!(call["host"], "host.box.internal");
    assert_eq!(call["port"], service_port);
    assert_eq!(
        call["invocation"], invocation,
        "the call names the request that caused it"
    );
    let end = frames
        .iter()
        .find(|f| f["type"] == "egress.end")
        .expect("the exchange ends");
    assert_eq!(end["invocation"], invocation);
    assert_eq!(end["outcome"], "completed");
}

/// **An HTTP ingress stamps decisions in a box with no extension**, and **a connection it can't
/// read turns stamping off box-wide, with a control record as it opens and closes**: the registry
/// is the run's, not the extensions', and a decision made while a pipelined connection is open
/// carries no id, so a record without one says whether stamping was off.
#[test]
fn an_http_ingress_stamps_decisions_with_no_extension() {
    needs_a_box!("an_http_ingress_stamps_decisions_with_no_extension");
    let (configured, mut caller, running, port) = ready_on_free_port(|listen| {
        let configured = fixture::Request::with_config(
            "ingress-alone",
            POLICY,
            &format!(
                "\n[[agent.ingress]]\nlisten = \"127.0.0.1:{listen}\"\n\
                 workload_port = {WORKLOAD_PORT}\nprotocol = \"http\"\n"
            ),
        )
        .top_level("[experimental-features]\ningress = true")
        .expect();
        let mut command = configured.command_for(env!("CARGO_BIN_EXE_box-http-probe"));
        command.arg(WORKLOAD_PORT.to_string());
        (configured, Running::spawn(command))
    });
    exchange(
        &mut caller,
        b"POST /decide HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );
    // A pipelined connection the relay can't follow; both answers back mean the relay read it.
    let mut pipelined = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let ready = b"GET /ready HTTP/1.1\r\nHost: agent\r\n\r\n";
    exchange(
        &mut pipelined,
        &[&ready[..], &ready[..]].concat(),
        &[sized("ready"), sized("ready")].concat(),
    );
    exchange(
        &mut caller,
        b"POST /decide HTTP/1.1\r\nHost: agent\r\nContent-Length: 0\r\n\r\n",
        &sized("decided"),
    );
    drop(pipelined);
    exchange(&mut caller, EXIT.0, EXIT.1);
    drop(caller);
    let output = running.finish();
    assert!(output.status.success(), "{}", stderr(&output));

    let text = std::fs::read_to_string(
        configured
            .root()
            .join("private")
            .join("telemetry")
            .join("records.jsonl"),
    )
    .expect("the stored records");
    let value = |record: &Value, key: &str| -> Option<String> {
        record["attributes"]
            .as_array()?
            .iter()
            .find(|pair| pair["key"] == key)?["value"]["stringValue"]
            .as_str()
            .map(str::to_string)
    };
    let mut stamps = Vec::new();
    let mut unread = Vec::new();
    for line in text.lines() {
        let parsed: Value = serde_json::from_str(line).expect("one OTLP request per line");
        for resource in parsed["resourceLogs"].as_array().into_iter().flatten() {
            for scope in resource["scopeLogs"].as_array().into_iter().flatten() {
                for record in scope["logRecords"].as_array().into_iter().flatten() {
                    if value(record, "strands.box.policy.resource").as_deref() == Some("cat") {
                        stamps.push(value(record, "strands.box.invocation.id"));
                    }
                    let operation = value(record, "strands.box.control.operation");
                    if operation
                        .as_deref()
                        .is_some_and(|operation| operation.starts_with("ingress_unread"))
                    {
                        unread.push((
                            operation,
                            value(record, "strands.box.control.subject"),
                            value(record, "strands.box.control.detail"),
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(stamps.len(), 2, "{text}");
    assert!(
        stamps[0]
            .as_deref()
            .is_some_and(|id| id.starts_with("inv-")),
        "a decision names the request it was made in: {stamps:?}"
    );
    assert_eq!(
        stamps[1], None,
        "no decision is stamped while an unread connection is open"
    );
    let subject = Some(format!("port {WORKLOAD_PORT}"));
    assert_eq!(
        unread,
        [
            (
                Some("ingress_unread".to_string()),
                subject.clone(),
                Some("a request was sent before the one before it was answered".to_string()),
            ),
            (Some("ingress_unread_closed".to_string()), subject, None),
        ],
        "{text}"
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// Context: a withheld inbound header, set by an extension on an egress route.
// ═══════════════════════════════════════════════════════════════════════════════

/// A plain-HTTP service on the operator's loopback that answers `200` and keeps each request head
/// it receives. Answers its port and the heads.
fn head_service() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the service");
    let port = listener.local_addr().expect("an address").port();
    let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = std::sync::Arc::clone(&heads);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            if !head.is_empty() {
                recorded
                    .lock()
                    .expect("the heads")
                    .push(String::from_utf8_lossy(&head).into_owned());
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (port, heads)
}

/// Each value of header `name` in the request `head`, in order.
fn head_values(head: &str, name: &str) -> Vec<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(held, _)| held.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
        .collect()
}

/// Every file under `directory`, recursively.
fn files_under(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => found.extend(files_under(&path)),
            Ok(kind) if kind.is_file() => found.push(path),
            _ => {}
        }
    }
    found
}

/// **A withheld inbound header never reaches the agent, and reaches the route an extension sets
/// it on, and the agent can't forge it there from the box's start**: before `initialized`, the
/// extension declares `txn-token` on `host.box.internal:<port>`. The agent's first call, made
/// before any item exists, sends its own `Txn-Token`, and the service receives none. Behind an
/// ingress that withholds `Txn-Token`, the agent reads every other header of its request. The
/// extension takes each value from `context/needed` and sets it as an item of that invocation,
/// where the agent's call carries its own invocation's value in place of the copy the agent forged.
/// No value appears in any frame, record, box file, or message.
#[test]
fn a_withheld_inbound_header_reaches_its_route_and_never_the_agent() {
    use std::io::Write as _;
    needs_a_box!("a_withheld_inbound_header_reaches_its_route_and_never_the_agent");
    let (service, heads) = head_service();
    let on_service =
        format!("context.input.host == \"host.box.internal\" && context.input.port == {service}");
    let policy = format!(
        "{POLICY}\n\
         permit(principal, action == Box::Action::\"net:connect\", resource) when {{ {on_service} }};\n\
         permit(principal, action == Box::Action::\"http:request\", resource) when {{ {on_service} }};\n"
    );
    let route = format!("host.box.internal:{service}");
    let forward = serde_json::json!({"header": "txn-token", "routes": [route]});
    let sets = serde_json::json!([
        // A header a configured credential places, which no context item may name.
        {"item": {"id": "placed", "header": "X-Api-Key",
                  "scope": {"routes": ["orders.acme.example"]}}},
        // The header the box owns on the service, from the box's start.
        {"item": {"id": "declared", "header": "Txn-Token", "scope": {"routes": [route]}}},
    ]);
    let (probed, mut caller, running, port) = http_box_with(
        &[&probe().display().to_string()],
        &policy,
        "grant = [\"feed\", \"ingress\", \"context\"]\n\
         \n[egress.orders]\ndestinations = [\"orders.acme.example\"]\n\
         secret.ref = \"env://ORDERS_KEY\"\nsecret.header = \"X-Api-Key\"\n",
        &[
            (
                "BOX_EXTENSION_PROBE_CAPABILITIES",
                "[\"feed\",\"ingress\",\"context\"]",
            ),
            ("BOX_EXTENSION_PROBE_INGRESS", "1"),
            ("BOX_EXTENSION_PROBE_FORWARD", &forward.to_string()),
            ("BOX_EXTENSION_PROBE_CONTEXT_SET", &sets.to_string()),
            ("ORDERS_KEY", "orders-key-real-secret"),
        ],
        "withhold = [\"Txn-Token\"]\n",
    );
    let tokens = ["txn-token-one-8a41", "txn-token-two-8a42"];

    // Before any item exists, the agent forges the header on the route: the box strips it.
    let call = format!("/call?port={service}&hdr=txn-token:forged-by-the-agent");
    let mut forged = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    exchange(
        &mut forged,
        format!("GET {call}&before=1 HTTP/1.1\r\nHost: agent\r\n\r\n").as_bytes(),
        &sized("HTTP/1.1 200 OK"),
    );

    // The agent's own view of a request that carried the header: every other header, exactly.
    exchange(
        &mut caller,
        format!(
            "GET /headers HTTP/1.1\r\nHost: agent\r\nTxn-Token: {}\r\nAccept: */*\r\n\r\n",
            tokens[0]
        )
        .as_bytes(),
        &sized("host: agent\naccept: */*\n"),
    );

    // A call in its own invocation: the head first, the body once the extension set the
    // invocation's item, so the agent calls after it.
    caller
        .write_all(
            format!(
                "POST {call} HTTP/1.1\r\nHost: agent\r\nTxn-Token: {}\r\nContent-Length: 1\r\n\r\n",
                tokens[1]
            )
            .as_bytes(),
        )
        .expect("write the head");
    let requested = wait_for_frame(&probed, "the call's ingress.request", |frame| {
        frame["type"] == "ingress.request" && frame["path"] == call.as_str()
    });
    let invocation = requested["invocation"].as_str().expect("an id").to_string();
    let subject = format!("fwd-{invocation}");
    wait_for_frame(&probed, "the item's context_set", |frame| {
        field(frame, "strands.box.control.operation") == "context_set"
            && field(frame, "strands.box.control.subject") == subject.as_str()
    });
    exchange(&mut caller, b"x", &sized("HTTP/1.1 200 OK"));

    // A pipelined pair on a withholding entry: closed before the agent reads either head.
    let pipelined = {
        use std::io::Read as _;
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("a read timeout");
        stream
            .write_all(
                b"GET /ready HTTP/1.1\r\nHost: agent\r\n\r\n\
                  GET /headers HTTP/1.1\r\nHost: agent\r\nTxn-Token: pipelined-token\r\n\r\n",
            )
            .expect("write");
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        reply
    };
    assert!(
        pipelined.is_empty(),
        "{}",
        String::from_utf8_lossy(&pipelined)
    );

    exchange(&mut forged, EXIT.0, EXIT.1);
    drop((caller, forged));
    let output = running.finish();
    assert!(output.status.success(), "{}", stderr(&output));
    let messages = stderr(&output);
    assert!(
        messages.contains(
            "warning[B0706]: [ingress] a connection to the agent's port 18080 is closed, because \
             it withholds request headers and a request was sent before the one before it was \
             answered"
        ),
        "{messages}"
    );
    assert!(
        !messages.contains("[B0705]"),
        "a withholding entry closes rather than relays bytes alone: {messages}"
    );

    // The context item that names the credential's header was refused before the workload ran.
    let refusal = probed
        .control_lines()
        .into_iter()
        .find(|line| line["id"] == 6)
        .expect("the answer to the start-time context/set");
    assert_eq!(refusal["error"]["code"], -33005, "{refusal}");
    assert!(
        refusal["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("placed by a configured credential")),
        "{refusal}"
    );

    // The route: the forged call carried no copy, and the next carried its invocation's value once,
    // never the agent's.
    let heads = heads.lock().expect("the heads").clone();
    let [before, after] = heads.as_slice() else {
        panic!("two calls reached the service: {heads:#?}");
    };
    assert!(head_values(before, "txn-token").is_empty(), "{before}");
    assert!(!before.contains("forged"), "{before}");
    assert_eq!(head_values(after, "txn-token"), [tokens[1]], "{after}");
    assert!(!after.contains("forged"), "{after}");

    // The extension: each value arrived in `context/needed`, and no tap frame holds the header.
    let needed: Vec<Value> = probed
        .control_lines()
        .into_iter()
        .filter(|line| line["method"] == "context/needed")
        .collect();
    let values: Vec<&str> = needed
        .iter()
        .filter_map(|line| line["params"]["inbound"]["txn-token"].as_str())
        .collect();
    assert_eq!(values, tokens, "{needed:#?}");
    assert_eq!(needed[1]["params"]["invocation"], invocation.as_str());
    for frame in probed.frames() {
        if frame["type"] == "ingress.request" {
            assert!(frame["headers"].get("txn-token").is_none(), "{frame}");
        }
    }

    // The records: each withheld header's keyed digest, which the item's digest joins, the
    // provenance the extension stated; no value or plain SHA-256 of one anywhere the box wrote.
    let sha = |value: &str| {
        use sha2::{Digest as _, Sha256};
        let hex: String = Sha256::digest(value.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("sha256:{hex}")
    };
    let records = probed.control_records();
    let withheld: Vec<&ControlEntry> = records
        .iter()
        .filter(|(operation, ..)| operation == "context_withheld")
        .collect();
    assert_eq!(withheld.len(), 2, "{records:#?}");
    for record in &withheld {
        assert!(
            attribute(&record.3, "strands.box.control.digest")
                .is_some_and(|digest| digest.starts_with("hmac-sha256:")),
            "{record:?}"
        );
        assert_eq!(
            attribute(&record.3, "strands.box.control.detail"),
            Some("withheld txn-token; handed to 1 extension")
        );
    }
    let set = records
        .iter()
        .find(|(operation, outcome, held, _)| {
            operation == "context_set" && outcome == "ok" && *held == subject
        })
        .unwrap_or_else(|| panic!("the item's context_set: {records:#?}"));
    assert_eq!(
        attribute(&set.3, "strands.box.control.digest"),
        attribute(&withheld[1].3, "strands.box.control.digest"),
        "the item's digest joins the withheld header it came from"
    );
    assert!(
        attribute(&set.3, "strands.box.control.detail")
            .is_some_and(|detail| detail
                .contains("provenance derived from inbound:txn-token, stated by probe")),
        "{set:?}"
    );
    let telemetry = std::fs::read_to_string(
        probed
            .root()
            .join("private")
            .join("telemetry")
            .join("records.jsonl"),
    )
    .expect("the records");
    for token in tokens {
        assert!(
            !telemetry.contains(&sha(token)),
            "a plain SHA-256 of {token}"
        );
    }
    let record = std::fs::read_to_string(probed.root().join("private").join("box.toml"))
        .expect("the stored record");
    assert!(record.contains("version = 49"), "{record}");
    let mut written = files_under(&probed.root());
    written.push(probed.frames_file());
    for token in tokens {
        for file in &written {
            let bytes = std::fs::read(file).unwrap_or_default();
            assert!(
                !bytes
                    .windows(token.len())
                    .any(|window| window == token.as_bytes()),
                "{} holds {token}",
                file.display()
            );
        }
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(token)
                && !stderr(&output).contains(token),
            "the box's output holds {token}"
        );
    }
}
