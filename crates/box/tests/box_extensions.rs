//! Extensions end to end: a real box, a real workload, and `box-extension-probe` as the host
//! program that speaks the extension protocol.
//!
//! | Promise | Test |
//! |---|---|
//! | A denied action reaches the extension's fd 3 as a decision frame | `an_extension_receives_each_decision_with_its_fields` |
//! | `initialize` grants `feed` and refuses every other capability by name | `an_extension_receives_each_decision_with_its_fields` |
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
        Self::running(&[&probe().display().to_string()], POLICY, script, keys, env)
    }

    /// A box like [`Self::new`]'s whose extension runs `command` under `policy`.
    fn running(
        command: &[&str],
        policy: &str,
        script: &str,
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
            format!("grant = [\"feed\", \"policy\"]\n{keys}")
        };
        let config = format!(
            "name = \"probed\"\nbox_dir = {}\npolicy = \"policy.dw\"\n\n\
             [agent]\ncommand = {}\nworkspace = {}\n\
             env = {{ HOME = {}, TMPDIR = {} }}\n\n\
             [agent.filesystem]\nread = [{}]\nwrite = [{}]\n\n\
             [enterprise-extension.probe]\nprotocol = \"box.extension.v1\"\ncommand = {}\n\
             pass-env = [\"BOX_EXTENSION_PROBE_*\", \"ACME_AUDIT_LOG\"]\n{keys}\n",
            quoted(&root.display().to_string()),
            toml::Value::Array(vec![
                toml::Value::String("/bin/bash".to_string()),
                toml::Value::String("-c".to_string()),
                toml::Value::String(script.to_string()),
            ]),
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
        let child = Command::new(fixture::box_binary())
            .arg("run")
            .arg("--config")
            .arg(self.workspace().join(".strands-box").join("box.toml"))
            .arg("--")
            .env("HOME", self.operator_home())
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .current_dir(self.workspace())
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
        match finished.recv_timeout(RUN_LIMIT) {
            Ok(output) => output.expect("wait for strands-box run"),
            Err(_) => {
                // SAFETY: a signal to the child this test spawned and has not reaped.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                panic!("strands-box run did not finish within {RUN_LIMIT:?}");
            }
        }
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
            "note[B0217]: [enterprise-extension.probe] started; granted: feed, policy; refused: ingress"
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

    // The handshake: `feed` granted, the rest refused, and the box named.
    let control = probed.control_lines();
    let initialized = &control[0]["result"];
    assert_eq!(initialized["protocolVersion"], 1, "{control:?}");
    assert_eq!(
        initialized["granted"],
        serde_json::json!(["feed", "policy"])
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
        ["ingress", "egress", "frobnicate"]
            .map(|capability| (capability, "not supported by this box"))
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
        Some("granted: feed, policy")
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
