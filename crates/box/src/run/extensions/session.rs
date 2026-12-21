//! One running extension: its process, its control channel, its handshake, and its dispatch.
//!
//! | Item | Role |
//! |---|---|
//! | [`Launch`] | how to start one extension |
//! | [`Peer`] | what a capability holds of one extension: its grants, its notifications, its fd 3 |
//! | [`Session`] | the process and the three tasks that serve it |
//! | [`Phase`] | where the handshake is, or why the extension stopped |

use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{mpsc, oneshot, watch};

use super::capability::{Capability, Negotiated, RpcError, code, negotiate};
use super::data::{DATA_DESCRIPTOR, DataChannel, FrameQueue};
use crate::run::contain::supervise::ProcessGroup;

/// The extension protocol version this box speaks.
pub(crate) const PROTOCOL_VERSION: u64 = 1;

/// The lines Box may hold for an extension that does not read its stdin.
const CONTROL_QUEUE: usize = 1024;

/// How long a closed stdout waits for the exit status that names why the extension stopped.
const EXIT_STATUS_WAIT: Duration = Duration::from_millis(500);

/// How to start one extension.
pub(crate) struct Launch {
    /// The `[enterprise-extension.<name>]` name.
    pub(crate) name: String,
    pub(crate) program: PathBuf,
    pub(crate) arguments: Vec<String>,
    /// The whole environment the program starts with, each value wiped when the launch drops.
    pub(crate) environment: Vec<credentials::LaunchVariable>,
    /// The operator's narrowing, or `None` for every capability.
    pub(crate) grant: Option<Vec<String>>,
    pub(crate) required: bool,
    /// The program's SHA-256, as `sha256:` and lowercase hex.
    pub(crate) program_sha256: String,
    /// The checked program, verified again just before the spawn.
    pub(crate) checked: Option<Arc<crate::run::commands::ConfiguredCommand>>,
}

/// What every session of one run answers from.
pub(crate) struct Registry {
    /// The `box` member of the `initialize` answer.
    pub(crate) box_info: Value,
    /// Each capability a module of this box implements.
    pub(crate) capabilities: Vec<Arc<dyn Capability>>,
}

impl Registry {
    fn supports(&self, name: &str) -> bool {
        self.capabilities
            .iter()
            .any(|capability| capability.name() == name)
    }
}

/// Where one extension's handshake is, or why it stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Spawned, and no `initialize` answered yet.
    Starting,
    /// `initialize` answered, and no `initialized` yet.
    Negotiated,
    /// `initialized` received: the extension's start-time work is done.
    Running,
    /// Gone, for the reason held.
    Stopped(String),
}

/// What a capability holds of one extension.
pub(crate) struct Peer {
    name: String,
    negotiated: OnceLock<Negotiated>,
    control: Mutex<Option<mpsc::Sender<String>>>,
    data: Arc<DataChannel>,
}

impl Peer {
    /// The `[enterprise-extension.<name>]` name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The capabilities `initialize` granted, or none before it.
    pub(crate) fn granted(&self) -> &[String] {
        self.negotiated
            .get()
            .map_or(&[], |negotiated| negotiated.granted.as_slice())
    }

    /// The capabilities `initialize` refused, with each reason.
    pub(crate) fn refused(&self) -> &[(String, &'static str)] {
        self.negotiated
            .get()
            .map_or(&[], |negotiated| negotiated.refused.as_slice())
    }

    pub(crate) fn is_granted(&self, capability: &str) -> bool {
        self.granted().iter().any(|granted| granted == capability)
    }

    /// Queue the notification `method` with `params` on the extension's stdin, without waiting;
    /// `false` when the extension's queue is full or its stdin is closed.
    pub(crate) fn notify(&self, method: &str, params: Value) -> bool {
        let line = json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string();
        self.control
            .lock()
            .ok()
            .and_then(|control| control.as_ref().cloned())
            .is_some_and(|control| control.try_send(line).is_ok())
    }

    /// A new bounded queue on the extension's fd 3.
    pub(crate) fn queue(&self, frames: usize) -> FrameQueue {
        self.data.queue(frames)
    }

    /// A new queue on the extension's fd 3 bounded by `frames` and `bytes`.
    pub(crate) fn queue_bounded(&self, frames: usize, bytes: usize) -> FrameQueue {
        self.data.queue_bounded(frames, bytes)
    }

    /// Write what fd 3 holds for up to `grace`, then end it, blocking for at most twice `grace`.
    pub(crate) fn close_data(&self, grace: Duration) {
        self.data.close(grace);
    }

    /// Close the extension's stdin once what is queued on it is written.
    pub(crate) fn close_control(&self) {
        if let Ok(mut control) = self.control.lock() {
            control.take();
        }
    }

    /// Queue one answer line, waiting while the extension does not read its stdin.
    async fn answer(&self, line: String) {
        let control = self
            .control
            .lock()
            .ok()
            .and_then(|control| control.as_ref().cloned());
        if let Some(control) = control {
            let _ = control.send(line).await;
        }
    }

    /// A peer with no process, whose fd 3 the returned stream reads.
    #[cfg(test)]
    pub(crate) fn for_tests(name: &str) -> (Arc<Self>, UnixStream) {
        let (data, reader) = DataChannel::pair().expect("a data channel");
        let peer = Arc::new(Self {
            name: name.to_string(),
            negotiated: OnceLock::new(),
            control: Mutex::new(None),
            data,
        });
        (peer, reader)
    }
}

/// What the tasks of one session share.
struct Shared {
    phase: watch::Sender<Phase>,
    kill: Mutex<Option<oneshot::Sender<()>>>,
    exited: watch::Sender<bool>,
}

impl Shared {
    /// Stop the session for `reason` and end its process, unless it already stopped.
    fn finish(&self, reason: String) -> bool {
        let changed = self.fail(reason);
        if let Some(kill) = self.kill.lock().ok().and_then(|mut kill| kill.take()) {
            let _ = kill.send(());
        }
        changed
    }

    /// Stop the session for `reason`, unless it already stopped, and leave its process to the
    /// path that reports the stop, so it can read the answer that says why.
    fn fail(&self, reason: String) -> bool {
        self.phase.send_if_modified(|phase| {
            if matches!(phase, Phase::Stopped(_)) {
                return false;
            }
            *phase = Phase::Stopped(reason);
            true
        })
    }

    fn phase(&self) -> Phase {
        self.phase.borrow().clone()
    }
}

/// One running extension.
pub(crate) struct Session {
    pub(crate) name: String,
    pub(crate) program_sha256: String,
    peer: Arc<Peer>,
    shared: Arc<Shared>,
    reported: AtomicBool,
}

impl Session {
    /// Start `launch` and the tasks that serve it inside the current Tokio runtime, or say why it
    /// did not start.
    pub(crate) fn spawn(launch: &Launch, registry: Arc<Registry>) -> Result<Arc<Self>, String> {
        if let Some(checked) = &launch.checked {
            checked.verify().map_err(|error| error.to_string())?;
        }
        let (data, extension_end) =
            DataChannel::pair().map_err(|error| format!("its fd 3 could not be made: {error}"))?;
        let mut group = start_process(launch, &extension_end)
            .map_err(|error| format!("{} did not start: {error}", launch.program.display()))?;
        drop(extension_end);
        let (stdin, stdout, stderr) = match group.take_pipes() {
            (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
            _ => return Err("its stdin, stdout, and stderr were not piped".to_string()),
        };
        tokio::spawn(relay_stderr(launch.name.clone(), stderr));
        let (control, lines) = mpsc::channel(CONTROL_QUEUE);
        let peer = Arc::new(Peer {
            name: launch.name.clone(),
            negotiated: OnceLock::new(),
            control: Mutex::new(Some(control)),
            data,
        });
        let (kill, killed) = oneshot::channel();
        let shared = Arc::new(Shared {
            phase: watch::channel(Phase::Starting).0,
            kill: Mutex::new(Some(kill)),
            exited: watch::channel(false).0,
        });
        tokio::spawn(write_lines(stdin, lines));
        tokio::spawn(watch_exit(group, killed, Arc::clone(&shared)));
        tokio::spawn(read_lines(
            stdout,
            Arc::clone(&peer),
            Arc::clone(&shared),
            registry,
            launch.grant.clone(),
        ));
        Ok(Arc::new(Self {
            name: launch.name.clone(),
            program_sha256: launch.program_sha256.clone(),
            peer,
            shared,
            reported: AtomicBool::new(false),
        }))
    }

    pub(crate) fn peer(&self) -> &Arc<Peer> {
        &self.peer
    }

    pub(crate) fn phase(&self) -> Phase {
        self.shared.phase()
    }

    /// Wait until the extension sent `initialized`, or say why it stopped first.
    pub(crate) async fn running(&self) -> Result<(), String> {
        let mut phases = self.shared.phase.subscribe();
        loop {
            let phase = phases.borrow_and_update().clone();
            match phase {
                Phase::Running => return Ok(()),
                Phase::Stopped(reason) => return Err(reason),
                Phase::Starting | Phase::Negotiated => {}
            }
            if phases.changed().await.is_err() {
                return Err("its session ended".to_string());
            }
        }
    }

    /// Wait until the extension stopped, and say why.
    pub(crate) async fn stopped(&self) -> String {
        let mut phases = self.shared.phase.subscribe();
        loop {
            if let Phase::Stopped(reason) = phases.borrow_and_update().clone() {
                return reason;
            }
            if phases.changed().await.is_err() {
                return "its session ended".to_string();
            }
        }
    }

    /// Stop the session for `reason` and end its process, unless it already stopped.
    pub(crate) fn finish(&self, reason: impl Into<String>) -> bool {
        self.shared.finish(reason.into())
    }

    /// Whether the process exited by `until`.
    pub(crate) async fn exited_by(&self, until: tokio::time::Instant) -> bool {
        let mut exited = self.shared.exited.subscribe();
        tokio::time::timeout_at(until, exited.wait_for(|exited| *exited))
            .await
            .is_ok_and(|outcome| outcome.is_ok())
    }

    /// Take the one report of this session's stop; `false` when another path took it.
    pub(crate) fn claim_report(&self) -> bool {
        !self.reported.swap(true, Ordering::SeqCst)
    }
}

/// Start the extension as the leader of its own process group, from `/` with its composed
/// environment: stdin, stdout, and stderr piped, and `extension_end` as fd 3.
fn start_process(launch: &Launch, extension_end: &UnixStream) -> std::io::Result<ProcessGroup> {
    let mut command = tokio::process::Command::new(&launch.program);
    command
        .args(&launch.arguments)
        .current_dir("/")
        .env_clear()
        .envs(launch.environment.iter().map(|variable| variable.pair()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let descriptor = extension_end.as_raw_fd();
    // SAFETY: the closure runs between `fork` and `exec` and calls only `dup2` and `fcntl`, which
    // are async-signal-safe. Standard input and output are already in place when it runs.
    unsafe {
        command.pre_exec(move || place_data_descriptor(descriptor));
    }
    // Its own group, as a supervised workload's, so a terminal signal reaches the box and not the
    // extension, and a stop ends every process the extension started.
    ProcessGroup::spawn_host_program(command)
}

/// The longest line of an extension's stderr the box repeats; the rest of the line is dropped.
const STDERR_LINE: usize = 4096;

/// Repeat each line the extension writes on stderr on the box's own stderr, prefixed with its
/// table, so a workload that owns the terminal holds them as it holds the box's messages.
async fn relay_stderr(name: String, stderr: tokio::process::ChildStderr) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

    let mut lines = tokio::io::BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut bounded = (&mut lines).take(STDERR_LINE as u64);
        match bounded.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') && !skip_line(&mut lines).await {
            return;
        }
        let text: String = String::from_utf8_lossy(&line)
            .trim_end_matches(['\n', '\r'])
            .chars()
            .flat_map(char::escape_default)
            .collect();
        ::diagnostics::diag!(B0902, "[enterprise-extension.{name}] {text}");
    }
}

/// Drop the rest of an over-long line without holding it; `false` once the stream ends or fails.
async fn skip_line(lines: &mut tokio::io::BufReader<tokio::process::ChildStderr>) -> bool {
    use tokio::io::AsyncBufReadExt as _;

    loop {
        let (found, length) = match lines.fill_buf().await {
            Ok([]) | Err(_) => return false,
            Ok(buffered) => match buffered.iter().position(|byte| *byte == b'\n') {
                Some(end) => (true, end + 1),
                None => (false, buffered.len()),
            },
        };
        lines.consume(length);
        if found {
            return true;
        }
    }
}

/// Put `descriptor` at fd 3 of the child, open across `exec`.
fn place_data_descriptor(descriptor: RawFd) -> std::io::Result<()> {
    // SAFETY: both calls take plain descriptors and touch no memory.
    let result = unsafe {
        if descriptor == DATA_DESCRIPTOR {
            // A `dup2` onto itself keeps close-on-exec, so clear the flag instead.
            libc::fcntl(descriptor, libc::F_SETFD, 0)
        } else {
            libc::dup2(descriptor, DATA_DESCRIPTOR)
        }
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Write each line to the extension's stdin, and close it when the channel closes.
async fn write_lines(mut stdin: tokio::process::ChildStdin, mut lines: mpsc::Receiver<String>) {
    while let Some(line) = lines.recv().await {
        let written = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await;
        if written.is_err() {
            break;
        }
    }
}

/// Wait for the extension to exit, or end its group when the session asks; either way, end every
/// process it left behind before the session counts as exited.
async fn watch_exit(mut group: ProcessGroup, killed: oneshot::Receiver<()>, shared: Arc<Shared>) {
    let status = tokio::select! {
        status = group.wait() => status,
        _ = killed => group.stop().await,
    };
    let reason = match status {
        Ok(status) => format!("it exited ({status})"),
        Err(error) => format!("it could not be waited for: {error}"),
    };
    shared.fail(reason);
    let _ = group.release().await;
    shared.exited.send_replace(true);
}

/// Read each line the extension writes, and answer it, until its stdout ends or it breaks the
/// protocol.
async fn read_lines(
    stdout: tokio::process::ChildStdout,
    peer: Arc<Peer>,
    shared: Arc<Shared>,
    registry: Arc<Registry>,
    grant: Option<Vec<String>>,
) {
    let mut stdout = tokio::io::BufReader::new(stdout);
    let mut frame = Vec::new();
    loop {
        frame.clear();
        let read =
            crate::run::broker::mcp::read_line_frame(&mut stdout, &mut frame, "the extension")
                .await;
        match read {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && frame.is_empty() => {
                if shared.phase() != Phase::Running {
                    // An exit closes stdout first, and its status says more.
                    let mut phases = shared.phase.subscribe();
                    let _ = tokio::time::timeout(
                        EXIT_STATUS_WAIT,
                        phases.wait_for(|phase| matches!(phase, Phase::Stopped(_))),
                    )
                    .await;
                    shared.fail("it closed its stdout before it sent `initialized`".to_string());
                }
                return;
            }
            Err(error) => {
                shared.fail(format!("it broke the protocol: {error}"));
                return;
            }
        }
        let outcome = answer_line(&frame, &peer, &shared, &registry, grant.as_deref()).await;
        if let Err(reason) = outcome {
            shared.fail(format!("it broke the protocol: {reason}"));
            return;
        }
    }
}

/// One message the extension sent, as Box reads it.
enum Message {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
    },
    Response,
}

/// Read `line` as one JSON-RPC 2.0 message.
fn parse(line: &[u8]) -> Result<Message, RpcError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| RpcError::new(code::PARSE_ERROR, "the line is not UTF-8"))?;
    let text = crate::run::broker::mcp::single_line(text).map_err(|_| {
        RpcError::new(
            code::INVALID_REQUEST,
            "a line with a carriage return before its end is refused: a message is one line",
        )
    })?;
    let value: Value = serde_json::from_str(text).map_err(|error| {
        RpcError::new(code::PARSE_ERROR, format!("the line is not JSON: {error}"))
    })?;
    let invalid = |reason: &str| RpcError::new(code::INVALID_REQUEST, reason.to_string());
    let Value::Object(mut message) = value else {
        return Err(invalid("a message is one JSON-RPC 2.0 object"));
    };
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid("a message declares `\"jsonrpc\": \"2.0\"`"));
    }
    let id = message.remove("id");
    match message.remove("method") {
        Some(Value::String(method)) => {
            let params = message.remove("params").unwrap_or(Value::Null);
            match id {
                None => Ok(Message::Notification { method }),
                Some(id @ (Value::String(_) | Value::Number(_))) => {
                    Ok(Message::Request { id, method, params })
                }
                Some(_) => Err(invalid("a request id is a string or a number")),
            }
        }
        Some(_) => Err(invalid("a method is a string")),
        None if id.is_some()
            && (message.contains_key("result") || message.contains_key("error")) =>
        {
            Ok(Message::Response)
        }
        None => Err(invalid("a message names a method, or answers a request")),
    }
}

/// Answer one line, or name the protocol break that ends the extension.
async fn answer_line(
    line: &[u8],
    peer: &Arc<Peer>,
    shared: &Shared,
    registry: &Registry,
    grant: Option<&[String]>,
) -> Result<(), String> {
    let running = shared.phase() == Phase::Running;
    let message = match parse(line) {
        Ok(message) => message,
        Err(error) => {
            peer.answer(response(&Value::Null, Err(error.clone())))
                .await;
            return if running { Ok(()) } else { Err(error.message) };
        }
    };
    match message {
        // This box sends no request, so an answer has nothing to resolve.
        Message::Response => Ok(()),
        Message::Notification { method } if method == "initialized" => match shared.phase() {
            Phase::Negotiated => {
                shared.phase.send_replace(Phase::Running);
                Ok(())
            }
            Phase::Starting => Err("it sent `initialized` before `initialize`".to_string()),
            Phase::Running | Phase::Stopped(_) => Ok(()),
        },
        // A notification this box does not know asks for nothing.
        Message::Notification { .. } => Ok(()),
        Message::Request { id, method, params } if method == "initialize" => {
            if shared.phase() != Phase::Starting {
                peer.answer(response(
                    &id,
                    Err(RpcError::new(
                        code::INVALID_REQUEST,
                        "`initialize` is answered once",
                    )),
                ))
                .await;
                return Ok(());
            }
            match initialize(&params, registry, grant) {
                Ok((answer, negotiated)) => {
                    let _ = peer.negotiated.set(negotiated);
                    shared.phase.send_replace(Phase::Negotiated);
                    peer.answer(response(&id, Ok(answer))).await;
                    Ok(())
                }
                Err(error) => {
                    let reason = error.message.clone();
                    peer.answer(response(&id, Err(error))).await;
                    Err(reason)
                }
            }
        }
        Message::Request { id, .. } if shared.phase() == Phase::Starting => {
            peer.answer(response(
                &id,
                Err(RpcError::new(
                    code::INVALID_REQUEST,
                    "send `initialize` before any other request",
                )),
            ))
            .await;
            Ok(())
        }
        Message::Request { id, method, params } => {
            let answer = dispatch(peer, registry, &method, params).await;
            peer.answer(response(&id, answer)).await;
            Ok(())
        }
    }
}

/// Route one request to the capability whose method it names, once that capability is granted.
async fn dispatch(
    peer: &Arc<Peer>,
    registry: &Registry,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let Some(capability) = registry
        .capabilities
        .iter()
        .find(|capability| capability.answers(method))
    else {
        return Err(RpcError::new(
            code::METHOD_NOT_FOUND,
            format!("this box answers no method `{method}`"),
        ));
    };
    if !peer.is_granted(capability.name()) {
        return Err(RpcError::new(
            code::NOT_GRANTED,
            format!(
                "`{method}` belongs to the capability `{}`, which this extension was not granted",
                capability.name()
            ),
        ));
    }
    capability.call(peer, method, params).await
}

/// The parameters of `initialize`, checked.
fn requested(params: &Value) -> Result<Vec<String>, RpcError> {
    let version = params.get("protocolVersion").and_then(Value::as_u64);
    if version != Some(PROTOCOL_VERSION) {
        return Err(RpcError::invalid_params(format!(
            "initialize: `protocolVersion` {} is not supported; this box speaks {PROTOCOL_VERSION}",
            params.get("protocolVersion").unwrap_or(&Value::Null)
        )));
    }
    match params.get("capabilities") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(names)) => names
            .iter()
            .map(|name| {
                name.as_str().map(str::to_string).ok_or_else(|| {
                    RpcError::invalid_params("initialize: each capability is a string")
                })
            })
            .collect(),
        Some(_) => Err(RpcError::invalid_params(
            "initialize: `capabilities` is a list of names",
        )),
    }
}

/// The answer to `initialize`, with what it grants and refuses: the version, the grants and
/// refusals, and the box.
fn initialize(
    params: &Value,
    registry: &Registry,
    grant: Option<&[String]>,
) -> Result<(Value, Negotiated), RpcError> {
    let requested = requested(params)?;
    let negotiated = negotiate(&requested, |name| registry.supports(name), grant);
    let refused: Vec<Value> = negotiated
        .refused
        .iter()
        .map(|(capability, reason)| json!({"capability": capability, "reason": reason}))
        .collect();
    let answer = json!({
        "protocolVersion": PROTOCOL_VERSION,
        "granted": negotiated.granted,
        "refused": refused,
        "box": registry.box_info,
    });
    Ok((answer, negotiated))
}

/// One response line.
fn response(id: &Value, answer: Result<Value, RpcError>) -> String {
    match answer {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error.to_value()}),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_read_as_a_request_a_notification_or_a_response() {
        let request = parse(br#"{"jsonrpc":"2.0","id":1,"method":"feed/subscribe","params":{}}"#)
            .expect("a request");
        assert!(
            matches!(request, Message::Request { ref method, .. } if method == "feed/subscribe")
        );
        let notification =
            parse(b"{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}\r\n").expect("a notification");
        assert!(
            matches!(notification, Message::Notification { ref method } if method == "initialized")
        );
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","id":"a","result":{}}"#),
            Ok(Message::Response)
        ));
    }

    #[test]
    fn a_line_that_is_no_message_is_refused_with_its_code() {
        for (line, expected) in [
            (&b"not json"[..], code::PARSE_ERROR),
            (b"\xff\xfe", code::PARSE_ERROR),
            (
                b"{\"jsonrpc\":\"2.0\",\r\"method\":\"x\"}",
                code::INVALID_REQUEST,
            ),
            (b"[]", code::INVALID_REQUEST),
            (b"{\"method\":\"x\"}", code::INVALID_REQUEST),
            (b"{\"jsonrpc\":\"2.0\",\"method\":7}", code::INVALID_REQUEST),
            (
                b"{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"x\"}",
                code::INVALID_REQUEST,
            ),
            (b"{\"jsonrpc\":\"2.0\",\"id\":1}", code::INVALID_REQUEST),
        ] {
            let error = parse(line)
                .err()
                .unwrap_or_else(|| panic!("{line:?} is refused"));
            assert_eq!(error.code, expected, "{line:?}: {error:?}");
        }
    }

    fn registry() -> Registry {
        Registry {
            box_info: json!({"id": "box-0123456789abcdef", "name": "demo", "version": "0.1.0"}),
            capabilities: vec![Arc::new(super::super::feed::Feed::default())],
        }
    }

    #[test]
    fn initialize_grants_feed_and_refuses_every_other_capability_as_unsupported() {
        let (answer, negotiated) = initialize(
            &json!({"protocolVersion": 1, "name": "audit", "capabilities": ["feed", "policy", "ingress", "egress", "frobnicate"]}),
            &registry(),
            None,
        )
        .expect("answered");
        assert_eq!(negotiated.granted, ["feed"]);
        assert_eq!(answer["protocolVersion"], 1);
        assert_eq!(answer["granted"], json!(["feed"]));
        let refused = answer["refused"].as_array().expect("a list");
        assert_eq!(refused.len(), 4);
        assert!(
            refused
                .iter()
                .all(|entry| entry["reason"] == "not supported by this box"),
            "{refused:?}"
        );
        assert_eq!(answer["box"]["name"], "demo");
    }

    #[test]
    fn initialize_refuses_another_protocol_version() {
        for params in [
            json!({"protocolVersion": 2, "capabilities": []}),
            json!({"capabilities": []}),
            json!({"protocolVersion": "1"}),
        ] {
            let error = initialize(&params, &registry(), None).expect_err("refused");
            assert_eq!(error.code, code::INVALID_PARAMS);
            assert!(
                error.message.contains("this box speaks 1"),
                "{}",
                error.message
            );
        }
    }

    #[test]
    fn the_operators_grant_reaches_the_initialize_answer() {
        let (answer, _) = initialize(
            &json!({"protocolVersion": 1, "capabilities": ["feed"]}),
            &registry(),
            Some(&[]),
        )
        .expect("answered");
        assert_eq!(answer["granted"], json!([]));
        assert_eq!(
            answer["refused"][0]["reason"],
            "not granted by the operator"
        );
    }
}
