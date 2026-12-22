//! An extension that speaks the extension protocol for `box_extensions` and `box_credentials`:
//! `initialize`, one `feed/subscribe`, the taps it is asked for, then `initialized`, each fd 3
//! frame copied to a file, and each approval answered as it is told.
//!
//! | Variable | Says |
//! |---|---|
//! | `BOX_EXTENSION_PROBE_FRAMES` | the file each fd 3 line is appended to |
//! | `BOX_EXTENSION_PROBE_LOG` | the file each line Box writes on stdin is appended to |
//! | `BOX_EXTENSION_PROBE_MODE` | `normal`, `crash` (exit 3 at once), `no-initialized` (never sends it), `stall-fd3` (reads fd 3 only once stdin ends), `stall-fd3-until-file` (reads fd 3 once `BOX_EXTENSION_PROBE_STALL_FILE` exists), `linger` (outlives stdin and fd 3 until killed), or `exit-after-start` (exits once it sent `initialized`) |
//! | `BOX_EXTENSION_PROBE_POLICY` | the JSON parameters of one `policy/set` it sends before `initialized`, when set |
//! | `BOX_EXTENSION_PROBE_CAPABILITIES` | the JSON list `initialize` requests; default `["feed"]` |
//! | `BOX_EXTENSION_PROBE_QUEUE` | the `queue` of the subscription, when set |
//! | `BOX_EXTENSION_PROBE_INGRESS` | when set, `ingress/tap {}` after the subscription |
//! | `BOX_EXTENSION_PROBE_EGRESS_HOSTS` | when set, the JSON list `egress/tap` names after the subscription |
//! | `BOX_EXTENSION_PROBE_CONTEXT_SET` | a JSON list of `context/set` parameters it sends before `initialized`, ids from 6, when set |
//! | `BOX_EXTENSION_PROBE_FORWARD` | a JSON object `{"header", "routes"}`: each `context/needed` that carries that inbound header is answered with a `context/set` of its value on `routes`, for its invocation, with a `derived` provenance |
//! | `BOX_EXTENSION_PROBE_ENV` | the file the probe writes the names of its environment to, when set |
//! | `BOX_EXTENSION_PROBE_PID` | the file the probe writes its process id to once it runs, when set |
//! | `BOX_EXTENSION_PROBE_APPROVE` | how each `approval/request` is answered: `allow`, `deny`, `ignore`, or `exit` (the probe exits); unset ignores each |
//! | `BOX_EXTENSION_PROBE_APPROVE_DELAY_MS` | how long the probe waits before it sends each `allow` or `deny`, when set |

use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::FromRawFd as _;

fn appending(variable: &str) -> File {
    let path = std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is set"));
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap_or_else(|error| panic!("{variable}: {error}"))
}

fn send(line: &str) {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}").expect("write to the box");
    stdout.flush().expect("flush to the box");
}

/// Read one line from the box and keep it in the log; `None` when stdin ended.
fn receive(stdin: &mut impl std::io::BufRead, log: &mut File) -> Option<String> {
    let mut line = String::new();
    if stdin.read_line(&mut line).ok()? == 0 {
        return None;
    }
    log.write_all(line.as_bytes()).expect("log the line");
    Some(line)
}

/// Copy fd 3 to the frames file, one flushed line at a time, until the box ends it.
fn copy_frames(mut frames: File) {
    // SAFETY: the box hands every extension fd 3, and nothing else in this probe owns it.
    let data = unsafe { File::from_raw_fd(3) };
    for line in BufReader::new(data).lines() {
        let Ok(line) = line else { break };
        writeln!(frames, "{line}").expect("keep the frame");
        frames.flush().expect("flush the frame");
    }
}

fn main() {
    if let Some(path) = std::env::var_os("BOX_EXTENSION_PROBE_ENV") {
        let mut names: Vec<String> = std::env::vars_os()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        std::fs::write(path, names.join("\n")).expect("write the environment names");
    }
    let mode = std::env::var("BOX_EXTENSION_PROBE_MODE").unwrap_or_else(|_| "normal".to_string());
    if mode == "crash" {
        std::process::exit(3);
    }
    let capabilities = std::env::var("BOX_EXTENSION_PROBE_CAPABILITIES")
        .unwrap_or_else(|_| "[\"feed\"]".to_string());
    let queue = std::env::var("BOX_EXTENSION_PROBE_QUEUE")
        .map(|queue| format!(",\"queue\":{queue}"))
        .unwrap_or_default();
    let mut log = appending("BOX_EXTENSION_PROBE_LOG");
    let frames = appending("BOX_EXTENSION_PROBE_FRAMES");
    let mut stdin = std::io::stdin().lock();

    send(&format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":1,\
         \"name\":\"probe\",\"capabilities\":{capabilities}}}}}"
    ));
    if receive(&mut stdin, &mut log).is_none() {
        return;
    }
    send(&format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"feed/subscribe\",\"params\":{{\"id\":\"probe\",\
         \"kinds\":[\"decision\",\"control\"]{queue}}}}}"
    ));
    if receive(&mut stdin, &mut log).is_none() {
        return;
    }
    if let Ok(params) = std::env::var("BOX_EXTENSION_PROBE_POLICY") {
        send(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"policy/set\",\"params\":{params}}}"
        ));
        if receive(&mut stdin, &mut log).is_none() {
            return;
        }
    }
    if std::env::var_os("BOX_EXTENSION_PROBE_INGRESS").is_some() {
        send("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ingress/tap\",\"params\":{}}");
        if receive(&mut stdin, &mut log).is_none() {
            return;
        }
    }
    if let Ok(hosts) = std::env::var("BOX_EXTENSION_PROBE_EGRESS_HOSTS") {
        send(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"egress/tap\",\"params\":{{\"hosts\":{hosts}}}}}"
        ));
        if receive(&mut stdin, &mut log).is_none() {
            return;
        }
    }
    if let Ok(sets) = std::env::var("BOX_EXTENSION_PROBE_CONTEXT_SET") {
        let sets: Vec<serde_json::Value> =
            serde_json::from_str(&sets).expect("a JSON list of context/set parameters");
        for (id, params) in (6..).zip(sets) {
            send(
                &serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "context/set",
                                    "params": params})
                .to_string(),
            );
            if receive(&mut stdin, &mut log).is_none() {
                return;
            }
        }
    }
    if mode == "no-initialized" {
        while receive(&mut stdin, &mut log).is_some() {}
        return;
    }
    send("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}");
    if mode == "exit-after-start" {
        std::process::exit(0);
    }
    if let Some(path) = std::env::var_os("BOX_EXTENSION_PROBE_PID") {
        std::fs::write(path, std::process::id().to_string()).expect("write the process id");
    }

    if mode == "linger" {
        // Ignores the end of stdin and fd 3, so only a kill ends it.
        while receive(&mut stdin, &mut log).is_some() {}
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
    if mode == "stall-fd3" {
        while receive(&mut stdin, &mut log).is_some() {}
        copy_frames(frames);
        return;
    }
    if mode == "stall-fd3-until-file" {
        let until = std::env::var_os("BOX_EXTENSION_PROBE_STALL_FILE")
            .expect("BOX_EXTENSION_PROBE_STALL_FILE is set");
        let copying = std::thread::spawn(move || {
            while !std::path::Path::new(&until).exists() {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            copy_frames(frames);
        });
        while receive(&mut stdin, &mut log).is_some() {}
        copying.join().expect("the frame copier");
        return;
    }
    let approve = std::env::var("BOX_EXTENSION_PROBE_APPROVE").ok();
    let copying = std::thread::spawn(move || copy_frames(frames));
    let forward: Option<serde_json::Value> = std::env::var("BOX_EXTENSION_PROBE_FORWARD")
        .ok()
        .map(|forward| serde_json::from_str(&forward).expect("a forward object"));
    let mut sets = 100;
    let mut answers = 200;
    while let Some(line) = receive(&mut stdin, &mut log) {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if message["method"] == "approval/request" {
            let Some(approve) = approve.as_deref() else {
                continue;
            };
            match approve {
                "exit" => std::process::exit(0),
                "allow" | "deny" => {
                    if let Some(delay) = std::env::var("BOX_EXTENSION_PROBE_APPROVE_DELAY_MS")
                        .ok()
                        .and_then(|delay| delay.parse::<u64>().ok())
                    {
                        std::thread::sleep(std::time::Duration::from_millis(delay));
                    }
                    answers += 1;
                    let answer = serde_json::json!({
                        "jsonrpc": "2.0", "id": answers, "method": "approval/answer",
                        "params": {
                            "id": message["params"]["id"], "decision": approve, "approver": "probe",
                        },
                    });
                    send(&answer.to_string());
                }
                _ => {}
            }
            continue;
        }
        let Some(forward) = &forward else { continue };
        if message["method"] != "context/needed" {
            continue;
        }
        let header = forward["header"].as_str().expect("a header to forward");
        let params = &message["params"];
        let Some(value) = params["inbound"][header].as_str() else {
            continue;
        };
        let invocation = params["invocation"].as_str().expect("an invocation");
        sets += 1;
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": sets, "method": "context/set",
            "params": {"item": {
                "id": format!("fwd-{invocation}"),
                "header": header,
                "value": value,
                "scope": {"routes": forward["routes"], "invocation": invocation},
                "provenance": {"kind": "derived", "from": format!("inbound:{header}")},
            }},
        });
        send(&request.to_string());
    }
    copying.join().expect("the frame copier");
}
