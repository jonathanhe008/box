use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::http::{Forward, Watcher};
use crate::workload::ConnectError;
use crate::{IngressConfig, IngressError};

/// A running inbound relay. Dropping it stops accepting.
#[derive(Debug)]
pub struct Ingress {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// How long the relay waits after an `accept` error, such as no descriptor left, before it accepts
/// again.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);

impl Ingress {
    /// Relay each caller to the workload, on the current Tokio runtime, until dropped.
    pub fn start(config: IngressConfig) -> Result<Self, IngressError> {
        let IngressConfig {
            source,
            workload,
            connection_limit,
            http,
            withhold,
        } = config;
        if let Some(withhold) = &withhold {
            if http.is_none() {
                return Err(IngressError::Withhold(
                    "a relay withholds headers only when it reads HTTP".to_string(),
                ));
            }
            if let Some(name) = withhold
                .names
                .iter()
                .find(|name| !crate::config::may_withhold(name))
            {
                return Err(IngressError::Withhold(format!(
                    "`{name}` frames or routes the request, so the agent must read it"
                )));
            }
        }
        let withhold = withhold.map(Arc::new);
        let mut callers = source.open()?;
        let workload = Arc::new(workload);
        let permits = Arc::new(tokio::sync::Semaphore::new(connection_limit));
        let refusing = Arc::new(AtomicBool::new(false));
        let (shutdown, mut cancelled) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = &mut cancelled => return,
                    permit = Arc::clone(&permits).acquire_owned() => permit,
                };
                let Ok(permit) = permit else { return };
                let accepted = tokio::select! {
                    biased;
                    _ = &mut cancelled => return,
                    accepted = callers.next() => accepted,
                };
                let mut caller = match accepted {
                    Ok(caller) => caller,
                    Err(error) => {
                        drop(permit);
                        diagnostics::diag!(
                            B0702,
                            "[ingress] accepting a caller failed: {error}; retrying in {} s",
                            ACCEPT_BACKOFF.as_secs()
                        );
                        tokio::select! {
                            biased;
                            _ = &mut cancelled => return,
                            () = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                        }
                    }
                };
                let workload = Arc::clone(&workload);
                let refusing = Arc::clone(&refusing);
                let http = http.clone();
                let withhold = withhold.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // A caller the workload cannot take sees a closed connection, and retries.
                    let mut connection = match workload.connect().await {
                        Ok(connection) => {
                            refusing.store(false, Ordering::Relaxed);
                            connection
                        }
                        Err(error) => {
                            if !refusing.swap(true, Ordering::Relaxed) {
                                diagnostics::diag!(
                                    B0703,
                                    "[ingress] {}",
                                    refusal(&error, workload.port())
                                );
                            }
                            return;
                        }
                    };
                    match http {
                        None => {
                            let _ =
                                tokio::io::copy_bidirectional(&mut caller, &mut connection).await;
                        }
                        Some(http) => {
                            let watcher =
                                Watcher::new(workload.port(), http.invocations, http.tap, withhold);
                            relay_watched(&mut caller, &mut connection, watcher).await;
                        }
                    }
                });
            }
        });
        Ok(Self {
            shutdown: Some(shutdown),
            task: Some(task),
        })
    }
}

/// The bytes one read of an HTTP-mode relay takes at most.
const WATCHED_READ_BYTES: usize = 16 * 1024;

/// Relay `caller` and `workload` both ways until either fails or both end, as
/// `copy_bidirectional` does, while `watcher` reads each chunk before it is written and says what
/// is written for the caller's; a watcher that ends the connection ends both ways.
async fn relay_watched(
    caller: &mut tokio::net::TcpStream,
    workload: &mut tokio::net::TcpStream,
    watcher: Watcher,
) {
    let watcher = std::sync::Mutex::new(watcher);
    let (caller_read, caller_write) = caller.split();
    let (workload_read, workload_write) = workload.split();
    let requests = pump(
        caller_read,
        workload_write,
        |chunk, out| match watcher.lock() {
            Ok(mut watcher) => watcher.forward(chunk, out),
            // A watcher that cannot be read cannot say what to withhold.
            Err(_) => Forward::Close,
        },
        || {},
    );
    let responses = pump(
        workload_read,
        caller_write,
        |chunk, _| {
            if let Ok(mut watcher) = watcher.lock() {
                watcher.responded(chunk);
            }
            Forward::Same
        },
        || {
            if let Ok(mut watcher) = watcher.lock() {
                watcher.response_ended();
            }
        },
    );
    let _ = tokio::try_join!(requests, responses);
    if let Ok(mut watcher) = watcher.lock() {
        watcher.closed();
    }
}

/// Copy `from` to `to` until `from` ends, then end `to`'s writing. `read` sees each chunk before
/// it is written and says what is written in its place: the chunk, what it put in its buffer, or
/// nothing, which ends both ways. `ended` runs once `from` ends.
async fn pump(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    mut read: impl FnMut(&[u8], &mut Vec<u8>) -> Forward,
    ended: impl FnOnce(),
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut buffer = vec![0u8; WATCHED_READ_BYTES];
    let mut rewritten = Vec::new();
    loop {
        let count = from.read(&mut buffer).await?;
        if count == 0 {
            ended();
            return to.shutdown().await;
        }
        rewritten.clear();
        match read(&buffer[..count], &mut rewritten) {
            Forward::Same => to.write_all(&buffer[..count]).await?,
            Forward::Rewritten => to.write_all(&rewritten).await?,
            Forward::Close => {
                return Err(std::io::Error::other(
                    "the connection withholds headers and can no longer be read",
                ));
            }
        }
    }
}

/// What a caller's closed connection means, said once until a caller is served again.
fn refusal(error: &ConnectError, port: u16) -> String {
    match error {
        ConnectError::NotReady => format!(
            "nothing accepts on the agent's port {port} on 127.0.0.1; callers are closed until \
             it does"
        ),
        ConnectError::Fatal => {
            "the channel to the agent's sandbox is closed; every caller is closed".to_string()
        }
    }
}

impl Drop for Ingress {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::{IngressConfig, Source, Workload};

    use super::Ingress;

    /// A workload that answers each connection with its request, uppercased.
    fn uppercase_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind workload");
        let port = listener.local_addr().expect("address").port();
        std::thread::spawn(move || serve_uppercase(listener));
        port
    }

    fn serve_uppercase(listener: std::net::TcpListener) {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { continue };
            let mut buffer = [0u8; 64];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let reply = String::from_utf8_lossy(&buffer[..read]).to_uppercase();
            let _ = stream.write_all(reply.as_bytes());
        }
    }

    #[cfg(target_os = "linux")]
    fn workload_at(port: u16, refusals: usize) -> Workload {
        use crate::workload::fake_pid_one::{Answer, fake_pid_one};
        let mut answers = vec![Answer::Refuse; refusals];
        answers.extend([Answer::Socket; 8]);
        Workload::in_namespace(fake_pid_one(answers), port).expect("workload")
    }

    #[cfg(target_os = "macos")]
    fn workload_at(port: u16, _refusals: usize) -> Workload {
        Workload::loopback(port)
    }

    fn start(workload: Workload) -> (Ingress, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let ingress =
            Ingress::start(IngressConfig::new(Source::tcp(listener), workload)).expect("start");
        (ingress, port)
    }

    /// Send `request` as a caller, and return what came back before the relay closed.
    async fn call(port: u16, request: &'static [u8]) -> Vec<u8> {
        let exchange = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            caller.write_all(request).expect("write");
            let mut reply = Vec::new();
            let _ = caller.read_to_end(&mut reply);
            reply
        });
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("the relay answers rather than hangs")
            .expect("the caller thread does not panic")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_to_the_workload_has_tcp_nodelay_set() {
        let connection = workload_at(uppercase_server(), 0)
            .connect()
            .await
            .expect("connect");
        assert!(
            connection.nodelay().expect("nodelay"),
            "Nagle's algorithm is off on the connection to the workload"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_reaches_the_workload_and_its_reply_comes_back() {
        let (_ingress, port) = start(workload_at(uppercase_server(), 0));
        assert_eq!(call(port, b"ping").await, b"PING");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_the_workload_cannot_take_is_closed_and_the_next_one_is_served() {
        let (_ingress, port) = start(workload_at(uppercase_server(), 1));
        assert_eq!(
            call(port, b"early").await,
            b"",
            "the refused caller sees a close"
        );
        assert_eq!(call(port, b"later").await, b"LATER");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_the_workload_cannot_take_is_closed_and_the_next_one_is_served() {
        let unused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let workload_port = unused.local_addr().expect("address").port();
        drop(unused);
        let (_ingress, port) = start(workload_at(workload_port, 0));
        assert_eq!(
            call(port, b"early").await,
            b"",
            "the refused caller sees a close"
        );

        let listener = std::net::TcpListener::bind(("127.0.0.1", workload_port)).expect("rebind");
        std::thread::spawn(move || serve_uppercase(listener));
        assert_eq!(call(port, b"later").await, b"LATER");
    }

    /// A workload that holds each connection open until the caller closes it.
    fn holding_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind workload");
        let port = listener.local_addr().expect("address").port();
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { continue };
                std::thread::spawn(move || {
                    let mut sink = [0u8; 64];
                    while stream.read(&mut sink).is_ok_and(|read| read > 0) {}
                });
            }
        });
        port
    }

    /// A workload that serves each connection on its own thread, and counts the connections that
    /// reach it.
    fn counting_server() -> (u16, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind workload");
        let port = listener.local_addr().expect("address").port();
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reached);
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 64];
                    let read = stream.read(&mut buffer).unwrap_or(0);
                    let reply = String::from_utf8_lossy(&buffer[..read]).to_uppercase();
                    let _ = stream.write_all(reply.as_bytes());
                });
            }
        });
        (port, reached)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_beyond_the_limit_waits_until_one_closes() {
        let (workload_port, reached) = counting_server();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let config = IngressConfig::new(Source::tcp(listener), workload_at(workload_port, 0))
            .connection_limit(1);
        let _ingress = Ingress::start(config).expect("start");
        let holder = std::net::TcpStream::connect(("127.0.0.1", port)).expect("first caller");
        tokio::time::timeout(Duration::from_secs(5), async {
            while reached.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the first caller reaches the workload");

        let second = tokio::spawn(call(port, b"next"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            reached.load(Ordering::SeqCst),
            1,
            "a caller beyond the limit does not reach the workload"
        );
        assert!(
            !second.is_finished(),
            "a caller beyond the limit is not served yet"
        );
        drop(holder);
        assert_eq!(second.await.expect("the second caller"), b"NEXT");
        assert_eq!(reached.load(Ordering::SeqCst), 2);
    }

    /// The CPU time this process has used.
    fn cpu_time() -> Duration {
        // SAFETY: `getrusage` writes one `rusage` into the local.
        let usage = unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
            usage
        };
        let time = |value: libc::timeval| {
            Duration::from_secs(value.tv_sec as u64) + Duration::from_micros(value.tv_usec as u64)
        };
        time(usage.ru_utime) + time(usage.ru_stime)
    }

    /// The workload port the parent passes to `exhausted_descriptor_limit_child`.
    const WORKLOAD_PORT: &str = "INGRESS_TEST_WORKLOAD_PORT";

    /// Run in a child process with a low descriptor limit, while the parent holds more callers open
    /// than that limit allows: the relay must not spin.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run by an_exhausted_descriptor_limit_does_not_spin, in its own process"]
    async fn exhausted_descriptor_limit_child() {
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: `setrlimit` reads one `rlimit` from the local; this process is the test's child.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let workload_port = std::env::var(WORKLOAD_PORT)
            .expect("the parent passes the workload port")
            .parse()
            .expect("a port");
        let config = IngressConfig::new(Source::tcp(listener), workload_at(workload_port, 0))
            .connection_limit(1_000);
        let _ingress = Ingress::start(config).expect("start");
        // Every descriptor left is taken, so `accept` fails while the parent's callers wait in the
        // queue.
        let mut taken = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            taken.push(file);
        }
        println!("PORT={port}");
        std::io::Write::flush(&mut std::io::stdout()).expect("flush");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = cpu_time();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let used = cpu_time() - before;
        drop(taken);
        assert!(
            used < Duration::from_millis(500),
            "the relay used {used:?} of CPU in 3 s"
        );
    }

    #[test]
    fn an_exhausted_descriptor_limit_does_not_spin() {
        use std::io::BufRead as _;
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "relay::tests::exhausted_descriptor_limit_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(WORKLOAD_PORT, holding_server().to_string())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the child runs");
        let mut lines = std::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let port = lines
            .by_ref()
            .map_while(Result::ok)
            .find_map(|line| {
                line.split_once("PORT=")
                    .map(|(_, port)| port.trim().parse::<u16>())
            })
            .expect("the child prints its port")
            .expect("a port");
        let callers = (0..20)
            .filter_map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).ok())
            .collect::<Vec<_>>();
        assert!(!callers.is_empty(), "no caller connected");
        let rest = lines.map_while(Result::ok).collect::<Vec<_>>().join("\n");
        let output = child.wait_with_output().expect("the child exits");
        drop(callers);
        assert!(
            output.status.success(),
            "{rest}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A workload that, for each `(bytes, piece)` of `script`, reads until it holds `bytes` bytes in
    /// all and then writes `piece` once `go` lets it, and answers what it received.
    fn scripted_server(
        script: Vec<(usize, Vec<u8>)>,
        go: std::sync::mpsc::Receiver<()>,
    ) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind workload");
        let port = listener.local_addr().expect("address").port();
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("the relay connects");
            let mut received = Vec::new();
            let mut buffer = [0u8; 16 * 1024];
            for (expect, piece) in script {
                while received.len() < expect {
                    let read = stream.read(&mut buffer).expect("read");
                    if read == 0 {
                        break;
                    }
                    received.extend_from_slice(&buffer[..read]);
                }
                if go.recv().is_err() {
                    break;
                }
                stream.write_all(&piece).expect("write");
            }
            received
        });
        (port, served)
    }

    /// A script that reads all of `request`, then writes each piece of `reply`.
    fn after(request: &[u8], reply: Vec<Vec<u8>>) -> Vec<(usize, Vec<u8>)> {
        reply
            .into_iter()
            .map(|piece| (request.len(), piece))
            .collect()
    }

    fn start_http(workload: Workload) -> (Ingress, u16, Arc<crate::http::tests::Recorder>) {
        start_http_in(workload, Arc::new(crate::Invocations::new()))
    }

    /// [`start_http`], opening each request in `invocations`.
    fn start_http_in(
        workload: Workload,
        invocations: Arc<crate::Invocations>,
    ) -> (Ingress, u16, Arc<crate::http::tests::Recorder>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let recorder = Arc::new(crate::http::tests::Recorder::default());
        let tap: Arc<dyn crate::Tap> = recorder.clone();
        let config =
            IngressConfig::new(Source::tcp(listener), workload).http(invocations, Some(tap));
        (Ingress::start(config).expect("start"), port, recorder)
    }

    /// **Each edge the reader follows or stops at is relayed byte for byte**: an interim `1xx`, a
    /// `HEAD`, a `204`, a `304`, bytes that are not HTTP, a `CONNECT` tunnel, and a `101` no
    /// upgrade asked for, each with the statuses the tap saw and the reason its close names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_edge_of_the_reader_is_relayed_byte_for_byte() {
        type Case = (
            &'static [u8],
            &'static [u8],
            &'static [u16],
            Option<&'static str>,
        );
        let cases: [Case; 7] = [
            (
                b"POST /a HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\nx",
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                &[200],
                None,
            ),
            (
                b"HEAD /a HTTP/1.1\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
                &[200],
                None,
            ),
            (
                b"DELETE /a HTTP/1.1\r\n\r\n",
                b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
                &[204],
                None,
            ),
            (
                b"GET /a HTTP/1.1\r\nIf-None-Match: \"x\"\r\n\r\n",
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
                &[304],
                None,
            ),
            (
                b"\x16\x03\x01\x00\x05hello GET / HTTP/1.1\r\n\r\n",
                b"\x15\x03\x01\x00\x02\x02\x28",
                &[],
                None,
            ),
            (
                b"CONNECT example.com:443 HTTP/1.1\r\n\r\n\x16\x03\x01\x00\x01\x01",
                b"HTTP/1.1 200 Connection Established\r\n\r\n\x16\x03\x03\x00\x01\x02",
                &[200],
                Some("the connection became a CONNECT tunnel"),
            ),
            (
                b"GET /a HTTP/1.1\r\n\r\n",
                b"HTTP/1.1 101 Switching Protocols\r\n\r\n\x81\x00",
                &[101],
                Some("a 101 answered a request that asked for no upgrade"),
            ),
        ];
        for (request, reply, statuses, reason) in cases {
            let (go, gate) = std::sync::mpsc::channel();
            go.send(()).expect("the answer");
            let (workload_port, served) =
                scripted_server(after(request, vec![reply.to_vec()]), gate);
            let (_ingress, port, recorder) = start_http(workload_at(workload_port, 0));
            let caption = String::from_utf8_lossy(request).into_owned();
            assert_eq!(
                send_in_pieces(port, request.to_vec(), 3).await,
                reply,
                "{caption}"
            );
            assert_eq!(served.join().expect("the workload"), request, "{caption}");
            assert_eq!(recorder.statuses(), statuses, "{caption}");
            // A tunnel's close comes once the relay has seen both sides end.
            let closes = recorder.wait_for_closes(statuses.len());
            assert_eq!(closes.len(), statuses.len(), "{caption}: {closes:?}");
            if let Some((_, closed)) = closes.first() {
                assert_eq!(closed.as_deref(), reason, "{caption}");
            }
        }
    }

    /// **A response with no length ends when the agent closes its side**, which closes the
    /// invocation while the caller still holds the connection open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_response_with_no_length_closes_its_invocation_when_the_agent_closes() {
        let request = b"GET /stream HTTP/1.1\r\n\r\n".to_vec();
        let reply = b"HTTP/1.1 200 OK\r\n\r\nuntil the close".to_vec();
        let (go, gate) = std::sync::mpsc::channel();
        go.send(()).expect("the answer");
        let (workload_port, served) = scripted_server(after(&request, vec![reply.clone()]), gate);
        let invocations = Arc::new(crate::Invocations::new());
        let (_ingress, port, recorder) =
            start_http_in(workload_at(workload_port, 0), Arc::clone(&invocations));
        let held = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            caller.write_all(&request).expect("write");
            let mut received = Vec::new();
            caller
                .read_to_end(&mut received)
                .expect("read to the agent's close");
            (caller, received)
        });
        let (caller, received) = tokio::time::timeout(Duration::from_secs(30), held)
            .await
            .expect("the agent's close arrives")
            .expect("the caller");
        assert_eq!(received, reply);
        served.join().expect("the workload");
        assert_eq!(
            invocations.only(),
            None,
            "the invocation closed with the response"
        );
        assert_eq!(
            recorder.closes().len(),
            1,
            "closed before the caller closes"
        );
        drop(caller);
    }

    /// Send `request` in pieces of `piece` bytes as a caller to `port`, and return all it received
    /// before the relay closed.
    async fn send_in_pieces(port: u16, request: Vec<u8>, piece: usize) -> Vec<u8> {
        let reply = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            for piece in request.chunks(piece) {
                caller.write_all(piece).expect("write");
            }
            let mut reply = Vec::new();
            let _ = caller.read_to_end(&mut reply);
            reply
        });
        tokio::time::timeout(Duration::from_secs(30), reply)
            .await
            .expect("the relay finishes")
            .expect("the caller")
    }

    /// **The HTTP relay carries every byte exactly with the tap on**: two keep-alive requests, the
    /// first with a 3 MiB body and the second chunked, answered by a sized response and a chunked
    /// one. The tap reads both request bodies at ordered offsets, without their coding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_http_relay_carries_keep_alive_chunked_and_large_bodies_byte_for_byte() {
        let large: Vec<u8> = (0..3 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut first = format!(
            "POST /invocations HTTP/1.1\r\nHost: agent\r\nContent-Length: {}\r\n\r\n",
            large.len()
        )
        .into_bytes();
        first.extend_from_slice(&large);
        let second = b"POST /second HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
              4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n"
            .to_vec();
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec();
        let request = [first.clone(), second.clone()].concat();
        let script = vec![
            (first.len(), answer.clone()),
            (
                request.len(),
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nstream\r\n".to_vec(),
            ),
            (request.len(), b"4\r\ned!!\r\n0\r\n\r\n".to_vec()),
        ];
        let expected_reply: Vec<u8> = script.iter().flat_map(|(_, piece)| piece.clone()).collect();
        let (go, gate) = std::sync::mpsc::channel();
        for _ in 0..script.len() {
            go.send(()).expect("open the gate");
        }
        let (workload_port, served) = scripted_server(script, gate);
        let (_ingress, port, recorder) = start_http(workload_at(workload_port, 0));
        // The second request follows the first's response, as a keep-alive caller sends it.
        let caller = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            for piece in first.chunks(7919) {
                caller.write_all(piece).expect("write");
            }
            let mut reply = vec![0u8; answer.len()];
            caller.read_exact(&mut reply).expect("the first response");
            for piece in second.chunks(3) {
                caller.write_all(piece).expect("write");
            }
            let mut rest = Vec::new();
            let _ = caller.read_to_end(&mut rest);
            reply.extend_from_slice(&rest);
            reply
        });
        let reply = tokio::time::timeout(Duration::from_secs(30), caller)
            .await
            .expect("the relay finishes")
            .expect("the caller");
        assert!(
            reply == expected_reply,
            "the caller receives the reply exactly"
        );
        assert!(
            served.join().expect("the workload") == request,
            "the workload receives the request exactly"
        );
        let ids = recorder.invocations();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(recorder.body(&ids[0]) == large);
        assert_eq!(recorder.body(&ids[1]), b"abcdefg");
        assert_eq!(recorder.statuses(), [200, 200]);
        assert_eq!(recorder.closes().len(), 2);
    }

    /// **A pipelined request is relayed byte for byte as bytes alone**: the second request reaches
    /// the workload exactly, and only the first is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pipelined_request_is_relayed_exactly_as_bytes_alone() {
        let request = b"GET /a HTTP/1.1\r\nHost: agent\r\n\r\n\
                        POST /b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz"
            .to_vec();
        let reply = vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na\
              HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb"
                .to_vec(),
        ];
        let expected_reply = reply.concat();
        let (go, gate) = std::sync::mpsc::channel();
        go.send(()).expect("the answers");
        let (workload_port, served) = scripted_server(after(&request, reply), gate);
        let (_ingress, port, recorder) = start_http(workload_at(workload_port, 0));
        assert_eq!(
            send_in_pieces(port, request.clone(), 5).await,
            expected_reply
        );
        assert_eq!(served.join().expect("the workload"), request);
        assert_eq!(recorder.invocations().len(), 1);
        assert_eq!(
            recorder.wait_for_closes(1)[0].1.as_deref(),
            Some("a request was sent before the one before it was answered")
        );
    }

    /// **A streamed response reaches the caller chunk by chunk**: the workload sends its second
    /// chunk only after the caller has read the first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_streamed_response_reaches_the_caller_before_it_ends() {
        let request = b"POST /stream HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec();
        let reply = vec![
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n".to_vec(),
            b"6\r\nsecond\r\n0\r\n\r\n".to_vec(),
        ];
        let (go, gate) = std::sync::mpsc::channel();
        go.send(()).expect("the head and first chunk");
        let (workload_port, served) = scripted_server(after(&request, reply), gate);
        let (_ingress, port, recorder) = start_http(workload_at(workload_port, 0));
        let exchange = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            caller.write_all(&request).expect("write");
            let mut reply = Vec::new();
            let mut buffer = [0u8; 1024];
            while !reply.ends_with(b"first\r\n") {
                let read = caller.read(&mut buffer).expect("read");
                assert!(read > 0, "the first chunk arrives before the end");
                reply.extend_from_slice(&buffer[..read]);
            }
            assert_eq!(recorder.statuses(), [200], "the head was read as it passed");
            go.send(()).expect("the rest");
            let _ = caller.read_to_end(&mut reply);
            assert!(reply.ends_with(b"6\r\nsecond\r\n0\r\n\r\n"));
            assert_eq!(recorder.closes().len(), 1);
        });
        tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .expect("the relay finishes")
            .expect("the caller");
        served.join().expect("the workload");
    }

    /// **A WebSocket upgrade is relayed as bytes alone after its 101**, both ways, exactly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_websocket_upgrade_falls_back_to_a_byte_relay() {
        let mut request =
            b"GET /ws HTTP/1.1\r\nHost: agent\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                .to_vec();
        // Frames of the other protocol, which are not HTTP.
        request.extend_from_slice(b"\x81\x85\x00\x00\x00\x00hello GET / HTTP/1.1\r\n\r\n");
        let reply = vec![
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x02ok"
                .to_vec(),
        ];
        let expected_reply = reply.concat();
        let (go, gate) = std::sync::mpsc::channel();
        go.send(()).expect("the answer");
        let (workload_port, served) = scripted_server(after(&request, reply), gate);
        let (_ingress, port, recorder) = start_http(workload_at(workload_port, 0));
        assert_eq!(
            send_in_pieces(port, request.clone(), request.len()).await,
            expected_reply
        );
        assert_eq!(served.join().expect("the workload"), request);
        assert_eq!(
            recorder.invocations().len(),
            1,
            "only the upgrade request is read"
        );
        assert_eq!(recorder.statuses(), [101]);
        assert_eq!(
            recorder.wait_for_closes(1),
            [(
                recorder.invocations()[0].clone(),
                Some("the connection was upgraded".to_string())
            )]
        );
    }

    /// **The agent behind a withholding relay never receives the withheld header**: the workload
    /// receives the request without its line and every other byte exactly, a large body and a
    /// keep-alive request included, the reply passes exactly, and the receiver gets the value.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_withholding_relay_never_hands_the_agent_the_header_and_relays_the_rest_exactly() {
        let body: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
        let head = |token: &str| {
            format!(
                "POST /invocations HTTP/1.1\r\nHost: agent\r\n{token}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes()
        };
        let first = [head("Txn-Token: caller-secret-7f3a\r\n"), body.clone()].concat();
        let second = b"GET /again HTTP/1.1\r\nHost: agent\r\n\r\n".to_vec();
        let received = [head(""), body.clone(), second.clone()].concat();
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let script = vec![
            (received.len() - second.len(), answer.clone()),
            (received.len(), b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()),
        ];
        let expected_reply: Vec<u8> = script.iter().flat_map(|(_, piece)| piece.clone()).collect();
        let (go, gate) = std::sync::mpsc::channel();
        for _ in 0..script.len() {
            go.send(()).expect("open the gate");
        }
        let (workload_port, served) = scripted_server(script, gate);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let recorder = Arc::new(crate::http::tests::Recorder::default());
        let config = IngressConfig::new(Source::tcp(listener), workload_at(workload_port, 0))
            .http(
                Arc::new(crate::Invocations::new()),
                Some(Arc::clone(&recorder) as Arc<dyn crate::Tap>),
            )
            .withhold(
                ["TXN-TOKEN".to_string()],
                Arc::clone(&recorder) as Arc<dyn crate::Withheld>,
            );
        let _ingress = Ingress::start(config).expect("start");
        let caller = tokio::task::spawn_blocking(move || {
            let mut caller = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            for piece in first.chunks(4099) {
                caller.write_all(piece).expect("write");
            }
            let mut reply = vec![0u8; answer.len()];
            caller.read_exact(&mut reply).expect("the first response");
            caller.write_all(&second).expect("write");
            let mut rest = Vec::new();
            let _ = caller.read_to_end(&mut rest);
            reply.extend_from_slice(&rest);
            reply
        });
        let reply = tokio::time::timeout(Duration::from_secs(30), caller)
            .await
            .expect("the relay finishes")
            .expect("the caller");
        assert_eq!(reply, expected_reply, "the reply passes exactly");
        let served = served.join().expect("the workload");
        assert!(
            served == received,
            "the workload receives the request less the withheld line, exactly"
        );
        let ids = recorder.invocations();
        assert_eq!(ids.len(), 2);
        assert_eq!(
            recorder.withheld(),
            [(
                ids[0].clone(),
                vec![("txn-token".to_string(), "caller-secret-7f3a".to_string())]
            )]
        );
    }

    /// **A withholding relay that can no longer read the caller closes the connection** before the
    /// agent reads any of its head.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_withholding_relay_closes_a_connection_it_cannot_read() {
        let (go, gate) = std::sync::mpsc::channel();
        go.send(()).expect("open the gate");
        let (workload_port, served) = scripted_server(vec![(usize::MAX, Vec::new())], gate);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
        let port = listener.local_addr().expect("address").port();
        let recorder = Arc::new(crate::http::tests::Recorder::default());
        let config = IngressConfig::new(Source::tcp(listener), workload_at(workload_port, 0))
            .http(Arc::new(crate::Invocations::new()), None)
            .withhold(
                ["txn-token".to_string()],
                Arc::clone(&recorder) as Arc<dyn crate::Withheld>,
            );
        let _ingress = Ingress::start(config).expect("start");
        let reply = send_in_pieces(
            port,
            b"GET / HTTP/1.1\r\nTxn-Token: secret\r\nBad Header\r\n\r\n".to_vec(),
            7,
        )
        .await;
        assert!(reply.is_empty(), "the caller sees a close");
        assert!(
            served.join().expect("the workload").is_empty(),
            "the agent reads nothing"
        );
        assert!(recorder.withheld().is_empty());
    }

    /// A withhold list needs HTTP mode, and never names a header that frames or routes a request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_withhold_list_without_http_or_naming_a_framing_header_is_refused() {
        let recorder: Arc<dyn crate::Withheld> = Arc::new(crate::http::tests::Recorder::default());
        let start = |http: bool, name: &str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind source");
            let mut config = IngressConfig::new(Source::tcp(listener), workload_at(1, 0));
            if http {
                config = config.http(Arc::new(crate::Invocations::new()), None);
            }
            Ingress::start(config.withhold([name.to_string()], Arc::clone(&recorder)))
        };
        let refusal = start(false, "txn-token").expect_err("needs HTTP");
        assert!(
            refusal.to_string().contains("only when it reads HTTP"),
            "{refusal}"
        );
        for name in ["Host", "content-length", "Transfer-Encoding", "connection"] {
            let refusal = start(true, name).expect_err("a framing header");
            assert!(
                refusal.to_string().contains(&name.to_ascii_lowercase()),
                "{refusal}"
            );
        }
        start(true, "txn-token").expect("accepted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_the_relay_closes_its_source() {
        let (ingress, port) = start(workload_at(uppercase_server(), 0));
        drop(ingress);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the source still accepts after the relay is dropped"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
