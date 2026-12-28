//! `box-http-probe`: a test-only workload that serves HTTP/1.1 on `127.0.0.1:<port>` for the
//! HTTP ingress tests, one thread per connection, with keep-alive.
//!
//! | Route | Answer |
//! |---|---|
//! | `/ready` | `200 ready` |
//! | `/echo` | `200 got <length> <sum>`: the body's length and its byte sum, sized or chunked |
//! | `/decide` | runs `zsh -c 'cat /etc/hostname'`, a Shell call the tests' policy denies, then `200 decided` |
//! | `/headers` | `200` with each request header it received, one `name: value` line each, names in lowercase |
//! | `/hold` | waits until `/release` is asked, then `200 held` |
//! | `/release` | `200 released` |
//! | `/call?port=<port>[&hdr=<name>:<value>]` | a plain `GET http://host.box.internal:<port>/v1/models` through `HTTP_PROXY`, with that header when given, then `200 <the status line it got>` |
//! | `/ws` with `Upgrade` | `101`, then each byte it reads, written back |
//! | `/exit` | `200 bye`, then the process exits 0 |
//!
//! Usage: `box-http-probe <port>`.

// A test probe's stderr is the probe's own output to its test, not a Box Core message.
#![allow(clippy::print_stderr)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};

#[path = "gateway_client.rs"]
mod gateway_client;

/// Whether `/release` was asked, and the waiters of `/hold`.
type Gate = Arc<(Mutex<bool>, Condvar)>;

fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|port| port.parse().ok())
        .expect("usage: box-http-probe <port>");
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind the probe's port");
    let gate: Gate = Arc::new((Mutex::new(false), Condvar::new()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let gate = Arc::clone(&gate);
        std::thread::spawn(move || {
            if let Err(error) = serve(stream, &gate) {
                eprintln!("box-http-probe: {error}");
            }
        });
    }
}

/// One request: its path, lowercase headers, and decoded body.
struct Request {
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }
}

fn serve(stream: TcpStream, gate: &Gate) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    while let Some(request) = read_request(&mut reader)? {
        let path = request.path.split('?').next().unwrap_or_default();
        match path {
            "/ready" => sized(&mut writer, "ready")?,
            "/headers" => {
                let lines: String = request
                    .headers
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}\n"))
                    .collect();
                sized(&mut writer, &lines)?;
            }
            "/call" => {
                let query = request.path.split_once('?').map_or("", |(_, query)| query);
                let parameter = |key: &str| {
                    query.split('&').find_map(|pair| {
                        pair.strip_prefix(key)
                            .and_then(|rest| rest.strip_prefix('='))
                            .map(str::to_string)
                    })
                };
                let status = match parameter("port") {
                    Some(port) => call(&port, parameter("hdr").as_deref())
                        .unwrap_or_else(|error| format!("call failed: {error}")),
                    None => "call failed: no port".to_string(),
                };
                sized(&mut writer, &status)?;
            }
            "/echo" => {
                let sum: u64 = request.body.iter().map(|&byte| u64::from(byte)).sum();
                sized(&mut writer, &format!("got {} {sum}", request.body.len()))?;
            }
            "/decide" => {
                let _ = std::process::Command::new("zsh")
                    .args(["-c", "cat /etc/hostname"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                sized(&mut writer, "decided")?;
            }
            "/hold" => {
                let (released, waiters) = &**gate;
                let mut released = released.lock().expect("the gate");
                while !*released {
                    released = waiters.wait(released).expect("the gate");
                }
                drop(released);
                sized(&mut writer, "held")?;
            }
            "/release" => {
                let (released, waiters) = &**gate;
                *released.lock().expect("the gate") = true;
                waiters.notify_all();
                sized(&mut writer, "released")?;
            }
            "/ws" if request.header("upgrade").is_some() => {
                writer.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )?;
                let mut buffer = [0u8; 4096];
                loop {
                    let read = reader.read(&mut buffer)?;
                    if read == 0 {
                        return Ok(());
                    }
                    writer.write_all(&buffer[..read])?;
                }
            }
            "/exit" => {
                writer.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye",
                )?;
                writer.flush()?;
                std::process::exit(0);
            }
            _ => writer.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")?,
        }
        writer.flush()?;
    }
    Ok(())
}

/// Send a plain `GET http://host.box.internal:<port>/v1/models` through the box's `HTTP_PROXY`,
/// with the `name:value` `header` when given, and answer the status line that came back.
fn call(port: &str, header: Option<&str>) -> std::io::Result<String> {
    let proxy = std::env::var("HTTP_PROXY").map_err(|_| std::io::Error::other("no HTTP_PROXY"))?;
    let (gateway, proxy_authorization) = gateway_client::gateway_of(&proxy);
    let extra = header
        .and_then(|header| header.split_once(':'))
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .unwrap_or_default();
    let mut stream = TcpStream::connect(gateway.as_str())?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
    write!(
        stream,
        "GET http://host.box.internal:{port}/v1/models HTTP/1.1\r\nHost: host.box.internal:{port}\r\n\
         {proxy_authorization}Accept: */*\r\n{extra}Connection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status)?;
    Ok(status.trim_end().to_string())
}

/// A `200` whose body is `text`, with its length.
fn sized(writer: &mut TcpStream, text: &str) -> std::io::Result<()> {
    writer.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .as_bytes(),
    )
}

/// The next request on the connection, or `None` once the caller closed it.
fn read_request(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<Request>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let path = line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let mut request = Request {
        path,
        headers,
        body: Vec::new(),
    };
    if request
        .header("transfer-encoding")
        .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"))
    {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            if size == 0 {
                let mut end = String::new();
                reader.read_line(&mut end)?;
                break;
            }
            let start = request.body.len();
            request.body.resize(start + size, 0);
            reader.read_exact(&mut request.body[start..])?;
            let mut end = [0u8; 2];
            reader.read_exact(&mut end)?;
        }
    } else if let Some(length) = request
        .header("content-length")
        .and_then(|length| length.parse::<usize>().ok())
    {
        request.body.resize(length, 0);
        reader.read_exact(&mut request.body)?;
    }
    Ok(Some(request))
}
