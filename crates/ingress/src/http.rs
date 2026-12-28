//! The HTTP/1.1 watcher of one relayed connection: it reads the bytes the relay carries, opens an
//! invocation per request, and tells the tap what it read; only a watcher that withholds headers
//! changes a byte.
//!
//! | Item | Role |
//! |---|---|
//! | [`Watcher`] | one connection's request and response streams, and its open request |
//! | [`Forward`] | what the relay writes for the caller's bytes a withholding watcher read |
//! | `Framing` | how one body ends: a length, chunked coding, or the connection's close |

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::Withhold;
use crate::invocation::Invocations;
use crate::tap::Tap;

/// The longest request or response head the watcher reads before it stops reading the connection.
const MAXIMUM_HEAD_BYTES: usize = 64 * 1024;

/// The most headers one head may hold.
const MAXIMUM_HEADERS: usize = 128;

/// The longest chunk-size or trailer line.
const MAXIMUM_LINE_BYTES: usize = 4 * 1024;

/// Connections whose reading stopped on bytes the watcher could not read, across the process; a
/// message names the first, then each power of two.
static FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Connections that withheld headers and were closed because their reading stopped, across the
/// process; a message names the first, then each power of two.
static CLOSED_WITHHOLDING: AtomicU64 = AtomicU64::new(0);

/// What the relay writes for the caller's bytes it just read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Forward {
    /// The bytes as they were read.
    Same,
    /// What the watcher put in the relay's buffer in their place, which may be nothing yet.
    Rewritten,
    /// Nothing: the relay ends the connection.
    Close,
}

/// Why a connection's reading stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fallback {
    /// A head or body the watcher could not read, which a message names.
    Unreadable,
    /// The agent accepted an upgrade or a `CONNECT`, so what follows is another protocol's.
    Upgraded,
    /// An upgrade or `CONNECT` the agent refused.
    Refused,
}

/// How one body ends.
#[derive(Debug, PartialEq, Eq)]
enum Framing {
    /// After this many more bytes.
    Length(u64),
    /// After the last chunk and its trailer.
    Chunked(Chunked),
    /// When the connection closes.
    UntilClose,
}

impl Framing {
    /// Read `bytes` of this body, handing each run of payload to `payload`; the bytes it used when
    /// the body ended within them, or `None` when every byte was body.
    fn feed(
        &mut self,
        bytes: &[u8],
        payload: &mut dyn FnMut(&[u8]),
    ) -> Result<Option<usize>, String> {
        match self {
            Self::Length(remaining) => {
                let take =
                    usize::try_from(*remaining).map_or(bytes.len(), |left| left.min(bytes.len()));
                payload(&bytes[..take]);
                *remaining -= take as u64;
                Ok((*remaining == 0).then_some(take))
            }
            Self::Chunked(chunked) => chunked.feed(bytes, payload),
            Self::UntilClose => {
                payload(bytes);
                Ok(None)
            }
        }
    }
}

/// Where a chunked body is.
#[derive(Debug, PartialEq, Eq)]
enum Chunk {
    Size,
    Data(u64),
    /// The line end after a chunk's data, and how many of its two bytes were read.
    DataEnd(u8),
    Trailer,
}

/// The reader of one chunked body.
#[derive(Debug, PartialEq, Eq)]
struct Chunked {
    at: Chunk,
    line: Vec<u8>,
    /// Whether a trailer line is refused rather than passed unread, as a withholding watcher must.
    refuse_trailers: bool,
}

impl Chunked {
    fn new() -> Self {
        Self {
            at: Chunk::Size,
            line: Vec::new(),
            refuse_trailers: false,
        }
    }

    fn feed(
        &mut self,
        bytes: &[u8],
        payload: &mut dyn FnMut(&[u8]),
    ) -> Result<Option<usize>, String> {
        let mut index = 0;
        while index < bytes.len() {
            match self.at {
                Chunk::Size | Chunk::Trailer => {
                    let Some(end) = bytes[index..].iter().position(|&byte| byte == b'\n') else {
                        self.line.extend_from_slice(&bytes[index..]);
                        // No byte of a trailer field passes, even one the next read would refuse.
                        if self.at == Chunk::Trailer
                            && self.refuse_trailers
                            && !b"\r".starts_with(&self.line)
                        {
                            return Err("a chunked request carries a trailer field".to_string());
                        }
                        if self.line.len() > MAXIMUM_LINE_BYTES {
                            return Err("a chunk-size or trailer line is over 4 KiB".to_string());
                        }
                        return Ok(None);
                    };
                    self.line.extend_from_slice(&bytes[index..index + end]);
                    index += end + 1;
                    if self.line.len() > MAXIMUM_LINE_BYTES {
                        return Err("a chunk-size or trailer line is over 4 KiB".to_string());
                    }
                    let line = std::mem::take(&mut self.line);
                    let Some(line) = line.strip_suffix(b"\r") else {
                        return Err("a chunk-size or trailer line does not end with CRLF".into());
                    };
                    if self.at == Chunk::Trailer {
                        if line.is_empty() {
                            return Ok(Some(index));
                        }
                        if self.refuse_trailers {
                            return Err("a chunked request carries a trailer field".to_string());
                        }
                        continue;
                    }
                    let size = chunk_size(line)?;
                    self.at = if size == 0 {
                        Chunk::Trailer
                    } else {
                        Chunk::Data(size)
                    };
                }
                Chunk::Data(remaining) => {
                    let left = bytes.len() - index;
                    let take =
                        usize::try_from(remaining).map_or(left, |remaining| remaining.min(left));
                    payload(&bytes[index..index + take]);
                    index += take;
                    let remaining = remaining - take as u64;
                    self.at = if remaining == 0 {
                        Chunk::DataEnd(0)
                    } else {
                        Chunk::Data(remaining)
                    };
                }
                Chunk::DataEnd(seen) => {
                    if bytes[index] != b"\r\n"[usize::from(seen)] {
                        return Err("a chunk's data does not end with CRLF".to_string());
                    }
                    index += 1;
                    self.at = if seen == 0 {
                        Chunk::DataEnd(1)
                    } else {
                        Chunk::Size
                    };
                }
            }
        }
        Ok(None)
    }
}

/// The size a chunk-size line, without its CRLF, states, without its extensions.
fn chunk_size(line: &[u8]) -> Result<u64, String> {
    let refused = || "a chunk-size line is not a hexadecimal size".to_string();
    // httparse reads a line with no digit as a size of zero.
    if !line.first().is_some_and(u8::is_ascii_hexdigit) {
        return Err(refused());
    }
    let ended = [line, b"\r\n"].concat();
    match httparse::parse_chunk_size(&ended) {
        Ok(httparse::Status::Complete((_, size))) => Ok(size),
        _ => Err(refused()),
    }
}

/// One head the watcher read.
#[derive(Debug)]
struct Head {
    /// The request method, or empty for a response.
    method: String,
    /// The request target, or empty for a response.
    path: String,
    /// The response status, or 0 for a request.
    status: u16,
    headers: Vec<(String, String)>,
}

impl Head {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }

    /// Each comma-separated token of every `name` header, trimmed and in lowercase.
    fn tokens(&self, name: &str) -> Vec<String> {
        self.values(name)
            .flat_map(|value| value.split(','))
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
            .collect()
    }

    /// How a message with this head frames its body, from `Transfer-Encoding` and
    /// `Content-Length`; `otherwise` when it states neither.
    fn framing(&self, otherwise: Framing) -> Result<Framing, String> {
        let codings = self.tokens("transfer-encoding");
        let lengths = self.tokens("content-length");
        if !codings.is_empty() && !lengths.is_empty() {
            return Err("a head states both Transfer-Encoding and Content-Length".to_string());
        }
        if let Some(last) = codings.last() {
            return if last == "chunked" {
                Ok(Framing::Chunked(Chunked::new()))
            } else if self.status == 0 {
                Err("a request's last transfer coding is not chunked".to_string())
            } else {
                Ok(Framing::UntilClose)
            };
        }
        let Some(first) = lengths.first() else {
            return Ok(otherwise);
        };
        if lengths.iter().any(|length| length != first) {
            return Err("a head states two different Content-Length values".to_string());
        }
        if !first.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("a Content-Length is not a decimal length".to_string());
        }
        first
            .parse()
            .map(Framing::Length)
            .map_err(|_| "a Content-Length is out of range".to_string())
    }
}

/// One complete head, from its start line through the empty line that ends it, read by httparse
/// with its strict defaults, so a folded line, a space before a colon, or a control character in a
/// value is refused; header names are in lowercase.
fn parse_head(bytes: &[u8], request: bool) -> Result<Head, String> {
    let unreadable = |error: httparse::Error| match error {
        httparse::Error::TooManyHeaders => "a head holds more than 128 headers".to_string(),
        error => format!("the head is not HTTP/1.1: {error}"),
    };
    let mut fields = [httparse::EMPTY_HEADER; MAXIMUM_HEADERS];
    let mut head = Head {
        method: String::new(),
        path: String::new(),
        status: 0,
        headers: Vec::new(),
    };
    let (length, fields) = if request {
        let mut parsed = httparse::Request::new(&mut fields);
        let length = parsed.parse(bytes).map_err(unreadable)?;
        head.method = parsed.method.unwrap_or_default().to_string();
        head.path = parsed.path.unwrap_or_default().to_string();
        // httparse also takes a UTF-8 target.
        if !head.path.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err("the request target is not visible ASCII".to_string());
        }
        (length, parsed.headers)
    } else {
        let mut parsed = httparse::Response::new(&mut fields);
        let length = parsed.parse(bytes).map_err(unreadable)?;
        head.status = parsed.code.unwrap_or_default();
        if head.status < 100 {
            return Err("the status is out of range".to_string());
        }
        (length, parsed.headers)
    };
    if length != httparse::Status::Complete(bytes.len()) {
        return Err("the head is not HTTP/1.1".to_string());
    }
    head.headers = fields
        .iter()
        .map(|field| {
            (
                field.name.to_ascii_lowercase(),
                String::from_utf8_lossy(field.value.trim_ascii()).into_owned(),
            )
        })
        .collect();
    Ok(head)
}

/// A head being read: what came so far, where the next line starts, and where the head starts
/// once a request's leading empty lines are skipped.
#[derive(Debug, Default)]
struct Reading {
    buffer: Vec<u8>,
    start: usize,
    scanned: usize,
}

impl Reading {
    /// Take `bytes`, scanning each byte once, and answer the head and its length from the buffer's
    /// start once it is complete.
    fn read(&mut self, bytes: &[u8], request: bool) -> Result<Option<(usize, Head)>, String> {
        self.buffer.extend_from_slice(bytes);
        let mut complete = false;
        while let Some(newline) = self.buffer[self.scanned..]
            .iter()
            .position(|&byte| byte == b'\n')
        {
            let line = self.scanned;
            let end = line + newline;
            if end == line || self.buffer[end - 1] != b'\r' {
                return Err("a head line does not end with CRLF".to_string());
            }
            self.scanned = end + 1;
            if self.scanned > MAXIMUM_HEAD_BYTES {
                return Err("a head is over 64 KiB".to_string());
            }
            if end - 1 > line {
                continue;
            }
            if line == self.start && request {
                // An empty line before a request line, which RFC 9112 lets a server skip.
                self.start = self.scanned;
                continue;
            }
            if line == self.start {
                return Err("a response head is empty".to_string());
            }
            complete = true;
            break;
        }
        if !complete {
            if self.buffer.len() > MAXIMUM_HEAD_BYTES {
                return Err("a head is over 64 KiB".to_string());
            }
            return Ok(None);
        }
        let head = parse_head(&self.buffer[self.start..self.scanned], request)?;
        Ok(Some((self.scanned, head)))
    }
}

/// `head`, a whole request head as the caller sent it, without each header line whose name
/// `withheld` holds, ASCII case ignored. The empty lines before the request line, the request line,
/// and every other line pass byte for byte. [`parse_head`] refuses a folded line, a space before a
/// colon, and a name that is not a token, so each header is one line that starts with its name and
/// a colon.
fn without_lines(head: &[u8], withheld: &[String]) -> Vec<u8> {
    let blank = |line: &[u8]| line == b"\r\n";
    let mut kept = Vec::with_capacity(head.len());
    let mut lines = head.split_inclusive(|&byte| byte == b'\n');
    for line in lines.by_ref() {
        kept.extend_from_slice(line);
        if !blank(line) {
            break;
        }
    }
    for line in lines {
        let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
        let dropped = !blank(line)
            && withheld
                .iter()
                .any(|withheld| withheld.as_bytes().eq_ignore_ascii_case(name));
        if !dropped {
            kept.extend_from_slice(line);
        }
    }
    kept
}

/// A request head split from the headers withheld from it.
struct Split {
    /// The head the agent reads.
    head: Head,
    /// Each withheld header's name and value.
    inbound: Vec<(String, String)>,
    /// The head's bytes without the withheld lines, when any were withheld.
    rewritten: Option<Vec<u8>>,
}

/// What a request asks of its connection beyond one exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asks {
    Nothing,
    /// `CONNECT`: a tunnel once a 2xx answers.
    Tunnel,
    /// `Upgrade`: another protocol once a 101 answers.
    Upgrade,
}

/// The one request open on the connection, and how far it and its response have come.
struct Exchange {
    invocation: String,
    head_request: bool,
    asks: Asks,
    /// Whether the request holds `Expect: 100-continue` and no `100` has answered it yet.
    awaits_continue: bool,
    request_done: bool,
    answered: bool,
}

/// Where one direction's reading is.
enum State {
    Head(Reading),
    Body {
        invocation: String,
        framing: Framing,
        offset: u64,
    },
    /// Bytes alone: the connection was upgraded, tunnelled, or could not be read as HTTP.
    Bytes,
    /// The caller's next byte ends the connection: a watcher that withholds headers can no longer
    /// read the caller's bytes, or waits for the agent to answer an upgrade.
    Refused,
}

/// One connection's HTTP/1.1 reading.
pub(crate) struct Watcher {
    port: u16,
    invocations: Arc<Invocations>,
    tap: Option<Arc<dyn Tap>>,
    request: State,
    response: State,
    exchange: Option<Exchange>,
    /// Why the connection is relayed as bytes alone, once it is.
    bytes_because: Option<String>,
    /// Whether this connection counts in the registry as one whose requests no id can name.
    unknown: bool,
    /// The headers withheld from each request head, and who receives them; `None` withholds none.
    withhold: Option<Arc<Withhold>>,
}

impl Watcher {
    /// The watcher of one connection relayed to the agent's `port`, which withholds the headers
    /// `withhold` names, if any.
    pub(crate) fn new(
        port: u16,
        invocations: Arc<Invocations>,
        tap: Option<Arc<dyn Tap>>,
        withhold: Option<Arc<Withhold>>,
    ) -> Self {
        Self {
            port,
            invocations,
            tap,
            request: State::Head(Reading::default()),
            response: State::Head(Reading::default()),
            exchange: None,
            bytes_because: None,
            unknown: false,
            withhold,
        }
    }

    /// Read `bytes` the caller sent, before the relay writes them to the agent unchanged.
    #[cfg(test)]
    pub(crate) fn requested(&mut self, bytes: &[u8]) {
        assert!(self.withhold.is_none(), "a withholding watcher rewrites");
        self.read_request(bytes, None);
    }

    /// Read `bytes` the caller sent, and say what the relay writes to the agent in their place.
    ///
    /// A watcher that withholds nothing answers [`Forward::Same`]. One that withholds headers puts
    /// what the agent may read into `out`, a head only once it is whole and without its withheld
    /// lines, and answers [`Forward::Rewritten`], or [`Forward::Close`] once the caller's bytes can
    /// no longer be read.
    pub(crate) fn forward(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Forward {
        if self.withhold.is_none() {
            self.read_request(bytes, None);
            return Forward::Same;
        }
        if self.read_request(bytes, Some(out)) {
            Forward::Rewritten
        } else {
            out.clear();
            Forward::Close
        }
    }

    /// Read `bytes` the caller sent, copying what the agent may read into `out` when it is given;
    /// `false` when the connection must end.
    fn read_request(&mut self, bytes: &[u8], mut out: Option<&mut Vec<u8>>) -> bool {
        let mut carried;
        let mut bytes = bytes;
        while !bytes.is_empty() {
            match std::mem::replace(&mut self.request, State::Bytes) {
                State::Bytes => {
                    if let Some(out) = out {
                        out.extend_from_slice(bytes);
                    }
                    return true;
                }
                State::Refused => {
                    self.request = State::Refused;
                    self.closing("the caller sent bytes the box could not read as HTTP/1.1");
                    return false;
                }
                State::Head(mut reading) => match reading.read(bytes, true) {
                    Err(reason) => return self.stop_reading(reason),
                    Ok(None) => {
                        self.request = State::Head(reading);
                        return true;
                    }
                    Ok(Some((length, head))) => {
                        carried = reading.buffer.split_off(length);
                        bytes = &carried;
                        let Split {
                            head,
                            inbound,
                            rewritten,
                        } = match self.withheld_from(head, &reading.buffer) {
                            Ok(split) => split,
                            Err(reason) => return self.stop_reading(reason),
                        };
                        if let Err(reason) = self.begin(&head, &inbound) {
                            return self.stop_reading(reason);
                        }
                        if let Some(out) = out.as_deref_mut() {
                            out.extend_from_slice(rewritten.as_deref().unwrap_or(&reading.buffer));
                        }
                    }
                },
                State::Body {
                    invocation,
                    mut framing,
                    mut offset,
                } => {
                    let tap = self.tap.as_deref();
                    let read = framing.feed(bytes, &mut |payload| {
                        if let Some(tap) = tap
                            && !payload.is_empty()
                        {
                            tap.data(&invocation, offset, payload);
                        }
                        offset += payload.len() as u64;
                    });
                    match read {
                        Err(reason) => return self.stop_reading(reason),
                        Ok(None) => {
                            if let Some(out) = out {
                                out.extend_from_slice(bytes);
                            }
                            self.request = State::Body {
                                invocation,
                                framing,
                                offset,
                            };
                            return true;
                        }
                        Ok(Some(used)) => {
                            if let Some(out) = out.as_deref_mut() {
                                out.extend_from_slice(&bytes[..used]);
                            }
                            bytes = &bytes[used..];
                            self.request_done();
                        }
                    }
                }
            }
        }
        true
    }

    /// Stop reading the caller's bytes as HTTP for `reason`, a head or body the watcher could not
    /// read; `false` when the connection must end because the watcher withholds headers.
    fn stop_reading(&mut self, reason: String) -> bool {
        let withholding = self.withhold.is_some();
        if withholding {
            self.closing(&reason);
        }
        self.relay_bytes(reason, Fallback::Unreadable);
        !withholding
    }

    /// Say, at the first and then at each power of two, that a connection that withholds headers
    /// is closed for `reason`.
    fn closing(&self, reason: &str) {
        let count = CLOSED_WITHHOLDING.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            diagnostics::diag!(
                B0706,
                "[ingress] a connection to the agent's port {} is closed, because it withholds \
                 request headers and {reason} ({count} such connections so far)",
                self.port
            );
        }
    }

    /// `head` without the headers this watcher withholds, their values, and the bytes of `raw`,
    /// the head as the caller sent it, without their lines; no bytes when nothing was withheld. A
    /// withheld header sent twice refuses the head.
    fn withheld_from(&self, mut head: Head, raw: &[u8]) -> Result<Split, String> {
        let unsplit = |head| Split {
            head,
            inbound: Vec::new(),
            rewritten: None,
        };
        let Some(withhold) = &self.withhold else {
            return Ok(unsplit(head));
        };
        let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut head.headers)
            .into_iter()
            .partition(|(name, _)| withhold.names.contains(name));
        head.headers = kept;
        if removed.is_empty() {
            return Ok(unsplit(head));
        }
        let rewritten = without_lines(raw, &withhold.names);
        // The rewritten head must read as the same request less exactly the withheld headers, or a
        // value could reach the agent through a spelling this watcher did not see.
        match Reading::default().read(&rewritten, true) {
            Ok(Some((length, reread)))
                if length == rewritten.len()
                    && reread.method == head.method
                    && reread.path == head.path
                    && reread.headers == head.headers => {}
            _ => {
                return Err(
                    "a request head could not be rewritten without its withheld headers".into(),
                );
            }
        }
        let mut inbound: Vec<(String, String)> = Vec::with_capacity(removed.len());
        for (name, value) in removed {
            // A token header has one value, and joining two would hand on one that is neither.
            if inbound.iter().any(|(held, _)| *held == name) {
                return Err(format!(
                    "the withheld header `{name}` was sent more than once"
                ));
            }
            inbound.push((name, value));
        }
        Ok(Split {
            head,
            inbound,
            rewritten: Some(rewritten),
        })
    }

    /// Read `bytes` the agent sent, before the relay writes them to the caller.
    pub(crate) fn responded(&mut self, bytes: &[u8]) {
        let mut carried;
        let mut bytes = bytes;
        while !bytes.is_empty() {
            match std::mem::replace(&mut self.response, State::Bytes) {
                State::Bytes | State::Refused => return,
                State::Head(mut reading) => match reading.read(bytes, false) {
                    Err(reason) => return self.relay_bytes(reason, Fallback::Unreadable),
                    Ok(None) => {
                        self.response = State::Head(reading);
                        return;
                    }
                    Ok(Some((length, head))) => {
                        carried = reading.buffer.split_off(length);
                        bytes = &carried;
                        if let Err(reason) = self.answer(&head) {
                            return self.relay_bytes(reason, Fallback::Unreadable);
                        }
                    }
                },
                State::Body {
                    invocation,
                    mut framing,
                    offset,
                } => match framing.feed(bytes, &mut |_| {}) {
                    Err(reason) => return self.relay_bytes(reason, Fallback::Unreadable),
                    Ok(None) => {
                        self.response = State::Body {
                            invocation,
                            framing,
                            offset,
                        };
                        return;
                    }
                    Ok(Some(used)) => {
                        bytes = &bytes[used..];
                        self.response = State::Head(Reading::default());
                        self.answered();
                    }
                },
            }
        }
    }

    /// The agent ended its side: a response that runs until the close is complete.
    pub(crate) fn response_ended(&mut self) {
        if let State::Body {
            framing: Framing::UntilClose,
            ..
        } = &self.response
        {
            self.response = State::Bytes;
            self.answered();
        }
    }

    /// Open an invocation for the request `head`, hand the receiver `inbound`, the values withheld
    /// from it, and read its body next.
    fn begin(&mut self, head: &Head, inbound: &[(String, String)]) -> Result<(), String> {
        if self.exchange.is_some() {
            return Err("a request was sent before the one before it was answered".to_string());
        }
        let asks = if head.method.eq_ignore_ascii_case("CONNECT") {
            Asks::Tunnel
        } else if head.values("upgrade").next().is_some()
            && head
                .tokens("connection")
                .iter()
                .any(|token| token == "upgrade")
        {
            Asks::Upgrade
        } else {
            Asks::Nothing
        };
        // What follows an accepted tunnel or an upgrade other than a WebSocket can carry more
        // requests, such as HTTP/2 after `h2c`, whose headers this watcher could not withhold.
        if self.withhold.is_some()
            && (asks == Asks::Tunnel
                || (asks == Asks::Upgrade && head.tokens("upgrade") != ["websocket"]))
        {
            return Err(
                "a CONNECT, or an upgrade to a protocol other than WebSocket, was sent".into(),
            );
        }
        let invocation = self.invocations.begin();
        // The values reach their receiver before the tap hears of the request, and the tap reads
        // only the headers the agent reads.
        if let Some(withhold) = &self.withhold
            && !inbound.is_empty()
        {
            withhold.to.withheld(&invocation, inbound);
        }
        if let Some(tap) = &self.tap {
            tap.request(&invocation, &head.method, &head.path, &head.headers);
        }
        self.exchange = Some(Exchange {
            invocation: invocation.clone(),
            head_request: head.method.eq_ignore_ascii_case("HEAD"),
            asks,
            awaits_continue: head
                .tokens("expect")
                .iter()
                .any(|token| token == "100-continue"),
            request_done: false,
            answered: false,
        });
        match head.framing(Framing::Length(0))? {
            Framing::Length(0) => self.request_done(),
            mut framing => {
                // A trailer field could carry a withheld header past the head.
                if let Framing::Chunked(chunked) = &mut framing {
                    chunked.refuse_trailers = self.withhold.is_some();
                }
                self.request = State::Body {
                    invocation,
                    framing,
                    offset: 0,
                };
            }
        }
        Ok(())
    }

    /// Match the response `head` to the open request, and read its body next.
    fn answer(&mut self, head: &Head) -> Result<(), String> {
        let Some(exchange) = self.exchange.as_ref().filter(|exchange| !exchange.answered) else {
            return Err("a response arrived with no request waiting for it".to_string());
        };
        let (asks, head_request) = (exchange.asks, exchange.head_request);
        let invocation = exchange.invocation.clone();
        if (100..200).contains(&head.status) && head.status != 101 {
            // An interim response; the final one follows.
            if head.status == 100
                && let Some(exchange) = &mut self.exchange
            {
                exchange.awaits_continue = false;
            }
            self.response = State::Head(Reading::default());
            return Ok(());
        }
        if let Some(tap) = &self.tap {
            tap.response(&invocation, head.status, &head.headers);
        }
        let switched = match asks {
            Asks::Upgrade if head.status == 101 => Some("the connection was upgraded"),
            Asks::Tunnel if (200..300).contains(&head.status) => {
                Some("the connection became a CONNECT tunnel")
            }
            _ => None,
        };
        if let Some(reason) = switched {
            // The other protocol may carry requests of its own, so the one that asked for it
            // ends here and names none of them.
            self.relay_bytes(reason.to_string(), Fallback::Upgraded);
            if let Some(exchange) = self.exchange.take() {
                self.close(&exchange.invocation);
            }
            return Ok(());
        }
        match asks {
            Asks::Upgrade | Asks::Tunnel => {
                // The requests that follow are this protocol's again, but the watcher stopped.
                self.relay_bytes(
                    "an upgrade or CONNECT request was answered without one".to_string(),
                    Fallback::Refused,
                );
                return Ok(());
            }
            Asks::Nothing if head.status == 101 => {
                return Err("a 101 answered a request that asked for no upgrade".to_string());
            }
            Asks::Nothing => {}
        }
        let body_unsent = matches!(self.request, State::Body { offset: 0, .. });
        if self
            .exchange
            .as_ref()
            .is_some_and(|exchange| exchange.awaits_continue && !exchange.request_done)
            && body_unsent
        {
            // The caller may now send its next request in place of the body (RFC 9110 §10.1.1),
            // and no byte says which it did.
            self.relay_bytes(
                "a final response answered an `Expect: 100-continue` request before its body"
                    .to_string(),
                Fallback::Unreadable,
            );
            return Ok(());
        }
        let framing = if head_request || head.status == 204 || head.status == 304 {
            Framing::Length(0)
        } else {
            head.framing(Framing::UntilClose)?
        };
        if framing == Framing::Length(0) {
            self.response = State::Head(Reading::default());
            self.answered();
        } else {
            self.response = State::Body {
                invocation,
                framing,
                offset: 0,
            };
        }
        Ok(())
    }

    /// The open request was read in full; what follows an upgrade or `CONNECT` request is the
    /// other protocol's, or the next request once it is refused, so it ends the request's reading.
    /// A watcher that withholds headers refuses those bytes until the agent accepts the upgrade.
    fn request_done(&mut self) {
        if let Some(exchange) = &mut self.exchange {
            exchange.request_done = true;
            self.request = if exchange.asks == Asks::Nothing {
                State::Head(Reading::default())
            } else if self.withhold.is_some() {
                State::Refused
            } else {
                State::Bytes
            };
        }
        self.finish();
    }

    fn answered(&mut self) {
        if let Some(exchange) = &mut self.exchange {
            exchange.answered = true;
        }
        self.finish();
    }

    /// Close the open request once it and its response are both complete.
    fn finish(&mut self) {
        if self
            .exchange
            .as_ref()
            .is_some_and(|exchange| exchange.request_done && exchange.answered)
            && let Some(exchange) = self.exchange.take()
        {
            self.close(&exchange.invocation);
        }
    }

    fn close(&self, invocation: &str) {
        self.invocations.end(invocation);
        if let Some(withhold) = &self.withhold {
            withhold.to.closed(invocation);
        }
        if let Some(tap) = &self.tap {
            tap.close(invocation, self.bytes_because.as_deref());
        }
    }

    /// Relay the rest of the connection as bytes alone, for `reason`; its requests can't be named,
    /// so no decision in the box is stamped while it lives. A watcher that withholds headers
    /// refuses the caller's further bytes instead, which ends the connection, except after an
    /// upgrade the agent accepted.
    fn relay_bytes(&mut self, reason: String, fallback: Fallback) {
        let refused = self.withhold.is_some() && fallback != Fallback::Upgraded;
        self.request = if refused {
            State::Refused
        } else {
            State::Bytes
        };
        self.response = State::Bytes;
        if !refused && !self.unknown {
            self.unknown = true;
            self.invocations.unread(self.port, Some(&reason));
            let count = FALLBACKS.fetch_add(1, Ordering::Relaxed) + 1;
            if reported(count) {
                diagnostics::diag!(
                    B0705,
                    "[ingress] a connection to the agent's port {} is relayed as bytes alone, \
                     and until it closes no decision in the box carries an invocation id: \
                     {reason} ({count} such connections so far)",
                    self.port
                );
            }
        }
        self.bytes_because.get_or_insert(reason);
    }

    /// The connection closed: the request still open ends.
    pub(crate) fn closed(&mut self) {
        if let Some(exchange) = self.exchange.take() {
            self.close(&exchange.invocation);
        }
        if std::mem::take(&mut self.unknown) {
            self.invocations.unread(self.port, None);
        }
        self.request = State::Bytes;
        self.response = State::Bytes;
    }
}

/// Whether the `count`th unread connection is printed: the first, then each power of two.
fn reported(count: u64) -> bool {
    count.is_power_of_two()
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.closed();
    }
}

#[cfg(test)]
pub(crate) mod tests;
