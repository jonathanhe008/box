use std::sync::{Condvar, Mutex};
use std::time::Duration;

use super::*;

/// One call the watcher made to its tap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    Request {
        invocation: String,
        method: String,
        path: String,
        headers: Vec<(String, String)>,
    },
    Data {
        invocation: String,
        offset: u64,
        bytes: Vec<u8>,
    },
    Response {
        invocation: String,
        status: u16,
    },
    Close {
        invocation: String,
        fallback: Option<String>,
    },
    /// The values withheld from a request head.
    Withheld {
        invocation: String,
        headers: Vec<(String, String)>,
    },
    /// The receiver was told an invocation ended.
    Forgotten {
        invocation: String,
    },
}

/// A tap that keeps each call, and wakes whoever waits for one.
#[derive(Default)]
pub(crate) struct Recorder {
    events: Mutex<Vec<Event>>,
    changed: Condvar,
}

impl Tap for Recorder {
    fn request(&self, invocation: &str, method: &str, path: &str, headers: &[(String, String)]) {
        self.keep(Event::Request {
            invocation: invocation.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            headers: headers.to_vec(),
        });
    }

    fn data(&self, invocation: &str, offset: u64, bytes: &[u8]) {
        self.keep(Event::Data {
            invocation: invocation.to_string(),
            offset,
            bytes: bytes.to_vec(),
        });
    }

    fn response(&self, invocation: &str, status: u16, _headers: &[(String, String)]) {
        self.keep(Event::Response {
            invocation: invocation.to_string(),
            status,
        });
    }

    fn close(&self, invocation: &str, fallback: Option<&str>) {
        self.keep(Event::Close {
            invocation: invocation.to_string(),
            fallback: fallback.map(str::to_string),
        });
    }
}

impl crate::Withheld for Recorder {
    fn withheld(&self, invocation: &str, headers: &[(String, String)]) {
        self.keep(Event::Withheld {
            invocation: invocation.to_string(),
            headers: headers.to_vec(),
        });
    }

    fn closed(&self, invocation: &str) {
        self.keep(Event::Forgotten {
            invocation: invocation.to_string(),
        });
    }
}

impl Recorder {
    fn keep(&self, event: Event) {
        self.events.lock().unwrap().push(event);
        self.changed.notify_all();
    }

    /// Wait at most 10 s until `count` closes were recorded, and answer them.
    pub(crate) fn wait_for_closes(&self, count: usize) -> Vec<(String, Option<String>)> {
        let events = self.events.lock().unwrap();
        let (events, _) = self
            .changed
            .wait_timeout_while(events, Duration::from_secs(10), |events| {
                events
                    .iter()
                    .filter(|event| matches!(event, Event::Close { .. }))
                    .count()
                    < count
            })
            .unwrap();
        drop(events);
        self.closes()
    }

    /// Each set of values withheld, with its invocation, in order.
    pub(crate) fn withheld(&self) -> Vec<(String, Vec<(String, String)>)> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Withheld {
                    invocation,
                    headers,
                } => Some((invocation, headers)),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// The invocation of each request head, in order.
    pub(crate) fn invocations(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Request { invocation, .. } => Some(invocation),
                _ => None,
            })
            .collect()
    }

    /// The request body `invocation` sent, rebuilt from the chunks at their offsets.
    pub(crate) fn body(&self, invocation: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for event in self.events() {
            if let Event::Data {
                invocation: of,
                offset,
                bytes,
            } = event
                && of == invocation
            {
                assert_eq!(
                    offset,
                    body.len() as u64,
                    "chunks arrive at ordered offsets"
                );
                body.extend_from_slice(&bytes);
            }
        }
        body
    }

    pub(crate) fn statuses(&self) -> Vec<u16> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Response { status, .. } => Some(status),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn closes(&self) -> Vec<(String, Option<String>)> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Close {
                    invocation,
                    fallback,
                } => Some((invocation, fallback)),
                _ => None,
            })
            .collect()
    }
}

/// A watcher with a recording tap, and the registry it opens invocations in.
fn watched() -> (Watcher, Arc<Recorder>, Arc<Invocations>) {
    let invocations = Arc::new(Invocations::new());
    let recorder = Arc::new(Recorder::default());
    let watcher = Watcher::new(
        8080,
        Arc::clone(&invocations),
        Some(Arc::clone(&recorder) as Arc<dyn Tap>),
        None,
    );
    (watcher, recorder, invocations)
}

/// Hand `bytes` to `feed` one byte at a time, so every boundary splits a read.
fn bytewise(bytes: &[u8], mut feed: impl FnMut(&[u8])) {
    for byte in bytes.chunks(1) {
        feed(byte);
    }
}

#[test]
fn two_keep_alive_requests_each_get_an_invocation_that_closes_with_its_response() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(
        b"POST /invocations HTTP/1.1\r\nHost: agent\r\nAuthorization: Bearer t\r\n\
          Content-Length: 5\r\n\r\nhello",
    );
    let first = invocations.only().expect("one invocation is open");
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert_eq!(invocations.only(), None, "the response closed it");

    watcher.requested(b"GET /ping HTTP/1.1\r\nHost: agent\r\n\r\n");
    let second = invocations.only().expect("the second");
    assert_ne!(first, second);
    watcher.responded(b"HTTP/1.1 204 No Content\r\n\r\n");
    assert_eq!(invocations.only(), None);

    assert_eq!(recorder.invocations(), [first.clone(), second.clone()]);
    let Some(Event::Request {
        method,
        path,
        headers,
        ..
    }) = recorder.events().into_iter().next()
    else {
        panic!("a request head first");
    };
    assert_eq!((method.as_str(), path.as_str()), ("POST", "/invocations"));
    assert_eq!(
        headers,
        [
            ("host".to_string(), "agent".to_string()),
            ("authorization".to_string(), "Bearer t".to_string()),
            ("content-length".to_string(), "5".to_string()),
        ],
        "every header, its name in lowercase, `authorization` included"
    );
    assert_eq!(recorder.body(&first), b"hello");
    assert!(
        !recorder.events().iter().any(|event| matches!(
            event,
            Event::Data { bytes, .. } if bytes == b"ok"
        )),
        "a response body is not tapped"
    );
    assert_eq!(recorder.statuses(), [200, 204]);
    assert_eq!(recorder.closes(), [(first, None), (second, None)]);
}

#[test]
fn a_chunked_request_split_at_every_byte_is_read_without_its_coding() {
    let (mut watcher, recorder, _invocations) = watched();
    bytewise(
        b"POST /a HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n\
          5;ext=1\r\nhello\r\n1A\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\nX-Trailer: t\r\n\r\n",
        |byte| watcher.requested(byte),
    );
    bytewise(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", |byte| {
        watcher.responded(byte)
    });
    bytewise(b"\r\nGET /b HTTP/1.1\r\n\r\n", |byte| {
        watcher.requested(byte)
    });
    let ids = recorder.invocations();
    assert_eq!(
        ids.len(),
        2,
        "the request after the trailer and an empty line is read"
    );
    assert_eq!(recorder.body(&ids[0]), b"helloabcdefghijklmnopqrstuvwxyz");
}

#[test]
fn a_chunked_response_split_at_every_byte_is_read_and_closes_its_invocation() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"GET /stream HTTP/1.1\r\n\r\n");
    bytewise(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        |byte| watcher.responded(byte),
    );
    assert_eq!(invocations.only(), None);
    assert_eq!(recorder.statuses(), [200]);
    assert_eq!(recorder.closes().len(), 1);
}

#[test]
fn a_response_with_no_length_runs_until_the_agent_closes() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"GET / HTTP/1.1\r\n\r\n");
    watcher.responded(b"HTTP/1.1 200 OK\r\n\r\npart one, ");
    watcher.responded(b"part two");
    assert!(invocations.only().is_some(), "still open");
    watcher.response_ended();
    assert_eq!(invocations.only(), None);
    assert_eq!(recorder.closes().len(), 1);
}

#[test]
fn a_head_response_has_no_body_and_an_interim_response_is_not_the_answer() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"HEAD /a HTTP/1.1\r\n\r\n");
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
    assert_eq!(invocations.only(), None, "a HEAD response has no body");
    watcher.requested(b"POST /b HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n");
    watcher.responded(b"HTTP/1.1 100 Continue\r\n\r\n");
    watcher.requested(b"x");
    watcher.responded(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 2\r\n\r\n");
    watcher.requested(b"GET /c HTTP/1.1\r\n\r\n");
    watcher.responded(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");
    assert_eq!(recorder.statuses(), [200, 304, 201]);
    assert_eq!(recorder.invocations().len(), 3);
    assert_eq!(recorder.closes().len(), 3);
    assert_eq!(invocations.only(), None);
}

#[test]
fn a_pipelined_request_falls_back_to_bytes_and_the_first_stays_open_until_the_close() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n");
    assert_eq!(recorder.invocations().len(), 1, "the second is not read");
    let first = recorder.invocations()[0].clone();
    assert_eq!(
        invocations.only(),
        None,
        "the pipelined connection hides it"
    );
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(recorder.closes().is_empty(), "nothing more is read");
    watcher.closed();
    assert_eq!(invocations.only(), None);
    assert_eq!(
        recorder.closes(),
        [(
            first,
            Some("a request was sent before the one before it was answered".to_string())
        )]
    );
}

/// **An accepted switch ends the request that asked for it and hides every invocation until the
/// connection closes**, whatever the protocol: a WebSocket, an `h2c` upgrade whose HTTP/2
/// requests follow on the same connection, or a `CONNECT` tunnel that may carry requests of its
/// own. No later request inherits the first one's id, and another connection's request is not
/// named either while it lives.
#[test]
fn an_accepted_switch_closes_its_request_and_hides_every_invocation_until_the_close() {
    let cases: [(&[u8], &[u8], &str); 3] = [
        (
            b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x02hi",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x82\x01!",
            "the connection was upgraded",
        ),
        (
            b"GET / HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
              HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n\x00\x00\x00\x04\x00",
            "the connection was upgraded",
        ),
        (
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\n\x16\x03\x01",
            b"HTTP/1.1 200 Connection Established\r\n\r\n\x16\x03\x03",
            "the connection became a CONNECT tunnel",
        ),
    ];
    for (request, response, reason) in cases {
        let (mut watcher, recorder, invocations) = watched();
        watcher.requested(request);
        let first = invocations.only().expect("the request is open");
        watcher.responded(response);
        assert_eq!(
            recorder.closes(),
            [(first.clone(), Some(reason.to_string()))],
            "{reason}: the request that asked for the switch ends at the switch"
        );
        watcher.requested(b"GET /not-a-request HTTP/1.1\r\n\r\n");
        assert_eq!(
            recorder.invocations().len(),
            1,
            "{reason}: nothing after is read"
        );
        assert_eq!(
            invocations.only(),
            None,
            "{reason}: no later request is named"
        );

        let mut other = Watcher::new(8080, Arc::clone(&invocations), None, None);
        other.requested(b"GET /other HTTP/1.1\r\n\r\n");
        assert_eq!(
            invocations.only(),
            None,
            "{reason}: nor another connection's"
        );
        watcher.closed();
        assert!(
            invocations.only().is_some(),
            "{reason}: named once it closed"
        );
        assert_eq!(recorder.closes().len(), 1, "{reason}: closed once");
    }
}

/// **A final response to an `Expect: 100-continue` request whose body was never sent stops the
/// reading**: the caller may send its next request in place of the body (RFC 9110), so those
/// bytes are never tapped as the first request's body.
#[test]
fn a_final_answer_to_an_unsent_expect_body_stops_the_reading() {
    let (mut watcher, recorder, invocations) = watched();
    watcher
        .requested(b"POST /upload HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n");
    watcher.responded(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n");
    watcher.requested(b"GET /next HTTP/1.1\r\n\r\n");
    let first = recorder.invocations()[0].clone();
    assert!(
        recorder.body(&first).is_empty(),
        "the next request is not the first one's body: {:?}",
        recorder.events()
    );
    assert_eq!(
        recorder.invocations().len(),
        1,
        "the next request is not read"
    );
    assert_eq!(recorder.statuses(), [417]);
    assert_eq!(invocations.only(), None, "the unread connection hides it");
    watcher.closed();
    assert_eq!(
        recorder.closes(),
        [(
            first,
            Some(
                "a final response answered an `Expect: 100-continue` request before its body"
                    .to_string()
            )
        )]
    );

    // After a `100`, the body follows as usual.
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"POST /a HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n");
    watcher.responded(b"HTTP/1.1 100 Continue\r\n\r\n");
    watcher.responded(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
    watcher.requested(b"x");
    watcher.requested(b"GET /b HTTP/1.1\r\n\r\n");
    assert_eq!(recorder.invocations().len(), 2);
    assert_eq!(recorder.body(&recorder.invocations()[0]), b"x");
    assert!(invocations.only().is_some(), "the second request is named");
}

/// **A refused upgrade leaves a connection whose later requests no id can name**: while it lives,
/// no invocation is the only one open, not even another connection's, and its own open request
/// closes with the connection.
#[test]
fn a_refused_upgrade_hides_every_invocation_until_its_connection_closes() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(
        b"GET / HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
          HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
    );
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    watcher.requested(b"POST /decide HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    watcher.requested(b"POST /decide HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(
        recorder.invocations().len(),
        1,
        "the later requests are not read"
    );
    assert_eq!(invocations.only(), None);

    let mut other = Watcher::new(8080, Arc::clone(&invocations), None, None);
    other.requested(b"GET /other HTTP/1.1\r\n\r\n");
    assert_eq!(
        invocations.only(),
        None,
        "another connection's request is not named either"
    );
    watcher.closed();
    assert!(
        invocations.only().is_some(),
        "the other request is named once the connection closes"
    );
    assert_eq!(
        recorder.closes()[0].1.as_deref(),
        Some("an upgrade or CONNECT request was answered without one")
    );
    other.closed();
    assert_eq!(invocations.only(), None);
}

#[test]
fn the_first_unread_connection_and_each_power_of_two_are_printed() {
    let printed: Vec<u64> = (1..=9).filter(|count| reported(*count)).collect();
    assert_eq!(printed, [1, 2, 4, 8]);
}

#[test]
fn bytes_that_are_not_http_fall_back_to_a_byte_relay() {
    for bytes in [
        &b"\x16\x03\x01\x02\x00 not http\r\n\r\n"[..],
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x12\x04\x00",
        b"GET / HTTP/1.1\nHost: a\n\n",
        b"GET  / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n",
        b"GET /\x7f HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
        b"GET /\x00 HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\n\r\n",
        b"GET / HTTP/1.1\r\n\tfolded: a\r\n\r\n",
        b"GET / HTTP/1.1\r\n: no-name\r\n\r\n",
    ] {
        let (mut watcher, recorder, invocations) = watched();
        watcher.requested(bytes);
        watcher.requested(b"GET / HTTP/1.1\r\n\r\n");
        assert!(
            recorder.events().is_empty(),
            "{:?}: {:?}",
            String::from_utf8_lossy(bytes),
            recorder.events()
        );
        assert_eq!(invocations.only(), None);
    }
}

#[test]
fn what_httparse_takes_but_the_reader_does_not_falls_back() {
    for bytes in [
        &b"GET /caf\xc3\xa9 HTTP/1.1\r\n\r\n"[..],
        b"\r\nGET / HTTP/1.1\r\nHost: a\n\r\n",
    ] {
        let (mut watcher, recorder, _invocations) = watched();
        watcher.requested(bytes);
        assert!(recorder.events().is_empty(), "{bytes:?}");
    }
    for bytes in [
        &b"\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 099 Low\r\n\r\n",
    ] {
        let (mut watcher, recorder, _invocations) = watched();
        watcher.requested(b"GET / HTTP/1.1\r\n\r\n");
        watcher.responded(bytes);
        assert!(recorder.statuses().is_empty(), "{bytes:?}");
    }
    let mut chunked = Chunked::new();
    assert!(
        chunked.feed(b"\r\n", &mut |_| {}).is_err(),
        "an empty chunk-size line is not a size of zero"
    );
}

#[test]
fn a_request_that_frames_its_body_two_ways_falls_back_and_closes_with_the_reason() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(
        b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert_eq!(recorder.invocations().len(), 1, "the request was read");
    assert_eq!(
        invocations.only(),
        None,
        "a connection no id can name hides it"
    );
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(recorder.closes().is_empty(), "nothing more is read");
    drop(watcher);
    let closes = recorder.closes();
    assert_eq!(closes.len(), 1);
    assert_eq!(
        closes[0].1.as_deref(),
        Some("a head states both Transfer-Encoding and Content-Length")
    );
}

#[test]
fn a_response_with_no_request_falls_back() {
    let (mut watcher, recorder, _invocations) = watched();
    watcher.responded(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    watcher.requested(b"GET / HTTP/1.1\r\n\r\n");
    assert!(recorder.events().is_empty());
}

#[test]
fn a_head_over_the_limit_or_with_too_many_headers_falls_back() {
    let (mut watcher, recorder, _invocations) = watched();
    watcher.requested(b"GET / HTTP/1.1\r\nX-Long: ");
    watcher.requested(&vec![b'a'; MAXIMUM_HEAD_BYTES + 1]);
    watcher.requested(b"\r\n\r\n");
    assert!(recorder.events().is_empty());

    let (mut watcher, recorder, _invocations) = watched();
    watcher.requested(&b"\r\n".repeat(MAXIMUM_HEAD_BYTES));
    watcher.requested(b"GET / HTTP/1.1\r\n\r\n");
    assert!(
        recorder.events().is_empty(),
        "leading empty lines count toward the limit"
    );

    let (mut watcher, recorder, _invocations) = watched();
    let mut head = b"GET / HTTP/1.1\r\n".to_vec();
    for index in 0..=MAXIMUM_HEADERS {
        head.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    watcher.requested(&head);
    assert!(recorder.events().is_empty());
}

#[test]
fn a_closed_connection_ends_the_open_invocation() {
    let (mut watcher, recorder, invocations) = watched();
    watcher.requested(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial");
    assert!(invocations.only().is_some());
    watcher.closed();
    assert_eq!(invocations.only(), None);
    assert_eq!(recorder.closes().len(), 1);
}

/// The method and target of a request head whose start line is `line`.
fn request_line(line: &[u8]) -> Result<(String, String), String> {
    let head = parse_head(&[line, b"\r\n\r\n"].concat(), true)?;
    Ok((head.method, head.path))
}

/// The status of a response head whose start line is `line`.
fn status_line(line: &[u8]) -> Result<u16, String> {
    Ok(parse_head(&[line, b"\r\n\r\n"].concat(), false)?.status)
}

/// The one header of a request head that holds only `line`.
fn header_line(line: &[u8]) -> Result<(String, String), String> {
    let head = parse_head(&[b"GET / HTTP/1.1\r\n", line, b"\r\n\r\n"].concat(), true)?;
    Ok(head.headers.into_iter().next().unwrap_or_default())
}

#[test]
fn start_lines_are_read_strictly() {
    assert_eq!(
        request_line(b"POST /a?b=c HTTP/1.0"),
        Ok(("POST".to_string(), "/a?b=c".to_string()))
    );
    for line in [
        &b"POST /a"[..],
        b"POST /a HTTP/1.1 x",
        b"POST /a HTTP/2",
        b"P(ST /a HTTP/1.1",
    ] {
        assert!(request_line(line).is_err(), "{line:?}");
    }
    assert_eq!(status_line(b"HTTP/1.1 200 OK"), Ok(200));
    assert_eq!(status_line(b"HTTP/1.1 204"), Ok(204));
    assert_eq!(status_line(b"HTTP/1.0 404 Not Found"), Ok(404));
    for line in [
        &b"HTTP/1.1 20"[..],
        b"HTTP/1.1 2000 OK",
        b"HTTP/1.1 099 Low",
        b"HTTP/1.1  200 OK",
        b"HTTP/2 200 OK",
    ] {
        assert!(status_line(line).is_err(), "{line:?}");
    }
    assert_eq!(
        header_line(b"Content-Type:  text/plain \t"),
        Ok(("content-type".to_string(), "text/plain".to_string()))
    );
}

#[test]
fn chunk_sizes_are_hexadecimal_and_bounded() {
    assert_eq!(chunk_size(b"1A"), Ok(26));
    assert_eq!(chunk_size(b"ff ;name=value"), Ok(255));
    assert_eq!(chunk_size(b"ffffffffffffffff"), Ok(u64::MAX));
    for line in [
        &b""[..],
        b"g",
        b"-1",
        b"+1",
        b"0x10",
        b"1 2",
        b"1\x00",
        b"12345678901234567",
        b"00000000000000001",
        b" ff",
        b";name=value",
        b"1;a\rb",
    ] {
        assert!(chunk_size(line).is_err(), "{line:?}");
    }
    let mut chunked = Chunked::new();
    assert!(
        chunked.feed(b"5\nhello", &mut |_| {}).is_err(),
        "a chunk-size line ends with CRLF, not a bare LF"
    );
    // The largest size is read, and its data runs on without the reader ever ending it.
    let mut chunked = Chunked::new();
    let mut seen = 0;
    assert_eq!(
        chunked.feed(b"ffffffffffffffff\r\nabc", &mut |bytes| seen += bytes.len()),
        Ok(None)
    );
    assert_eq!(seen, 3);
    let mut chunked = Chunked::new();
    assert!(
        chunked
            .feed(&vec![b'1'; MAXIMUM_LINE_BYTES + 1], &mut |_| {})
            .is_err()
    );
    let mut chunked = Chunked::new();
    assert!(
        chunked.feed(b"1\r\naXX", &mut |_| {}).is_err(),
        "data ends with CRLF"
    );
}

// ─── Withholding ────────────────────────────────────────────────────────────────

/// The header the withholding tests remove.
const WITHHELD: &str = "txn-token";

/// A watcher that withholds [`WITHHELD`], whose tap and receiver are one recorder.
fn withholding() -> (Watcher, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let withhold = Withhold {
        names: vec![WITHHELD.to_string()],
        to: Arc::clone(&recorder) as Arc<dyn crate::Withheld>,
    };
    let watcher = Watcher::new(
        8080,
        Arc::new(Invocations::new()),
        Some(Arc::clone(&recorder) as Arc<dyn Tap>),
        Some(Arc::new(withhold)),
    );
    (watcher, recorder)
}

/// Feed `bytes` to `watcher` in pieces of `step` bytes, and answer what the relay writes, or
/// `None` once the watcher ends the connection.
fn forwarded(watcher: &mut Watcher, bytes: &[u8], step: usize) -> Option<Vec<u8>> {
    let mut written = Vec::new();
    for piece in bytes.chunks(step) {
        let mut out = Vec::new();
        match watcher.forward(piece, &mut out) {
            Forward::Same => written.extend_from_slice(piece),
            Forward::Rewritten => written.extend_from_slice(&out),
            Forward::Close => return None,
        }
    }
    Some(written)
}

/// **The agent never reads a withheld header**: whatever the read boundaries, the relay writes the
/// head without the header's line, in any case, and every other byte as it came, the empty line
/// before a request line, the body, and a second keep-alive request included. The value goes to
/// the receiver before the tap hears of the request, the tap never sees the header, and the
/// receiver hears when each invocation ends.
#[test]
fn a_withheld_header_never_reaches_the_agent_and_its_value_goes_to_the_receiver_first() {
    let first = b"\r\nPOST /invocations HTTP/1.1\r\nHost: agent\r\nTxn-Token: secret-one\r\n\
        Accept: */*\r\nContent-Length: 5\r\n\r\nhello";
    let second = b"GET /next HTTP/1.1\r\nTxn-Token-Extra: kept\r\nTXN-TOKEN: secret-three\r\n\r\n";
    let second_written = b"GET /next HTTP/1.1\r\nTxn-Token-Extra: kept\r\n\r\n";
    let expected = b"\r\nPOST /invocations HTTP/1.1\r\nHost: agent\r\nAccept: */*\r\n\
        Content-Length: 5\r\n\r\nhello";
    for step in [1, 2, 7, 64, first.len()] {
        let (mut watcher, recorder) = withholding();
        let written = forwarded(&mut watcher, first, step).expect("the connection stays open");
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(expected),
            "read {step} bytes at a time"
        );
        // The second follows the first's response, as a keep-alive caller sends it.
        watcher.responded(b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(
            forwarded(&mut watcher, second, step).as_deref(),
            Some(&second_written[..])
        );
        let ids = recorder.invocations();
        assert_eq!(ids.len(), 2, "both requests are read");
        assert_eq!(
            recorder.withheld(),
            [
                (
                    ids[0].clone(),
                    vec![(WITHHELD.to_string(), "secret-one".to_string())]
                ),
                (
                    ids[1].clone(),
                    vec![(WITHHELD.to_string(), "secret-three".to_string())]
                ),
            ],
            "one handover per request, under its own invocation"
        );
        let events = recorder.events();
        let handed = events
            .iter()
            .position(|event| matches!(event, Event::Withheld { .. }))
            .expect("handed over");
        let tapped = events
            .iter()
            .position(|event| matches!(event, Event::Request { .. }))
            .expect("tapped");
        assert!(
            handed < tapped,
            "the value is handed over first: {events:?}"
        );
        assert!(
            !format!("{events:?}")
                .replace("secret-one", "")
                .replace("secret-three", "")
                .contains("secret-"),
            "the tap never sees a value: {events:?}"
        );
        assert_eq!(recorder.body(&ids[0]), b"hello");
        watcher.responded(b"HTTP/1.1 204 No Content\r\n\r\n");
        let forgotten: Vec<String> = recorder
            .events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Forgotten { invocation } => Some(invocation),
                _ => None,
            })
            .collect();
        assert_eq!(forgotten, ids, "the receiver hears each invocation end");
    }
}

/// **A withheld header sent twice closes the connection**, since a token header has one value and
/// no joined value would be the caller's.
#[test]
fn a_repeated_withheld_header_closes_the_connection() {
    let (mut watcher, recorder) = withholding();
    let request = b"GET / HTTP/1.1\r\nTxn-Token: one\r\ntxn-token: two\r\n\r\n";
    assert_eq!(forwarded(&mut watcher, request, request.len()), None);
    assert!(recorder.withheld().is_empty(), "nothing is handed over");
}

/// **A withholding connection the watcher can no longer read is closed, and nothing of its head
/// is written**: a head that is not HTTP/1.1, a body framed two ways, a pipelined request, and a
/// head over the limit.
#[test]
fn a_withholding_connection_that_cannot_be_read_is_closed_before_the_head_is_written() {
    for request in [
        &b"GET / HTTP/1.1\r\ntxn-token: secret\r\nBad Header\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\ntxn-token: secret\r\nContent-Length: 1\r\n\
          Transfer-Encoding: chunked\r\n\r\n",
        b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\ntxn-token: secret\r\n\r\n",
        // Spellings a lenient reader would take as the header, which the rewrite would miss.
        b"GET / HTTP/1.1\r\nTxn-Token : secret\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Other: a\r\n Txn-Token: secret\r\n\r\n",
        b"GET / HTTP/1.1\r\nTxn-Token: secret\nHost: a\r\n\r\n",
    ] {
        let (mut watcher, _recorder) = withholding();
        assert_eq!(
            forwarded(&mut watcher, request, request.len()),
            None,
            "{}",
            String::from_utf8_lossy(request)
        );
    }
    let (mut watcher, _recorder) = withholding();
    let mut long = b"GET / HTTP/1.1\r\ntxn-token: secret\r\nX-Long: ".to_vec();
    long.extend(vec![b'a'; MAXIMUM_HEAD_BYTES + 1]);
    let mut closed = false;
    for piece in long.chunks(4096) {
        let mut out = Vec::new();
        match watcher.forward(piece, &mut out) {
            Forward::Rewritten => assert!(out.is_empty(), "a partial head is held back"),
            Forward::Close => {
                closed = true;
                break;
            }
            Forward::Same => panic!("a withholding watcher rewrites"),
        }
    }
    assert!(closed, "a head over the limit closes the connection");
}

/// **An upgrade is relayed as bytes only once the agent accepts it**: its head loses the withheld
/// header; a byte before the answer, a next request after a refused upgrade, and one after a
/// response the watcher cannot read each close the connection; after a `101`, the other
/// protocol's bytes pass as they come.
#[test]
fn a_withholding_connection_relays_bytes_only_after_an_accepted_upgrade() {
    let upgrade = b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
        txn-token: secret\r\n\r\n";
    let rewritten = b"GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    let next = b"GET / HTTP/1.1\r\ntxn-token: later\r\n\r\n";

    let (mut watcher, _recorder) = withholding();
    assert_eq!(
        forwarded(&mut watcher, upgrade, 5).as_deref(),
        Some(&rewritten[..])
    );
    assert_eq!(
        forwarded(&mut watcher, b"\x81\x00", 2),
        None,
        "a byte before the answer"
    );

    let (mut watcher, recorder) = withholding();
    forwarded(&mut watcher, upgrade, upgrade.len()).expect("open");
    watcher.responded(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n");
    let frames = [&b"\x81\x85\x00\x00\x00\x00"[..], next].concat();
    assert_eq!(
        forwarded(&mut watcher, &frames, 9),
        Some(frames.clone()),
        "the other protocol's bytes pass"
    );
    assert_eq!(recorder.withheld().len(), 1);

    for answer in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        b"not http\r\n\r\n",
    ] {
        let (mut watcher, _recorder) = withholding();
        forwarded(&mut watcher, upgrade, upgrade.len()).expect("open");
        watcher.responded(answer);
        assert_eq!(
            forwarded(&mut watcher, next, 4),
            None,
            "a request after {:?} would go unread",
            String::from_utf8_lossy(answer)
        );
    }
}

/// **No other place in a request carries a withheld header past the watcher**: a chunked trailer
/// closes the connection before any byte of it is written, at every read boundary, and so do a
/// `CONNECT` and an upgrade to a protocol other than WebSocket, such as `h2c`, whose later requests
/// the watcher could not read.
#[test]
fn a_trailer_a_tunnel_or_a_non_websocket_upgrade_closes_a_withholding_connection() {
    let head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
    let trailer = b"0\r\nTxn-Token: secret-in-a-trailer\r\n\r\n";
    for step in 1..=trailer.len() {
        let (mut watcher, _recorder) = withholding();
        let mut written = forwarded(&mut watcher, head, head.len()).expect("open");
        let mut closed = false;
        for piece in trailer.chunks(step) {
            let mut out = Vec::new();
            match watcher.forward(piece, &mut out) {
                Forward::Rewritten => written.extend_from_slice(&out),
                Forward::Close => {
                    closed = true;
                    break;
                }
                Forward::Same => panic!("a withholding watcher rewrites"),
            }
        }
        assert!(closed, "read {step} bytes at a time");
        assert!(
            !String::from_utf8_lossy(&written).contains("Txn"),
            "read {step} bytes at a time: {}",
            String::from_utf8_lossy(&written)
        );
    }
    let (mut watcher, _recorder) = withholding();
    let ended = [&head[..], b"0\r\n\r\n"].concat();
    assert_eq!(
        forwarded(&mut watcher, &ended, 1),
        Some(ended.clone()),
        "a body with no trailer passes"
    );

    for request in [
        &b"CONNECT orders.acme.example:443 HTTP/1.1\r\nHost: orders.acme.example:443\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
          HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n",
    ] {
        let (mut watcher, recorder) = withholding();
        assert_eq!(forwarded(&mut watcher, request, 5), None);
        assert!(
            recorder.invocations().is_empty(),
            "no invocation is left open"
        );
    }
}

/// A head without a withheld header passes byte for byte, and hands nothing over.
#[test]
fn a_head_without_a_withheld_header_passes_as_it_came() {
    let (mut watcher, recorder) = withholding();
    let request = b"GET / HTTP/1.1\r\nHost: a\r\nX-Txn-Token: kept\r\n\r\n";
    assert_eq!(
        forwarded(&mut watcher, request, 3).as_deref(),
        Some(&request[..])
    );
    assert!(recorder.withheld().is_empty());
    assert_eq!(recorder.invocations().len(), 1);
}
