//! An observer of the exchanges the gateway relays: the request as the workload sent it, and the
//! response as the workload receives it.
//!
//! | Item | Role |
//! |---|---|
//! | [`ExchangeTap`] | which hosts are copied, and who observes each copied exchange |
//! | [`ExchangeObserver`] | one exchange's response head, body chunks, and end |
//! | [`TappedRequest`] | the copy of one request, taken before any capability edited it |
//! | [`ExchangeOutcome`] | how an observed exchange ended |

#[cfg(feature = "tls-intercept")]
use crate::boundary::HeaderMap;

/// The most request-body bytes a copy holds.
#[cfg(feature = "tls-intercept")]
const TAP_BODY_LIMIT: usize = 1024 * 1024;

/// The headers no copy holds, by lowercase name: those that carry a caller's, a session's, or a
/// signer's credential.
#[cfg(feature = "tls-intercept")]
const TAP_FLOOR: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-amz-security-token",
];

/// One request as the workload sent it, before any capability edited it.
pub struct TappedRequest<'a> {
    /// The destination host.
    pub host: &'a str,
    /// The destination port.
    pub port: u16,
    /// The request method.
    pub method: &'a str,
    /// The canonical path the gateway judged, and the workload's query when it sent one.
    pub path: &'a str,
    /// The workload's headers, with lowercase names, in the order it sent them, without the floor
    /// and without any header a credential route edits.
    pub headers: &'a [(String, String)],
    /// At most the first 1 MiB of the body.
    pub body: &'a [u8],
    /// Whether the body was longer than the copy, or streamed past the gateway's read limit.
    pub truncated: bool,
}

// By hand, so a printed copy shows no header, path, or body (crate guidance).
impl std::fmt::Debug for TappedRequest<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TappedRequest")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("body_bytes", &self.body.len())
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// How an observed exchange ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExchangeOutcome {
    /// The whole response passed to the workload.
    Completed,
    /// The upstream failed before or during the response.
    Failed,
    /// An egress control refused the response.
    Refused,
    /// The exchange ended before its response did: the workload went away, or the gateway
    /// answered in the upstream's place.
    Abandoned,
}

/// Decides which exchanges the gateway copies, and receives each copy.
pub trait ExchangeTap: Send + Sync + std::fmt::Debug {
    /// Whether an exchange to `host` on `port` is copied.
    fn taps(&self, host: &str, port: u16) -> bool;

    /// The request of one exchange the gateway is about to send; the observer of its response, or
    /// `None` to observe no more of it.
    fn request(&self, request: &TappedRequest<'_>) -> Option<Box<dyn ExchangeObserver>>;
}

/// Receives one exchange's response.
pub trait ExchangeObserver: Send {
    /// The response head, without the floor's headers.
    fn response(&mut self, status: u16, headers: &[(String, String)]);

    /// `bytes` of the response body at `offset`, after leak-back redaction.
    fn data(&mut self, offset: u64, bytes: &[u8]);

    /// The exchange ended.
    fn end(self: Box<Self>, outcome: ExchangeOutcome);
}

/// A request's copy, taken before the request was edited.
#[cfg(feature = "tls-intercept")]
pub(crate) struct Copied {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
}

#[cfg(feature = "tls-intercept")]
impl Copied {
    /// A copy of `headers` and `body` when `tap` takes exchanges to `host` on `port`; `streamed`
    /// says the body went past the gateway's read limit, so `body` does not hold it.
    pub(crate) fn of(
        tap: Option<&dyn ExchangeTap>,
        host: &str,
        port: u16,
        headers: &HeaderMap,
        body: &[u8],
        streamed: bool,
    ) -> Option<Self> {
        if !tap?.taps(host, port) {
            return None;
        }
        Some(Self {
            headers: above_floor(headers),
            body: body[..body.len().min(TAP_BODY_LIMIT)].to_vec(),
            truncated: streamed || body.len() > TAP_BODY_LIMIT,
        })
    }

    /// Drop each header whose values differ in `edited`, the request after every capability ran,
    /// so no copy holds a header a credential route names, even as a placeholder.
    pub(crate) fn without_edited(mut self, edited: &HeaderMap) -> Self {
        let before = self.headers.clone();
        self.headers.retain(|(name, _)| {
            values_of(before.iter().map(|(n, v)| (n.as_str(), v.as_str())), name)
                == values_of(edited.iter(), name)
        });
        self
    }

    /// Hand this copy of the request to `host:port` to `tap`; the guard of its response, when the
    /// tap observes it.
    pub(crate) fn start(
        self,
        tap: &dyn ExchangeTap,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Option<Observing> {
        tap.request(&TappedRequest {
            host,
            port,
            method,
            path,
            headers: &self.headers,
            body: &self.body,
            truncated: self.truncated,
        })
        .map(|observer| Observing {
            observer: Some(observer),
            offset: 0,
        })
    }
}

/// One observed exchange, which ends as abandoned unless it is ended otherwise.
#[cfg(feature = "tls-intercept")]
pub(crate) struct Observing {
    observer: Option<Box<dyn ExchangeObserver>>,
    offset: u64,
}

#[cfg(feature = "tls-intercept")]
impl Observing {
    /// The response head, without the floor's headers.
    pub(crate) fn response(&mut self, status: u16, headers: &HeaderMap) {
        if let Some(observer) = &mut self.observer {
            observer.response(status, &above_floor(headers));
        }
    }

    /// The next `bytes` of the response body.
    pub(crate) fn data(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(observer) = &mut self.observer {
            observer.data(self.offset, bytes);
        }
        self.offset += bytes.len() as u64;
    }

    /// End the exchange with `outcome`.
    pub(crate) fn end(mut self, outcome: ExchangeOutcome) {
        if let Some(observer) = self.observer.take() {
            observer.end(outcome);
        }
    }
}

#[cfg(feature = "tls-intercept")]
impl Drop for Observing {
    fn drop(&mut self) {
        if let Some(observer) = self.observer.take() {
            observer.end(ExchangeOutcome::Abandoned);
        }
    }
}

/// Each value of the header `name` in `headers`, in order, matching names without regard to case.
#[cfg(feature = "tls-intercept")]
fn values_of<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>, name: &str) -> Vec<&'a str> {
    headers
        .filter(|(held, _)| held.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
        .collect()
}

/// The headers of `headers` the floor does not name, with lowercase names.
#[cfg(feature = "tls-intercept")]
fn above_floor(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .filter(|(name, _)| !TAP_FLOOR.contains(&name.as_str()))
        .map(|(name, value)| (name, value.to_string()))
        .collect()
}

#[cfg(all(test, feature = "tls-intercept"))]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Default)]
    struct Seen(Mutex<Vec<String>>);

    struct Observer(Arc<Seen>);

    impl ExchangeObserver for Observer {
        fn response(&mut self, status: u16, headers: &[(String, String)]) {
            let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
            self.0
                .0
                .lock()
                .unwrap()
                .push(format!("{status} {}", names.join(",")));
        }
        fn data(&mut self, offset: u64, bytes: &[u8]) {
            self.0
                .0
                .lock()
                .unwrap()
                .push(format!("{offset}+{}", bytes.len()));
        }
        fn end(self: Box<Self>, outcome: ExchangeOutcome) {
            self.0
                .0
                .lock()
                .unwrap()
                .push(format!("{outcome:?}").to_lowercase());
        }
    }

    #[derive(Debug)]
    struct Everything(Arc<Seen>);

    impl ExchangeTap for Everything {
        fn taps(&self, host: &str, _port: u16) -> bool {
            host == "h"
        }
        fn request(&self, request: &TappedRequest<'_>) -> Option<Box<dyn ExchangeObserver>> {
            let names: Vec<&str> = request
                .headers
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            self.0.0.lock().unwrap().push(format!(
                "{} {} {} {}",
                request.method,
                names.join(","),
                request.body.len(),
                request.truncated
            ));
            Some(Box::new(Observer(Arc::clone(&self.0))))
        }
    }

    /// **A copy holds every header but the floor, whatever the vendor**, and cuts the body.
    #[test]
    fn a_copy_drops_the_floor_and_cuts_the_body() {
        let headers = HeaderMap::from_pairs(
            [
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer phantom"),
                ("Cookie", "a=b"),
                ("X-Amz-Security-Token", "t"),
                ("X-Request-Trace", "ENABLED"),
                ("Proxy-Authorization", "Basic x"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string())),
        );
        let seen = Arc::new(Seen::default());
        let tap = Everything(Arc::clone(&seen));
        let body = vec![b'x'; TAP_BODY_LIMIT + 1];
        assert!(
            Copied::of(Some(&tap), "other", 443, &headers, &body, false).is_none(),
            "a host the tap does not take is not copied"
        );
        assert!(Copied::of(None, "h", 443, &headers, &body, false).is_none());
        let copied = Copied::of(Some(&tap), "h", 443, &headers, &body, false).expect("tapped");
        assert_eq!(
            copied.headers,
            [
                ("content-type".to_string(), "application/json".to_string()),
                ("x-request-trace".to_string(), "ENABLED".to_string()),
            ]
        );
        assert_eq!(copied.body.len(), TAP_BODY_LIMIT);
        assert!(copied.truncated);
        let streamed = Copied::of(Some(&tap), "h", 443, &headers, b"", true).expect("tapped");
        assert!(streamed.truncated, "a streamed body is not in the copy");
    }

    /// **A header a credential route edits leaves the copy**: one whose value changed, one that
    /// was stripped, and one repeated header with a changed value; headers no edit touched stay.
    #[test]
    fn a_header_a_credential_route_edits_leaves_the_copy() {
        let pairs = |pairs: &[(&str, &str)]| {
            HeaderMap::from_pairs(
                pairs
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string())),
            )
        };
        let sent = pairs(&[
            ("Accept", "*/*"),
            ("X-Api-Key", "placeholder"),
            ("X-Strip", "phantom"),
            ("X-Two", "1"),
            ("X-Two", "2"),
        ]);
        let edited = pairs(&[
            ("Accept", "*/*"),
            ("x-api-key", "real"),
            ("X-Two", "1"),
            ("X-Two", "3"),
        ]);
        let seen = Arc::new(Seen::default());
        let tap = Everything(Arc::clone(&seen));
        let copied = Copied::of(Some(&tap), "h", 443, &sent, b"", false)
            .expect("tapped")
            .without_edited(&edited);
        assert_eq!(copied.headers, [("accept".to_string(), "*/*".to_string())]);
    }

    #[test]
    fn a_response_drops_the_floor_and_an_unended_exchange_is_abandoned() {
        let seen = Arc::new(Seen::default());
        let tap = Everything(Arc::clone(&seen));
        let request = HeaderMap::from_pairs([("Accept".to_string(), "*/*".to_string())]);
        let copy = || Copied::of(Some(&tap), "h", 443, &request, b"{}", false).expect("tapped");
        let mut observing = copy().start(&tap, "h", 443, "POST", "/").expect("observed");
        let headers = HeaderMap::from_pairs(
            [
                ("Content-Type", "application/json"),
                ("Set-Cookie", "session=1"),
                ("X-Request-Id", "r"),
                ("X-Output-Tokens", "7"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string())),
        );
        observing.response(200, &headers);
        observing.data(b"abc");
        observing.data(b"");
        observing.data(b"de");
        drop(observing);
        let mut ended = copy().start(&tap, "h", 443, "GET", "/").expect("observed");
        ended.data(b"x");
        ended.end(ExchangeOutcome::Completed);
        assert_eq!(
            *seen.0.lock().unwrap(),
            [
                "POST accept 2 false",
                "200 content-type,x-request-id,x-output-tokens",
                "0+3",
                "3+2",
                "abandoned",
                "GET accept 2 false",
                "0+1",
                "completed",
            ]
        );
    }
}
