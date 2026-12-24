//! What an HTTP-mode relay tells an observer about each request it relays.

/// An observer of the requests an HTTP-mode relay carries, which the relay calls before it writes
/// the bytes a call describes, so a call must return without waiting.
pub trait Tap: Send + Sync {
    /// A request head was read: its method, its target as sent, and every header the agent reads,
    /// with its name in lowercase, in the order the caller sent them; a withheld header is never
    /// here.
    fn request(&self, invocation: &str, method: &str, path: &str, headers: &[(String, String)]);

    /// `bytes` of `invocation`'s request body at `offset` in that body, without its chunked coding.
    fn data(&self, invocation: &str, offset: u64, bytes: &[u8]);

    /// The final response head of `invocation`, with lowercase header names.
    fn response(&self, invocation: &str, status: u16, headers: &[(String, String)]);

    /// `invocation` ended, and `fallback` names why its connection became bytes alone, if it did.
    fn close(&self, invocation: &str, fallback: Option<&str>);
}

/// The receiver of the request headers an HTTP-mode relay withholds from the agent, which the
/// relay calls before the agent or the [`Tap`] reads the head, so a call must return without
/// waiting.
pub trait Withheld: Send + Sync {
    /// `headers` were removed from the request head of `invocation`: lowercase names, each once,
    /// and each value as the caller sent it.
    fn withheld(&self, invocation: &str, headers: &[(String, String)]);

    /// `invocation` ended, so whatever was kept for it can go.
    fn closed(&self, invocation: &str) {
        let _ = invocation;
    }
}
