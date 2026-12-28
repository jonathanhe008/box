//! What an HTTP-mode relay tells an observer about each request it relays.

/// An observer of the requests an HTTP-mode relay carries, which the relay calls before it writes
/// the bytes a call describes, so a call must return without waiting.
pub trait Tap: Send + Sync {
    /// A request head was read: its method, its target as sent, and every header, with its name in
    /// lowercase, in the order the caller sent them.
    fn request(&self, invocation: &str, method: &str, path: &str, headers: &[(String, String)]);

    /// `bytes` of `invocation`'s request body at `offset` in that body, without its chunked coding.
    fn data(&self, invocation: &str, offset: u64, bytes: &[u8]);

    /// The final response head of `invocation`, with lowercase header names.
    fn response(&self, invocation: &str, status: u16, headers: &[(String, String)]);

    /// `invocation` ended, and `fallback` names why its connection became bytes alone, if it did.
    fn close(&self, invocation: &str, fallback: Option<&str>);
}
