//! Box-authored invocation ids, and the registry of the ones open now.

use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// What hears each connection that becomes unread, with its port and reason, and each that closes,
/// with its port and `None`.
type UnreadObserver = Box<dyn Fn(u16, Option<&str>) + Send + Sync>;

/// The requests the box's HTTP-mode relays have open, each from its head until its response
/// completes or its connection closes, which no byte the agent sends can name.
pub struct Invocations {
    open: Mutex<Open>,
    /// The keyed hash that makes each id's random part, which the standard library seeds from the
    /// operating system.
    keys: std::collections::hash_map::RandomState,
    minted: AtomicU64,
    observer: Option<UnreadObserver>,
    /// Held while the observer runs, so it hears each change in the order the changes were made,
    /// while a reader of [`Self::only`] never waits for it.
    reporting: Mutex<()>,
}

impl std::fmt::Debug for Invocations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Invocations")
            .field("open", &self.open)
            .field("observed", &self.observer.is_some())
            .finish_non_exhaustive()
    }
}

/// What is open now.
#[derive(Debug, Default)]
struct Open {
    ids: Vec<String>,
    /// Connections relayed as bytes alone, whose requests no id can name.
    unread: usize,
}

impl Default for Invocations {
    fn default() -> Self {
        Self::new()
    }
}

impl Invocations {
    /// A registry with nothing open.
    pub fn new() -> Self {
        Self {
            open: Mutex::new(Open::default()),
            keys: std::collections::hash_map::RandomState::new(),
            minted: AtomicU64::new(0),
            observer: None,
            reporting: Mutex::new(()),
        }
    }

    /// A registry with nothing open that tells `observer` when a connection to the agent's port
    /// becomes unread, with the reason, and when it closes, with `None`.
    pub fn observed(observer: impl Fn(u16, Option<&str>) + Send + Sync + 'static) -> Self {
        Self {
            observer: Some(Box::new(observer)),
            ..Self::new()
        }
    }

    /// The one invocation open now, when exactly one is and no unread connection is open.
    pub fn only(&self) -> Option<String> {
        let open = self.open.lock().ok()?;
        match open.ids.as_slice() {
            [one] if open.unread == 0 => Some(one.clone()),
            _ => None,
        }
    }

    /// Whether `id` is open now.
    pub fn is_open(&self, id: &str) -> bool {
        self.open
            .lock()
            .is_ok_and(|open| open.ids.iter().any(|held| held == id))
    }

    /// Mint an id and hold it open: `inv-`, 12 hex digits of milliseconds since the epoch, then 16
    /// of a keyed hash of a counter, so ids sort by time and never repeat in a run.
    pub(crate) fn begin(&self) -> String {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis());
        let id = format!(
            "inv-{:012x}{}",
            millis & 0xffff_ffff_ffff,
            self.random_part(self.minted.fetch_add(1, Ordering::Relaxed))
        );
        if let Ok(mut open) = self.open.lock() {
            open.ids.push(id.clone());
        }
        id
    }

    /// The 16 hex digits of the keyed hash of `count`.
    fn random_part(&self, count: u64) -> String {
        let mut hasher = self.keys.build_hasher();
        hasher.write_u64(count);
        format!("{:016x}", hasher.finish())
    }

    /// Close `id`; closing one that is not open does nothing.
    pub(crate) fn end(&self, id: &str) {
        if let Ok(mut open) = self.open.lock()
            && let Some(index) = open.ids.iter().position(|held| held == id)
        {
            open.ids.remove(index);
        }
    }

    /// Count a connection to the agent's `port` that became unread for `reason`, or one that
    /// closed when `reason` is `None`, and tell the observer.
    pub(crate) fn unread(&self, port: u16, reason: Option<&str>) {
        let _reporting = self.reporting.lock();
        if let Ok(mut held) = self.open.lock() {
            held.unread = match reason {
                Some(_) => held.unread + 1,
                None => held.unread.saturating_sub(1),
            };
        }
        if let Some(observer) = &self.observer {
            observer(port, reason);
        }
    }
}

/// Opening and closing invocations by hand, for the tests of a crate that reads the registry.
#[cfg(any(test, feature = "test-support"))]
impl Invocations {
    /// Open an invocation as an HTTP-mode relay opens one for a request head.
    pub fn open_for_tests(&self) -> String {
        self.begin()
    }

    /// Close `id` as an HTTP-mode relay closes it when its exchange ends.
    pub fn close_for_tests(&self, id: &str) {
        self.end(id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn only_one_open_invocation_is_named() {
        let invocations = Invocations::new();
        assert_eq!(invocations.only(), None);
        let first = invocations.begin();
        assert_eq!(invocations.only(), Some(first.clone()));
        let second = invocations.begin();
        assert_eq!(invocations.only(), None, "two are open");
        assert!(invocations.is_open(&first) && invocations.is_open(&second));
        invocations.end(&first);
        assert!(!invocations.is_open(&first));
        assert_eq!(invocations.only(), Some(second.clone()));
        invocations.end(&second);
        invocations.end(&second);
        assert_eq!(invocations.only(), None);
    }

    /// **An unread connection hides the one open invocation while it lives, and the observer
    /// hears it open and close**, in order.
    #[test]
    fn an_unread_connection_hides_the_one_open_invocation_and_is_reported() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let hearing = Arc::clone(&heard);
        let invocations = Invocations::observed(move |port, reason| {
            hearing
                .lock()
                .unwrap()
                .push((port, reason.map(str::to_string)));
        });
        let id = invocations.begin();
        invocations.unread(8080, Some("an upgrade"));
        assert_eq!(invocations.only(), None);
        invocations.unread(8081, Some("not HTTP"));
        invocations.unread(8081, None);
        assert_eq!(
            invocations.only(),
            None,
            "one such connection is still open"
        );
        invocations.unread(8080, None);
        assert_eq!(invocations.only(), Some(id));
        assert_eq!(
            *heard.lock().unwrap(),
            [
                (8080, Some("an upgrade".to_string())),
                (8081, Some("not HTTP".to_string())),
                (8081, None),
                (8080, None),
            ]
        );
    }

    #[test]
    fn ids_are_unique_and_shaped_as_inv_and_28_hex_digits() {
        let invocations = Invocations::new();
        let ids: Vec<String> = (0..10_000).map(|_| invocations.begin()).collect();
        let unique: std::collections::BTreeSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
        for id in &ids {
            let hex = id.strip_prefix("inv-").expect("the prefix");
            assert_eq!(hex.len(), 28, "{id}");
            assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()), "{id}");
        }
    }

    /// Two registries' first ids share a counter, so only their keys keep them apart, whatever
    /// the clock says.
    #[test]
    fn two_registries_mint_different_ids_for_the_same_count() {
        let (one, other) = (Invocations::new(), Invocations::new());
        assert_ne!(one.random_part(0), other.random_part(0));
        assert_eq!(one.random_part(0), one.random_part(0));
        assert_eq!(
            &one.begin()[16..],
            one.random_part(0),
            "the id ends with the keyed hash of its count"
        );
    }
}
