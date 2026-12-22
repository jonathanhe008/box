//! Resolve-once + IP pin — the DNS-rebind defense.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{ProxyError, Result};

/// A resolved-and-pinned destination: the IPs `host:port` resolved to, once.
#[derive(Debug, Clone)]
pub(super) struct PinnedDestination {
    /// The port to connect on.
    pub(super) port: u16,
    /// The IPs `host` resolved to — pinned; the connect uses only these.
    pub(super) ips: Vec<IpAddr>,
}

impl PinnedDestination {
    /// Resolve `host:port` **once** to its IPs. An empty resolution or a resolver error is
    /// a fail-closed [`UpstreamConnect`](ProxyError::UpstreamConnect) — never a silent retry that
    /// could re-resolve to a different address.
    #[cfg(test)]
    pub(super) fn resolve(host: &str, port: u16) -> Result<Self> {
        Self::resolve_with_override(host, port, None)
    }

    /// Resolve with an optional pinned IP override for `host` (a supervisor-provided static host→IP
    /// mapping — e.g. a split-horizon endpoint, or a test upstream). When `override_ip` is `Some`,
    /// resolution is that exact IP with no DNS lookup; the DNS-rebind pin still holds because
    /// the connect uses only the pinned address.
    pub(super) fn resolve_with_override(
        host: &str,
        port: u16,
        override_ip: Option<IpAddr>,
    ) -> Result<Self> {
        // An explicit override or a literal IP resolves without a lookup; a name goes through the
        // resolver once.
        let ips: Vec<IpAddr> = if let Some(ip) = override_ip {
            vec![ip]
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            lookup(host, port)?
        };
        Self::answered(host, port, ips)
    }

    fn answered(host: &str, port: u16, ips: Vec<IpAddr>) -> Result<Self> {
        if ips.is_empty() {
            return Err(ProxyError::UpstreamConnect(format!(
                "{host} resolved to no addresses"
            )));
        }
        Ok(Self { port, ips })
    }

    /// A [`PinnedDestination`] built from already-known IPs (e.g. in a test) without a lookup.
    #[cfg(test)]
    pub(super) fn from_ips(port: u16, ips: Vec<IpAddr>) -> Self {
        Self { port, ips }
    }

    /// The exact pinned `SocketAddr`s the connect must use — never re-resolved.
    pub(super) fn pinned_addrs(&self) -> Vec<SocketAddr> {
        self.ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect()
    }
}

/// The system resolver's addresses for `host`.
fn lookup(host: &str, port: u16) -> Result<Vec<IpAddr>> {
    Ok((host, port)
        .to_socket_addrs()
        .map_err(|e| ProxyError::UpstreamConnect(format!("resolving {host}: {e}")))?
        .map(|sa| sa.ip())
        .collect())
}

/// How long a name's answer is reused. The system resolver reports no TTL, so this is a fixed cap.
const DNS_TTL: Duration = Duration::from_secs(30);
/// The names whose answers are kept at once.
const DNS_MAX: usize = 256;

/// Recent answers for looked-up names, so repeated requests to one name skip the lookup. A failed
/// or empty lookup is never kept, and an override or a literal IP never reaches it.
#[derive(Default)]
pub(super) struct DnsCache {
    answers: Mutex<VecDeque<(String, Vec<IpAddr>, Instant)>>,
}

impl DnsCache {
    /// [`PinnedDestination::resolve_with_override`], answering a name from a recent lookup.
    pub(super) fn resolve(
        &self,
        host: &str,
        port: u16,
        override_ip: Option<IpAddr>,
    ) -> Result<PinnedDestination> {
        self.resolve_with(host, port, override_ip, lookup)
    }

    fn resolve_with(
        &self,
        host: &str,
        port: u16,
        override_ip: Option<IpAddr>,
        lookup: impl FnOnce(&str, u16) -> Result<Vec<IpAddr>>,
    ) -> Result<PinnedDestination> {
        if override_ip.is_some() || host.parse::<IpAddr>().is_ok() {
            return PinnedDestination::resolve_with_override(host, port, override_ip);
        }
        let name = host.to_ascii_lowercase();
        let now = Instant::now();
        let cached = {
            let mut answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
            answers.retain(|(_, _, until)| *until > now);
            answers
                .iter()
                .find(|(kept, ..)| *kept == name)
                .map(|(_, ips, _)| ips.clone())
        };
        if let Some(ips) = cached {
            return Ok(PinnedDestination { port, ips });
        }
        let pinned = PinnedDestination::answered(host, port, lookup(host, port)?)?;
        let mut answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        answers.retain(|(kept, ..)| *kept != name);
        if answers.len() >= DNS_MAX {
            answers.pop_front();
        }
        answers.push_back((name, pinned.ips.clone(), now + DNS_TTL));
        Ok(pinned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A lookup that answers `ips` and counts its calls.
    fn counted(
        calls: &Cell<usize>,
        ips: Vec<IpAddr>,
    ) -> impl FnOnce(&str, u16) -> Result<Vec<IpAddr>> {
        move |_, _| {
            calls.set(calls.get() + 1);
            Ok(ips)
        }
    }

    #[test]
    fn a_cached_name_is_looked_up_once_within_its_ttl() {
        let cache = DnsCache::default();
        let calls = Cell::new(0);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for host in ["api.example.test", "API.example.test"] {
            let pinned = cache
                .resolve_with(host, 443, None, counted(&calls, vec![ip]))
                .unwrap();
            assert_eq!(pinned.pinned_addrs(), vec![SocketAddr::new(ip, 443)]);
        }
        assert_eq!(calls.get(), 1, "the second request reused the answer");

        let pinned = cache
            .resolve_with("api.example.test", 8443, None, counted(&calls, vec![]))
            .unwrap();
        assert_eq!(pinned.pinned_addrs(), vec![SocketAddr::new(ip, 8443)]);
        assert_eq!(calls.get(), 1, "the answer serves every port");

        cache.answers.lock().unwrap()[0].2 = Instant::now();
        cache
            .resolve_with("api.example.test", 443, None, counted(&calls, vec![ip]))
            .unwrap();
        assert_eq!(calls.get(), 2, "an expired answer is looked up again");
    }

    #[test]
    fn an_override_or_literal_ip_bypasses_the_cache() {
        let cache = DnsCache::default();
        let calls = Cell::new(0);
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let pinned = cache
            .resolve_with("api.example.test", 443, Some(ip), counted(&calls, vec![]))
            .unwrap();
        assert_eq!(pinned.ips, vec![ip]);
        let pinned = cache
            .resolve_with("192.0.2.8", 443, None, counted(&calls, vec![]))
            .unwrap();
        assert_eq!(pinned.ips, vec!["192.0.2.8".parse::<IpAddr>().unwrap()]);
        assert_eq!(calls.get(), 0);
        assert!(cache.answers.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failed_or_empty_lookup_is_not_cached() {
        let cache = DnsCache::default();
        let failing = |_: &str, _: u16| Err(ProxyError::UpstreamConnect("no".to_string()));
        assert!(cache.resolve_with("gone.test", 443, None, failing).is_err());
        let calls = Cell::new(0);
        assert!(
            cache
                .resolve_with("gone.test", 443, None, counted(&calls, vec![]))
                .is_err()
        );
        assert!(cache.answers.lock().unwrap().is_empty());
    }

    #[test]
    fn the_dns_cache_is_bounded() {
        let cache = DnsCache::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let calls = Cell::new(0);
        for n in 0..DNS_MAX + 5 {
            cache
                .resolve_with(
                    &format!("host-{n}.test"),
                    443,
                    None,
                    counted(&calls, vec![ip]),
                )
                .unwrap();
        }
        let answers = cache.answers.lock().unwrap();
        assert_eq!(answers.len(), DNS_MAX);
        assert_eq!(answers[0].0, "host-5.test", "the oldest answers went first");
    }

    #[test]
    fn literal_ip_resolves_to_itself() {
        let pinned = PinnedDestination::resolve("93.184.216.34", 443).unwrap();
        assert_eq!(pinned.ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            pinned.pinned_addrs(),
            vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn localhost_resolves() {
        // `localhost` should resolve to at least one loopback address on any dev host.
        let pinned = PinnedDestination::resolve("localhost", 80).unwrap();
        assert!(!pinned.ips.is_empty());
        assert!(pinned.pinned_addrs().iter().all(|sa| sa.port() == 80));
    }

    #[test]
    fn pinned_addrs_reuses_fixed_ips_without_relookup() {
        let ips = vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()];
        let pinned = PinnedDestination::from_ips(443, ips.clone());
        let addrs = pinned.pinned_addrs();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], SocketAddr::new(ips[0], 443));
    }
}
