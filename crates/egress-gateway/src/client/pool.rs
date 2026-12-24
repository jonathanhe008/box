//! Idle upstream connections, kept for a later request whose own decisions admit the same address.
//!
//! | Rule | Why |
//! | --- | --- |
//! | Checked out only after the request's own `net:connect` permit for the key's address | the decided address stays the dialed address, and a refused request never touches a kept connection |
//! | Checked in only after a complete, keep-alive exchange | a connection never carries bytes of an earlier exchange into a later one |
//! | A connection with bytes waiting, or closed by the upstream, is closed instead | a reply that arrives before its request cannot be read as that request's reply |

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;

/// How long an idle connection waits for its next request before it is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The idle connections kept for one key.
const MAX_IDLE_PER_KEY: usize = 4;
/// The idle connections kept in all.
const MAX_IDLE_TOTAL: usize = 32;

/// What a kept connection can serve: the judged destination, the address dialed, and the upstream leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolKey {
    /// The destination host policy judged, before any backend re-route.
    pub(crate) host: String,
    /// The destination port policy judged.
    pub(crate) port: u16,
    /// The address the connection was dialed to.
    pub(crate) address: SocketAddr,
    /// The name the upstream's certificate was verified for, or `None` for a plaintext leg.
    pub(crate) tls_name: Option<String>,
}

/// A TCP socket that can leave one connection's runtime and join the next one's.
pub(crate) struct Rebind(pub(crate) Option<tokio::net::TcpStream>);

/// An upstream TLS session kept with its socket detached.
pub(crate) type Session = Box<TlsStream<Rebind>>;

/// The socket of one exchange, dialed for it or taken from the pool, and the key it returns under.
pub(crate) struct UpstreamSocket {
    pub(crate) tcp: TcpStream,
    /// The TLS session of a kept connection; `None` for a new socket or a plaintext leg.
    pub(crate) session: Option<Session>,
    pub(crate) key: PoolKey,
}

/// A kept connection and when it expires.
struct Idle {
    socket: UpstreamSocket,
    until: Instant,
}

/// The idle upstream connections of one gateway, bounded per key and in total.
#[derive(Default)]
pub(crate) struct IdlePool {
    idle: Mutex<VecDeque<Idle>>,
}

impl IdlePool {
    /// Take the newest open connection kept for `key`, closing any that expired or went stale.
    pub(crate) fn checkout(&self, key: &PoolKey) -> Option<UpstreamSocket> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        idle.retain(|entry| entry.until > now);
        while let Some(at) = idle.iter().rposition(|entry| entry.socket.key == *key) {
            let entry = idle.remove(at)?;
            if open(&entry.socket.tcp) {
                return Some(entry.socket);
            }
        }
        None
    }

    /// Keep `socket` for a later request, unless it went stale or the pool is full for its key.
    pub(crate) fn checkin(&self, socket: UpstreamSocket) {
        if !open(&socket.tcp) {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        idle.retain(|entry| entry.until > now);
        let kept = idle
            .iter()
            .filter(|entry| entry.socket.key == socket.key)
            .count();
        if kept >= MAX_IDLE_PER_KEY {
            return;
        }
        if idle.len() >= MAX_IDLE_TOTAL {
            idle.pop_front();
        }
        idle.push_back(Idle {
            socket,
            until: now + IDLE_TIMEOUT,
        });
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.idle.lock().unwrap().len()
    }

    /// Age every kept connection by `by`, as if that much idle time had passed.
    #[cfg(test)]
    pub(crate) fn age(&self, by: Duration) {
        for entry in self.idle.lock().unwrap().iter_mut() {
            entry.until = entry.until.checked_sub(by).unwrap_or(entry.until);
        }
    }
}

/// Whether the upstream left `tcp` open with nothing waiting to be read. A kept connection that
/// already holds bytes is out of step with the next exchange, so it is never reused.
fn open(tcp: &TcpStream) -> bool {
    let mut probe = [0u8; 1];
    tcp.set_nonblocking(true).is_ok()
        && matches!(tcp.peek(&mut probe), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
}

impl Rebind {
    fn attached(&mut self) -> io::Result<&mut tokio::net::TcpStream> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }
}

impl AsyncRead for Rebind {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().attached() {
            Ok(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl AsyncWrite for Rebind {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut().attached() {
            Ok(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().attached() {
            Ok(tcp) => Pin::new(tcp).poll_flush(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().attached() {
            Ok(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    fn key(address: SocketAddr, tls_name: Option<&str>) -> PoolKey {
        PoolKey {
            host: "api.example.test".to_string(),
            port: 443,
            address,
            tls_name: tls_name.map(str::to_string),
        }
    }

    /// A connected pair: the gateway's socket, and the upstream's end of it.
    fn pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let gateway = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (upstream, _) = listener.accept().unwrap();
        (gateway, upstream)
    }

    fn kept(tcp: TcpStream, key: &PoolKey) -> UpstreamSocket {
        UpstreamSocket {
            tcp,
            session: None,
            key: key.clone(),
        }
    }

    fn listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
    }

    #[test]
    fn a_key_differing_only_in_address_or_tls_name_does_not_check_out() {
        let listener = listener();
        let address = listener.local_addr().unwrap();
        let pool = IdlePool::default();
        let tls = key(address, Some("api.example.test"));
        let (gateway, _upstream) = pair(&listener);
        pool.checkin(kept(gateway, &tls));

        let other_address = SocketAddr::new(address.ip(), address.port().wrapping_add(1));
        assert!(
            pool.checkout(&key(other_address, Some("api.example.test")))
                .is_none()
        );
        assert!(pool.checkout(&key(address, None)).is_none());
        assert!(
            pool.checkout(&key(address, Some("other.example.test")))
                .is_none()
        );
        let mut other_host = tls.clone();
        other_host.host = "other.example.test".to_string();
        assert!(pool.checkout(&other_host).is_none());
        assert!(pool.checkout(&tls).is_some(), "the exact key checks out");
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn checkin_is_bounded_per_key_and_in_total() {
        let listener = listener();
        let address = listener.local_addr().unwrap();
        let pool = IdlePool::default();
        let mut upstreams = Vec::new();
        let same = key(address, None);
        for _ in 0..MAX_IDLE_PER_KEY + 2 {
            let (gateway, upstream) = pair(&listener);
            upstreams.push(upstream);
            pool.checkin(kept(gateway, &same));
        }
        assert_eq!(pool.len(), MAX_IDLE_PER_KEY);

        for host in 0..MAX_IDLE_TOTAL {
            let (gateway, upstream) = pair(&listener);
            upstreams.push(upstream);
            let mut distinct = same.clone();
            distinct.host = format!("host-{host}.test");
            pool.checkin(kept(gateway, &distinct));
        }
        assert_eq!(pool.len(), MAX_IDLE_TOTAL);
        assert!(
            pool.checkout(&same).is_none(),
            "the oldest entries were evicted first"
        );
    }

    #[test]
    fn an_expired_or_peer_closed_or_unread_entry_is_never_checked_out() {
        let listener = listener();
        let address = listener.local_addr().unwrap();
        let pool = IdlePool::default();
        let same = key(address, None);

        let (gateway, mut upstream) = pair(&listener);
        pool.checkin(kept(gateway, &same));
        pool.age(IDLE_TIMEOUT);
        assert!(
            pool.checkout(&same).is_none(),
            "an expired entry is not used"
        );
        assert_eq!(pool.len(), 0);
        upstream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(
            upstream.read(&mut [0u8; 1]).unwrap(),
            0,
            "an expired entry is closed"
        );

        let (gateway, upstream) = pair(&listener);
        pool.checkin(kept(gateway, &same));
        drop(upstream);
        // The FIN reaches the gateway's socket asynchronously.
        std::thread::sleep(Duration::from_millis(50));
        assert!(pool.checkout(&same).is_none(), "a closed entry is dropped");

        let (gateway, mut upstream) = pair(&listener);
        pool.checkin(kept(gateway, &same));
        upstream.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            pool.checkout(&same).is_none(),
            "an entry with unread bytes is dropped"
        );
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn a_closed_connection_is_not_checked_in() {
        let listener = listener();
        let same = key(listener.local_addr().unwrap(), None);
        let pool = IdlePool::default();
        let (gateway, upstream) = pair(&listener);
        drop(upstream);
        std::thread::sleep(Duration::from_millis(50));
        pool.checkin(kept(gateway, &same));
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn checkout_takes_the_newest_entry_first() {
        let listener = listener();
        let same = key(listener.local_addr().unwrap(), None);
        let pool = IdlePool::default();
        let (older, _a) = pair(&listener);
        let (newer, _b) = pair(&listener);
        let newer_port = newer.local_addr().unwrap().port();
        pool.checkin(kept(older, &same));
        pool.checkin(kept(newer, &same));
        let socket = pool.checkout(&same).unwrap();
        assert_eq!(socket.tcp.local_addr().unwrap().port(), newer_port);
        assert_eq!(pool.len(), 1);
    }
}
