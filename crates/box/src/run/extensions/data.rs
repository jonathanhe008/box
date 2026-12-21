//! An extension's fd 3: bounded frame queues that never wait, and the one thread that writes them.
//!
//! | Item | Role |
//! |---|---|
//! | [`DataChannel`] | the box's end of fd 3 and its writer thread |
//! | [`FrameQueue`] | one bounded queue on the channel, which numbers its frames and counts its losses |

use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The descriptor on which an extension reads its frames.
pub(crate) const DATA_DESCRIPTOR: i32 = 3;

/// The frames one queue holds unless its subscription asks for another bound.
pub(crate) const DEFAULT_QUEUE_FRAMES: usize = 4096;

/// The most frames one queue may hold.
pub(crate) const MAXIMUM_QUEUE_FRAMES: usize = 65_536;

/// The most bytes the queues of one extension may hold together, so one extension that stops
/// reading costs the box's trusted process a bounded amount.
pub(crate) const CHANNEL_BYTES: usize = 8 * 1024 * 1024;

/// The most bytes one queue may hold: the whole channel's bound.
pub(crate) const MAXIMUM_QUEUE_BYTES: usize = CHANNEL_BYTES;

/// What the writer thread receives.
enum Item {
    /// One rendered frame and the queue whose bounds it counts against.
    Frame(Vec<u8>, Arc<Bounds>),
    /// Write what came before, then end the stream.
    Close,
}

/// The box's end of one extension's fd 3.
#[derive(Debug)]
pub(crate) struct DataChannel {
    items: Mutex<Option<Sender<Item>>>,
    /// A second descriptor for the box's end, so a stop can end a write that a stalled reader holds.
    socket: UnixStream,
    /// Reported once, by the writer, when the stream ended.
    finished: Mutex<Option<Receiver<()>>>,
    /// The bytes every queue of this channel holds now, bounded by [`CHANNEL_BYTES`].
    queued_bytes: Arc<AtomicUsize>,
}

impl std::fmt::Debug for Item {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(bytes, _) => write!(formatter, "Frame({} bytes)", bytes.len()),
            Self::Close => formatter.write_str("Close"),
        }
    }
}

impl DataChannel {
    /// Make the stream: the box's channel, and the extension's end for its fd 3.
    pub(crate) fn pair() -> std::io::Result<(Arc<Self>, UnixStream)> {
        let (box_end, extension_end) = UnixStream::pair()?;
        // A write to an extension that is gone must return an error and raise no `SIGPIPE`, which
        // ends a library caller with the default disposition. On Linux, std sends on a socket with
        // `MSG_NOSIGNAL`; an Apple platform needs this option.
        #[cfg(target_vendor = "apple")]
        {
            use std::os::fd::AsRawFd as _;
            let enabled: libc::c_int = 1;
            // SAFETY: `enabled` is a live integer of the stated size, and the descriptor is open.
            let result = unsafe {
                libc::setsockopt(
                    box_end.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const enabled).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result == -1 {
                return Err(std::io::Error::last_os_error());
            }
        }
        // The extension only reads, and the box only writes.
        extension_end.shutdown(std::net::Shutdown::Write)?;
        box_end.shutdown(std::net::Shutdown::Read)?;
        let socket = box_end.try_clone()?;
        let (items, received) = std::sync::mpsc::channel();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("box-extension-fd3".to_string())
            .spawn(move || write_frames(box_end, &received, &done))?;
        Ok((
            Arc::new(Self {
                items: Mutex::new(Some(items)),
                socket,
                finished: Mutex::new(Some(finished)),
                queued_bytes: Arc::new(AtomicUsize::new(0)),
            }),
            extension_end,
        ))
    }

    /// A new queue on this channel that holds at most `frames` frames, within the channel's
    /// [`CHANNEL_BYTES`].
    pub(crate) fn queue(&self, frames: usize) -> FrameQueue {
        self.queue_bounded(frames, MAXIMUM_QUEUE_BYTES)
    }

    /// A new queue on this channel that holds at most `frames` frames and `bytes` bytes, each
    /// within this channel's maximum.
    pub(crate) fn queue_bounded(&self, frames: usize, bytes: usize) -> FrameQueue {
        let sender = self
            .items
            .lock()
            .ok()
            .and_then(|items| items.as_ref().cloned());
        FrameQueue {
            inner: Mutex::new(sender),
            bounds: Arc::new(Bounds {
                frames: frames.clamp(1, MAXIMUM_QUEUE_FRAMES),
                bytes: bytes.clamp(1, MAXIMUM_QUEUE_BYTES),
                own_bytes: AtomicUsize::new(0),
                queued_frames: AtomicUsize::new(0),
                queued_bytes: Arc::clone(&self.queued_bytes),
                lost: AtomicU64::new(0),
            }),
            seq: AtomicU64::new(0),
        }
    }

    /// Let the writer write what is queued for up to `grace`, then end the stream even under a
    /// stalled write, blocking for at most twice `grace`.
    pub(crate) fn close(&self, grace: Duration) {
        if let Some(items) = self.items.lock().ok().and_then(|mut items| items.take()) {
            let _ = items.send(Item::Close);
        }
        let finished = self.finished.lock().ok().and_then(|mut done| done.take());
        if let Some(finished) = finished
            && finished.recv_timeout(grace).is_err()
        {
            // The writer is held by a reader that does not read. Ending the stream ends its write.
            let _ = self.socket.shutdown(std::net::Shutdown::Both);
            let _ = finished.recv_timeout(grace);
        }
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }
}

/// The writer thread: one frame at a time, until the channel closes or a write fails.
fn write_frames(mut stream: UnixStream, items: &Receiver<Item>, done: &Sender<()>) {
    let mut broken = false;
    while let Ok(item) = items.recv() {
        match item {
            Item::Frame(bytes, bounds) => {
                // After a failed write, each frame still queued is counted as lost.
                broken = broken || stream.write_all(&bytes).is_err();
                bounds.release(bytes.len());
                if broken {
                    bounds.lost.fetch_add(1, Ordering::Relaxed);
                }
            }
            Item::Close => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = done.send(());
}

/// The bounds of one queue, what it holds now, and what it lost.
#[derive(Debug)]
struct Bounds {
    frames: usize,
    /// The bytes this queue may hold, within the channel's bound.
    bytes: usize,
    own_bytes: AtomicUsize,
    queued_frames: AtomicUsize,
    /// The bytes of the whole channel, which every queue on it shares.
    queued_bytes: Arc<AtomicUsize>,
    lost: AtomicU64,
}

impl Bounds {
    /// Take room for one frame of `length` bytes, or say there is none.
    fn take(&self, length: usize) -> bool {
        if self.queued_frames.load(Ordering::Acquire) >= self.frames
            || self.own_bytes.load(Ordering::Acquire) + length > self.bytes
        {
            return false;
        }
        let fits = self
            .queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued
                    .checked_add(length)
                    .filter(|total| *total <= CHANNEL_BYTES)
            })
            .is_ok();
        if fits {
            self.queued_frames.fetch_add(1, Ordering::AcqRel);
            self.own_bytes.fetch_add(length, Ordering::AcqRel);
        }
        fits
    }

    /// Give back the room of one frame of `length` bytes.
    fn release(&self, length: usize) {
        self.queued_frames.fetch_sub(1, Ordering::AcqRel);
        self.own_bytes.fetch_sub(length, Ordering::AcqRel);
        self.queued_bytes.fetch_sub(length, Ordering::AcqRel);
    }
}

/// One bounded queue on an extension's fd 3, whose `seq` counts every frame offered and whose
/// `lost` counts every frame dropped.
#[derive(Debug)]
pub(crate) struct FrameQueue {
    /// Held only while a frame is numbered and handed to the writer's channel, never across I/O,
    /// so frames keep the order of their numbers.
    inner: Mutex<Option<Sender<Item>>>,
    bounds: Arc<Bounds>,
    seq: AtomicU64,
}

impl FrameQueue {
    /// Queue the frame `render(seq, lost)` returns, without waiting; `false` when it was dropped.
    pub(crate) fn offer(&self, render: impl FnOnce(u64, u64) -> Vec<u8>) -> bool {
        self.offer_sized(0, render)
    }

    /// [`offer`](Self::offer) a frame of at least `length` bytes, which a queue without room for
    /// that many drops before rendering it.
    pub(crate) fn offer_sized(
        &self,
        length: usize,
        render: impl FnOnce(u64, u64) -> Vec<u8>,
    ) -> bool {
        let drop_one = || {
            self.bounds.lost.fetch_add(1, Ordering::Relaxed);
            false
        };
        let Ok(sender) = self.inner.lock() else {
            return drop_one();
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let Some(items) = sender.as_ref() else {
            return drop_one();
        };
        // A full queue renders nothing.
        if self.bounds.queued_frames.load(Ordering::Acquire) >= self.bounds.frames
            || self.bounds.queued_bytes.load(Ordering::Acquire) + length > self.bounds.bytes
        {
            return drop_one();
        }
        let bytes = render(seq, self.lost());
        let length = bytes.len();
        if !self.bounds.take(length) {
            return drop_one();
        }
        if items
            .send(Item::Frame(bytes, Arc::clone(&self.bounds)))
            .is_err()
        {
            self.bounds.release(length);
            return drop_one();
        }
        true
    }

    /// Count one frame that could not be rendered as offered and lost.
    pub(crate) fn lose(&self) {
        self.seq.fetch_add(1, Ordering::Relaxed);
        self.bounds.lost.fetch_add(1, Ordering::Relaxed);
    }

    /// The frames this queue dropped, also each one a failed writer could not write.
    pub(crate) fn lost(&self) -> u64 {
        self.bounds.lost.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::time::Instant;

    use super::*;

    fn line(seq: u64, lost: u64) -> Vec<u8> {
        format!("{{\"seq\":{seq},\"lost\":{lost}}}\n").into_bytes()
    }

    #[test]
    fn frames_arrive_in_order_with_their_numbers() {
        let (channel, extension_end) = DataChannel::pair().expect("a pair");
        let queue = channel.queue(16);
        for _ in 0..3 {
            assert!(queue.offer(line));
        }
        channel.close(Duration::from_secs(5));
        let lines: Vec<String> = BufReader::new(extension_end)
            .lines()
            .map(|line| line.expect("a line"))
            .collect();
        assert_eq!(
            lines,
            [
                "{\"seq\":1,\"lost\":0}",
                "{\"seq\":2,\"lost\":0}",
                "{\"seq\":3,\"lost\":0}"
            ]
        );
        assert_eq!(queue.lost(), 0);
    }

    /// **A reader that never reads never delays an offer**: the queue fills, each later frame is
    /// dropped and counted, and the offers return at once.
    #[test]
    fn a_stalled_reader_never_delays_an_offer_and_each_drop_is_counted() {
        let (channel, extension_end) = DataChannel::pair().expect("a pair");
        let queue = Arc::new(channel.queue(8));
        let offering = Arc::clone(&queue);
        // The offers run on their own thread, so an offer that waits fails the test, not hangs it.
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let big = vec![b'x'; 64 * 1024];
            let mut queued = 0;
            for _ in 0..10_000 {
                if offering.offer(|_, _| {
                    let mut frame = big.clone();
                    frame.push(b'\n');
                    frame
                }) {
                    queued += 1;
                }
            }
            let _ = done.send(queued);
        });
        let queued: u64 = finished
            .recv_timeout(Duration::from_secs(2))
            .expect("offers waited");
        // The writer may have moved a few frames into the socket buffer; the rest were dropped.
        assert!((8..100).contains(&queued), "{queued} queued");
        assert_eq!(queue.lost(), 10_000 - queued);

        // The stop ends the write the stalled reader holds, within its grace.
        let started = Instant::now();
        channel.close(Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(extension_end);
    }

    /// **A frame for a reader that is gone is counted as lost**, by the offer when the queue is
    /// full and by the writer otherwise, and no write raises a signal.
    #[test]
    fn a_frame_after_the_reader_is_gone_is_counted_as_lost() {
        let (channel, extension_end) = DataChannel::pair().expect("a pair");
        let queue = channel.queue(4);
        drop(extension_end);
        for _ in 0..10 {
            queue.offer(line);
        }
        channel.close(Duration::from_secs(5));
        assert_eq!(queue.lost(), 10);
    }

    #[test]
    fn the_byte_bound_drops_a_frame_that_does_not_fit() {
        let (channel, _extension_end) = DataChannel::pair().expect("a pair");
        let queue = channel.queue(4);
        assert!(!queue.offer(|_, _| vec![b'x'; CHANNEL_BYTES + 1]));
        assert_eq!(queue.lost(), 1);
        // The next frame carries the loss and a number past the dropped one.
        assert!(queue.offer(line));
        channel.close(Duration::from_secs(1));
    }

    /// **The queues of one extension share one byte bound**, so many subscriptions of a reader
    /// that never reads hold no more than [`CHANNEL_BYTES`] between them, beyond what the socket
    /// itself buffers.
    #[test]
    fn every_queue_of_one_channel_shares_its_byte_bound() {
        const MIB: usize = 1024 * 1024;
        let (channel, _extension_end) = DataChannel::pair().expect("a pair");
        let queues: Vec<FrameQueue> = (0..16).map(|_| channel.queue(4)).collect();
        let mut accepted = 0;
        for _ in 0..4 {
            for queue in &queues {
                if queue.offer(|_, _| vec![b'x'; MIB]) {
                    accepted += 1;
                }
            }
        }
        assert!(channel.queued_bytes.load(Ordering::Acquire) <= CHANNEL_BYTES);
        // The writer may have moved a few frames into the socket's own buffer.
        assert!(
            accepted * MIB <= CHANNEL_BYTES + 4 * MIB,
            "{accepted} MiB accepted"
        );
        assert!(queues.iter().any(|queue| queue.lost() > 0));
        channel.close(Duration::from_millis(100));
    }

    #[test]
    fn a_queue_after_the_close_drops_every_frame() {
        let (channel, _extension_end) = DataChannel::pair().expect("a pair");
        channel.close(Duration::from_secs(1));
        let queue = channel.queue(4);
        assert!(!queue.offer(line));
        assert_eq!(queue.lost(), 1);
    }
}
