//! The exit's UDP flows: one socket per flow, towards the target.
//!
//! 4.3: the flows belong to the tunnel, not to one link. A flow that moved to another link (its own went away,
//! came back, or the UDP and TCP links were kept apart) got a new socket there, and with it a new source port:
//! WireGuard, AmneziaWG and QUIC had to find out, and what keeps state per port started over. Now the socket stays
//! and only the way back changes.

use super::mux::{now_ms, udp_frame, Session, Shared};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Most UDP out-sockets the exit keeps at once; past this, the idlest flows are evicted (like
/// the entry does) instead of letting a flood exhaust file descriptors
const MAX_FLOWS: usize = 8192;
/// a flow's socket is closed after this long without traffic (no reply ever / replied)
const IDLE_NEW: u64 = 30_000;
const IDLE: u64 = 180_000;
/// how often a flow looks whether it is idle
const IDLE_LOOK: Duration = Duration::from_secs(10);
/// Packets waiting for one flow's socket
const FLOW_QUEUE: usize = 256;
/// What one flow's socket may hold: 40 ms at 50 Mbit/s. (4 MB for each of 8192 flows is more than the kernel gives
/// all UDP sockets together, and one slow flow alone could fill it with seconds of old packets.)
const FLOW_BUFFER: usize = 256 * 1024;

/// Whose number a flow's is. One run of the entry numbers its flows over all its links; an end from before 4.1 does
/// not say which run it is, so its numbers hold on one link only.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owner {
    Run([u8; 8]),
    Link(u64),
}

type Key = (Owner, u32);

/// What the tunnel and the flow's task both use
struct Way {
    /// the link the entry last used for this flow: the replies go back there
    via: Mutex<Weak<Session>>,
    /// last use (ms)
    last: AtomicU64,
    replied: AtomicBool,
}

impl Way {
    fn new(s: &Arc<Session>) -> Way {
        Way {
            via: Mutex::new(Arc::downgrade(s)),
            last: AtomicU64::new(now_ms()),
            replied: AtomicBool::new(false),
        }
    }

    /// A packet of the flow came on `s`
    fn used(&self, s: &Arc<Session>) {
        self.last.store(now_ms(), Ordering::Relaxed);
        let mut via = self.via.lock().unwrap_or_else(|e| e.into_inner());
        if via.as_ptr() != Arc::as_ptr(s) {
            *via = Arc::downgrade(s);
        }
    }

    /// The link for a reply: the one last used, or another one to the same entry when that is gone (a download
    /// goes on; the entry may not send anything for a while)
    fn back(&self, shared: &Shared, owner: Owner) -> Option<Arc<Session>> {
        let mut via = self.via.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = via.upgrade().filter(|s| s.is_alive()) {
            return Some(s);
        }
        let s = shared.link_to(owner)?;
        *via = Arc::downgrade(&s);
        Some(s)
    }

    fn idle(&self) -> bool {
        let limit = if self.replied.load(Ordering::Relaxed) {
            IDLE
        } else {
            IDLE_NEW
        };
        now_ms().saturating_sub(self.last.load(Ordering::Relaxed)) > limit
    }
}

/// One flow: the packets waiting for its socket and its task, which ends with it
struct Flow {
    tx: mpsc::Sender<Vec<u8>>,
    way: Arc<Way>,
    task: tokio::task::AbortHandle,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Every UDP flow of one tunnel's exit
#[derive(Default)]
pub struct Flows(RwLock<HashMap<Key, Flow>>);

impl Flows {
    fn read(&self) -> RwLockReadGuard<'_, HashMap<Key, Flow>> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write(&self) -> RwLockWriteGuard<'_, HashMap<Key, Flow>> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Hands a packet that came on `s` to its flow, starting the flow for a new id. Never waits: the socket is
    /// bound and connected by the flow's own task.
    pub fn hand(&self, s: &Arc<Session>, id: u32, target: &str, data: &[u8]) {
        let key = (s.owner(), id);
        if give(&self.read(), key, s, data) || !s.shared.may_dial(target) {
            return;
        }
        let mut flows = self.write();
        // (another link may have brought the first packets of the same flow meanwhile)
        if give(&flows, key, s, data) {
            return;
        }
        // one socket per flow: past the cap the least recently used flows are closed, so a
        // UDP flood can neither exhaust fds nor lock real flows out
        if flows.len() >= MAX_FLOWS {
            let last = |f: &Flow| f.way.last.load(Ordering::Relaxed);
            for old in oldest_eighth(flows.iter().map(|(k, f)| (*k, last(f)))) {
                flows.remove(&old);
            }
        }
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        if tx.try_send(data.to_vec()).is_err() {
            return;
        }
        let way = Arc::new(Way::new(s));
        let run = run(s.shared.clone(), key, way.clone(), target.to_string(), rx);
        let task = tokio::spawn(run).abort_handle();
        flows.insert(key, Flow { tx, way, task });
    }

    /// Closes the flows that do not belong to `owner`
    pub fn keep_only(&self, owner: Owner) {
        self.write().retain(|(o, _), _| *o == owner);
    }

    /// Closes the flows of `owner`
    pub fn close_of(&self, owner: Owner) {
        self.write().retain(|(o, _), _| *o != owner);
    }

    pub fn clear(&self) {
        self.write().clear();
    }

    /// Takes a flow that ended out of the table, only when it is still this one (it may have been evicted and
    /// opened again)
    fn forget(&self, key: Key, way: &Arc<Way>) {
        let mut flows = self.write();
        if flows.get(&key).is_some_and(|f| Arc::ptr_eq(&f.way, way)) {
            flows.remove(&key);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.read().len()
    }
}

/// A packet for a flow that is there. False: there is none, or it just ended. (A full queue: a lost packet, as UDP
/// is.)
fn give(flows: &HashMap<Key, Flow>, key: Key, s: &Arc<Session>, data: &[u8]) -> bool {
    let Some(f) = flows.get(&key) else {
        return false;
    };
    f.way.used(s);
    !matches!(
        f.tx.try_send(data.to_vec()),
        Err(mpsc::error::TrySendError::Closed(_))
    )
}

/// The keys of the oldest eighth of `entries` (by last use), so a full flow table is evicted in
/// a batch: one pass over the table per n/8 new flows instead of one per new flow.
pub fn oldest_eighth<K: Copy>(entries: impl Iterator<Item = (K, u64)>) -> Vec<K> {
    let mut v: Vec<(K, u64)> = entries.collect();
    let n = (v.len() / 8).max(1).min(v.len());
    if n < v.len() {
        v.select_nth_unstable_by_key(n, |e| e.1);
    }
    v.truncate(n);
    v.into_iter().map(|e| e.0).collect()
}

async fn open(target: &str) -> std::io::Result<UdpSocket> {
    let any = if target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(any).await?;
    crate::sys::socket_buffers(&sock, FLOW_BUFFER);
    sock.connect(target).await?;
    Ok(sock)
}

/// One reply as a frame. None: it is too big for one record and is lost
fn reply(sock: &UdpSocket, id: u32) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    thread_local! {
        /// the biggest datagram there is, once per thread instead of once per flow
        static BUF: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
    }
    BUF.with_borrow_mut(|b| {
        let n = sock.try_recv(b)?;
        Ok(udp_frame(id, "", &b[..n]).map(|f| (f, n)))
    })
}

/// One flow's socket: packets out from the queue, replies back through the link, until it is idle
async fn run(
    shared: Arc<Shared>,
    key: Key,
    way: Arc<Way>,
    target: String,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    static FAULT: crate::sys::Seldom = crate::sys::Seldom::new();
    let r = match tokio::time::timeout(Duration::from_secs(5), open(&target)).await {
        Ok(Ok(sock)) => carry(&shared, key, &way, &sock, &mut rx).await,
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::other("its name did not resolve in time")),
    };
    if let Err(e) = r {
        FAULT.say(|| format!("tunnel: UDP flow to {}: {}", target, e));
    }
    shared.udp_out.forget(key, &way);
}

async fn carry(
    shared: &Shared,
    (owner, id): Key,
    way: &Way,
    sock: &UdpSocket,
    rx: &mut mpsc::Receiver<Vec<u8>>,
) -> std::io::Result<()> {
    let mut look = tokio::time::interval(IDLE_LOOK);
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // an ICMP "port unreachable" for an earlier packet, a full buffer: a lost packet, the flow goes on
    let lost = |e: std::io::Error| {
        if super::dgram::transient(&e) {
            Ok(())
        } else {
            Err(e)
        }
    };
    loop {
        tokio::select! {
            p = rx.recv() => {
                let Some(p) = p else { return Ok(()) };
                sock.send(&p).await.map(|_| ()).or_else(lost)?;
            }
            r = sock.readable() => {
                r?;
                match reply(sock, id) {
                    Ok(Some((frame, n))) => {
                        way.last.store(now_ms(), Ordering::Relaxed);
                        way.replied.store(true, Ordering::Relaxed);
                        // never waits: a link that is behind loses the packet, not the flow's place in the line
                        if way.back(shared, owner).is_some_and(|s| s.try_send_udp_frame(frame)) {
                            shared.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => lost(e)?,
                }
            }
            _ = look.tick() => {
                if way.idle() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_the_oldest_eighth() {
        // keys 0..800, last use = key reversed, so the oldest are the highest keys
        let mut got = oldest_eighth((0u32..800).map(|k| (k, 1000 - k as u64)));
        got.sort();
        assert_eq!(got, (700..800).collect::<Vec<_>>());
        assert_eq!(
            oldest_eighth([(7u32, 5)].into_iter()),
            vec![7],
            "a tiny table still frees one"
        );
        assert!(oldest_eighth(std::iter::empty::<(u32, u64)>()).is_empty());
    }
}
