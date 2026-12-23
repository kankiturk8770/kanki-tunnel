//! The clients of a relay in front of a KCP listener (`obfs`, `game`, `faketcp`), keyed by their address.
//!
//! KCP tells its clients apart by address, so each one gets a loopback socket of its own towards the listener, a
//! datagram lane (`dgram.rs`) and a task (the *pump*) that carries what KCP and the lane say back to it.
//!
//! * The table is bounded and quiet clients are forgotten.
//! * A client KCP never answered (a replayed datagram from a spoofed address, one that gave up) is *unproven*: few of
//!   them are kept, briefly, and the oldest makes room for a new one, so replays cannot fill the table and lock real
//!   clients out.
//! * A client that dials again from the same address (a NAT that keeps the port) is a new link, with a KCP session
//!   number of its own. It gets a new entry: the lane of the old one was taken by the old link, and an FEC decoder
//!   far ahead refused every group of the new one, for as long as the entry lived.

use super::dgram::Port;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// most clients one relay serves at the same time
const MAX_PEERS: usize = 1024;
/// a client that sent nothing for this long is forgotten
const PEER_IDLE: Duration = Duration::from_secs(90);
/// a client KCP has not answered within this is forgotten
const UNPROVEN_IDLE: Duration = Duration::from_secs(10);
/// most unproven clients kept at a time (the oldest makes room for a new one)
const MAX_UNPROVEN: usize = 64;
/// how often quiet clients are looked for
const REAP_EVERY: Duration = Duration::from_secs(5);

/// Where what a client sent goes. `more` is what the relay keeps per client (an FEC decoder, sequence numbers)
#[derive(Clone)]
pub struct Client<X> {
    pub sock: Arc<UdpSocket>,
    pub lane_in: mpsc::Sender<Vec<u8>>,
    pub more: X,
}

/// What the pump of a new client works with
pub struct Pipe {
    /// KCP's answers to this client
    pub sock: Arc<UdpSocket>,
    /// what its datagram lane sends
    pub lane_out: mpsc::Receiver<Vec<u8>>,
    /// to be set when KCP answers: a real client
    pub proven: Arc<AtomicBool>,
}

struct Peer<X> {
    client: Client<X>,
    last: Instant,
    proven: Arc<AtomicBool>,
    pump: JoinHandle<()>,
    /// its KCP session, and the one before it at this address (a late packet of that one is no new link)
    conv: Option<u32>,
    before: Option<u32>,
}

type Table<X> = HashMap<SocketAddr, Peer<X>>;

pub struct Peers<X> {
    /// the relay's name in the log
    what: &'static str,
    /// the KCP listener
    kcp: SocketAddr,
    table: Mutex<Table<X>>,
    /// no client is entered any more (set and read with `table` locked)
    stopped: AtomicBool,
    /// the datagram lane of each client, by the address KCP sees it from, until its link takes it
    ports: Mutex<HashMap<SocketAddr, Arc<Port>>>,
}

impl<X: Clone + Send + 'static> Peers<X> {
    pub fn new(what: &'static str, kcp: SocketAddr) -> Arc<Peers<X>> {
        Arc::new(Peers {
            what,
            kcp,
            table: Mutex::new(HashMap::new()),
            stopped: AtomicBool::new(false),
            ports: Mutex::new(HashMap::new()),
        })
    }

    /// The client at `from`, entered when it is new: `start` makes its pump. `kcp` is the KCP datagram this packet
    /// carries, if one can be seen in it. None: there is no room for it, its socket failed (said in the log), or the
    /// relay stopped.
    /// Called by one task only, the relay's receiver.
    pub async fn client<F, P>(
        &self,
        from: SocketAddr,
        kcp: Option<&[u8]>,
        start: F,
    ) -> Option<Client<X>>
    where
        F: FnOnce(Pipe) -> (P, X),
        P: Future<Output = ()> + Send + 'static,
    {
        let head = kcp
            .filter(|p| !super::dgram::looks_like(p))
            .and_then(super::kcp::head);
        let (known, before) = self.known(from, head);
        if known.is_some() {
            return known;
        }
        if !self.room() {
            return None;
        }
        let (sock, local) = match self.socket().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{}: a loopback socket for a client: {}", self.what, e);
                return None;
            }
        };
        let (port, lane) = Port::pair(super::dgram::MAX_WIRE);
        let mut table = self.table();
        // a receiver that was aborted still runs to its next `await`: the pump of a client it entered then was stopped
        // by nobody, and kept the public port of a tunnel that was gone
        if self.stopped.load(Ordering::Relaxed) {
            return None;
        }
        self.ports().insert(local, port);
        let proven = Arc::new(AtomicBool::new(false));
        let (pump, more) = start(Pipe {
            sock: sock.clone(),
            lane_out: lane.out,
            proven: proven.clone(),
        });
        let client = Client {
            sock,
            lane_in: lane.inbox,
            more,
        };
        let peer = Peer {
            client: client.clone(),
            last: Instant::now(),
            proven,
            pump: tokio::spawn(pump),
            conv: head.map(|h| h.0),
            before,
        };
        table.insert(from, peer);
        Some(client)
    }

    /// The client at `from` as it is known. One that starts a new link is forgotten here (then: the KCP session it
    /// had, for its new entry)
    fn known(
        &self,
        from: SocketAddr,
        head: Option<(u32, bool)>,
    ) -> (Option<Client<X>>, Option<u32>) {
        let mut gone = vec![];
        let r = {
            let mut t = self.table();
            let Some(p) = t.get_mut(&from) else {
                return (None, None);
            };
            if new_link(p, head) {
                let had = p.conv;
                if let Some(p) = t.remove(&from) {
                    forget(&p, &mut gone);
                }
                (None, had)
            } else {
                p.last = Instant::now();
                p.conv = p.conv.or(head.map(|h| h.0));
                (Some(p.client.clone()), None)
            }
        };
        self.drop_ports(gone);
        r
    }

    async fn socket(&self) -> std::io::Result<(Arc<UdpSocket>, SocketAddr)> {
        let s = super::obfs::deep_socket(super::obfs::LOOPBACK).await?;
        s.connect(self.kcp).await?;
        let local = s.local_addr()?;
        Ok((Arc::new(s), local))
    }

    fn room(&self) -> bool {
        let mut gone = vec![];
        let room = make_room(&mut self.table(), &mut gone);
        self.drop_ports(gone);
        room
    }

    /// The datagram lane of the client KCP sees at `local`; taken: a lane has one link
    pub fn take_port(&self, local: &SocketAddr) -> Option<Arc<Port>> {
        self.ports().remove(local)
    }

    /// Forgets quiet clients, for as long as it is polled
    pub async fn reap_forever(self: Arc<Self>) {
        loop {
            tokio::time::sleep(REAP_EVERY).await;
            let gone = reap(&mut self.table(), Instant::now());
            self.drop_ports(gone);
        }
    }

    /// Ends every pump, and lets no new one start: the relay stops
    pub fn stop(&self) {
        let mut table = self.table();
        self.stopped.store(true, Ordering::Relaxed);
        for (_, p) in table.drain() {
            p.pump.abort();
        }
        self.ports().clear();
    }

    fn drop_ports(&self, gone: Vec<SocketAddr>) {
        if gone.is_empty() {
            return;
        }
        let mut ports = self.ports();
        for a in gone {
            ports.remove(&a);
        }
    }

    fn table(&self) -> MutexGuard<'_, Table<X>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ports(&self) -> MutexGuard<'_, HashMap<SocketAddr, Arc<Port>>> {
        self.ports.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The running half of a relay: its tasks and its clients, all of them gone when this is dropped
pub struct Relay<X: Clone + Send + 'static> {
    pub tasks: Vec<JoinHandle<()>>,
    pub peers: Arc<Peers<X>>,
}

impl<X: Clone + Send + 'static> Drop for Relay<X> {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.peers.stop();
    }
}

/// Whether a packet with this KCP head starts a new link: another session than the present one and the one before,
/// and either its first data, or the link of the present one is over
fn new_link<X>(p: &Peer<X>, head: Option<(u32, bool)>) -> bool {
    let (Some((conv, opens)), Some(now)) = (head, p.conv) else {
        return false;
    };
    conv != now && p.before != Some(conv) && (opens || p.client.lane_in.is_closed())
}

/// Forgets the clients that went quiet, whose pump ended, or that KCP never answered in time. Returns the loopback
/// addresses of the forgotten ones (their datagram lanes go too).
fn reap<X>(peers: &mut Table<X>, now: Instant) -> Vec<SocketAddr> {
    let mut gone = vec![];
    peers.retain(|_, p| {
        let idle = now.saturating_duration_since(p.last);
        let limit = if p.proven.load(Ordering::Relaxed) {
            PEER_IDLE
        } else {
            UNPROVEN_IDLE
        };
        let keep = !p.pump.is_finished() && idle < limit;
        if !keep {
            forget(p, &mut gone);
        }
        keep
    });
    gone
}

fn forget<X>(p: &Peer<X>, gone: &mut Vec<SocketAddr>) {
    p.pump.abort();
    if let Ok(a) = p.client.sock.local_addr() {
        gone.push(a);
    }
}

/// Makes room for one new client: when the unproven ones are at their cap, or the table is full, the oldest unproven
/// one goes. `false` when the table is full of proven clients (the newcomer is refused).
fn make_room<X>(peers: &mut Table<X>, gone: &mut Vec<SocketAddr>) -> bool {
    let unproven = peers
        .values()
        .filter(|p| !p.proven.load(Ordering::Relaxed))
        .count();
    if unproven < MAX_UNPROVEN && peers.len() < MAX_PEERS {
        return true;
    }
    let oldest = peers
        .iter()
        .filter(|(_, p)| !p.proven.load(Ordering::Relaxed))
        .min_by_key(|(_, p)| p.last)
        .map(|(a, _)| *a);
    match oldest {
        Some(a) => {
            if let Some(p) = peers.remove(&a) {
                forget(&p, gone);
            }
            true
        }
        None => peers.len() < MAX_PEERS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn peer(proven: bool, age: Duration) -> Peer<()> {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
        let (lane_in, _rx) = mpsc::channel(1);
        Peer {
            client: Client {
                sock,
                lane_in,
                more: (),
            },
            last: Instant::now() - age,
            proven: Arc::new(AtomicBool::new(proven)),
            pump: tokio::spawn(std::future::pending::<()>()),
            conv: None,
            before: None,
        }
    }

    /// 3.85: replays from spoofed addresses (peers KCP never answers) cannot fill the table: they go
    /// quickly, the oldest makes room, and real clients are never pushed out by them
    #[tokio::test]
    async fn unanswered_peers_are_few_and_short_lived() {
        let mut peers = HashMap::new();
        let addr = |i: usize| -> SocketAddr {
            format!("10.0.{}.{}:4000", i / 250, i % 250 + 1)
                .parse()
                .expect("addr")
        };
        for i in 0..10 {
            peers.insert(addr(i), peer(true, Duration::from_secs(1)).await);
        }
        for i in 10..10 + MAX_UNPROVEN {
            let mut gone = vec![];
            assert!(make_room(&mut peers, &mut gone));
            assert!(gone.is_empty());
            peers.insert(
                addr(i),
                peer(false, Duration::from_millis((MAX_UNPROVEN + 10 - i) as u64)).await,
            );
        }
        // the cap is reached: the next newcomer pushes out the oldest unproven, never a real client
        let mut gone = vec![];
        assert!(make_room(&mut peers, &mut gone));
        assert_eq!(gone.len(), 1);
        assert!(
            !peers.contains_key(&addr(10)),
            "the oldest unproven peer went"
        );
        assert!((0..10).all(|i| peers.contains_key(&addr(i))));

        // after UNPROVEN_IDLE every unanswered peer is gone; answered ones stay until PEER_IDLE
        let gone = reap(&mut peers, Instant::now() + UNPROVEN_IDLE);
        assert_eq!(gone.len(), MAX_UNPROVEN - 1);
        assert_eq!(peers.len(), 10);
        let gone = reap(&mut peers, Instant::now() + PEER_IDLE);
        assert_eq!(gone.len(), 10);
        assert!(peers.is_empty());
    }

    /// a table full of real clients refuses a newcomer instead of pushing one of them out
    #[tokio::test]
    async fn a_table_full_of_real_clients_refuses_newcomers() {
        let mut peers = HashMap::new();
        for i in 0..MAX_PEERS {
            let a: SocketAddr = format!("10.1.{}.{}:4000", i / 250, i % 250 + 1)
                .parse()
                .expect("addr");
            peers.insert(a, peer(true, Duration::ZERO).await);
        }
        let mut gone = vec![];
        assert!(!make_room(&mut peers, &mut gone));
        assert!(gone.is_empty() && peers.len() == MAX_PEERS);
    }

    /// 4.3: a client that dials again from the same address gets a new lane and new state; packets of the present
    /// link, and late ones of the link before it, change nothing
    #[tokio::test]
    async fn a_new_link_from_the_same_address_starts_fresh() {
        let kcp = |conv: u32, cmd: u8, sn: u32| {
            let mut p = vec![0u8; 24];
            p[..4].copy_from_slice(&conv.to_le_bytes());
            p[4] = cmd;
            p[12..16].copy_from_slice(&sn.to_le_bytes());
            p
        };
        let peers: Arc<Peers<u32>> = Peers::new("test", "127.0.0.1:9".parse().expect("addr"));
        let from: SocketAddr = "10.0.0.1:4000".parse().expect("addr");
        let at = |n: u32, pkt: Vec<u8>| {
            let peers = peers.clone();
            async move {
                let c = peers
                    .client(from, Some(&pkt), |_| (std::future::pending(), n))
                    .await
                    .expect("client");
                (c.more, c.sock.local_addr().expect("addr"))
            }
        };
        let first = at(1, kcp(70, 81, 0)).await;
        assert_eq!(first.0, 1);
        // the same link: more data, an acknowledgement, its first segment again
        assert_eq!(at(2, kcp(70, 81, 9)).await, first);
        assert_eq!(at(2, kcp(70, 82, 0)).await, first);
        assert_eq!(at(2, kcp(70, 81, 0)).await, first);
        // another session, but not its beginning: its first segment decides
        assert_eq!(at(2, kcp(71, 81, 3)).await, first);
        assert!(peers.take_port(&first.1).is_some(), "the old link's lane");
        let second = at(3, kcp(71, 81, 0)).await;
        assert_eq!(second.0, 3);
        assert_ne!(second.1, first.1);
        assert!(peers.take_port(&second.1).is_some(), "a lane of its own");
        // late packets of the old link do not bring it back
        assert_eq!(at(4, kcp(70, 81, 0)).await, second);
        assert_eq!(peers.table().len(), 1);
    }

    /// 4.3: a client that comes in while the relay stops is not entered: its pump held the tunnel's port for good, and
    /// the same tunnel, changed and started again, found it taken
    #[tokio::test]
    async fn a_relay_that_stopped_takes_no_client() {
        use crate::tunnel::link::{held, Bag};
        let peers: Arc<Peers<()>> = Peers::new("test", "127.0.0.1:9".parse().expect("addr"));
        let (public, gone) = held(());
        let public = Arc::new(public);
        let start = |_: Pipe| {
            let public = public.clone();
            let pump = async move {
                let _public = public;
                std::future::pending().await
            };
            (pump, ())
        };
        let from = |i: u16| SocketAddr::from(([10, 0, 0, 1], 4000 + i));
        assert!(peers.client(from(0), None, start).await.is_some());
        peers.stop();
        assert!(peers.client(from(1), None, start).await.is_none());
        assert!(peers.table().is_empty() && peers.ports().is_empty());
        drop(public);
        let mut port = Bag::default();
        port.ports.push(gone);
        port.close().await.expect("nobody holds it");
    }
}
