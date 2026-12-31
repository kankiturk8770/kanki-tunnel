//! Kanki Tunnel mux: many user connections (TCP streams and UDP flows) over one encrypted link.
//!
//! Frame = [type u8][id u32 BE][payload]. Only the entry opens streams. Every stream has its own
//! flow-control window, so a slow user never blocks the others. UDP packets carry their target,
//! so the exit needs no extra setup message. PING/PONG measure the round trip and find dead links.

use super::dgram;
use super::exit_udp::{Flows, Owner};
use super::link::{Rx, Tx};
use super::outbox::{outbox, Outbox, Queues};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};

const OPEN: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const WIN: u8 = 4;
const RST: u8 = 5;
const UDP: u8 = 6;
const PING: u8 = 8;
const PONG: u8 = 9;
/// "I have the datagram lane" (`dgram.rs`), in the version of the first byte (none before 4.3): the entry says it,
/// the exit answers it; an end that does not know the frame ignores it and the link stays stream-only
const DGOK: u8 = 10;
/// "this end is going away" (a restart, a changed tunnel): the other end drops the link at once and makes a new
/// one. A UDP transport has nothing else that says so, and its users waited out the silence (`DEAD_UDP_MS`)
const BYE: u8 = 11;
/// "this is me": the 8 random bytes of this end's run of the tunnel. A link whose other end says something else
/// than an older link's belongs to a newer run (a crash or a reboot without a BYE): the older links are dead.
/// An end from before 4.1 knows neither frame and ignores both.
const HELLO: u8 = 12;
/// "this is my link number n" (u32 BE), from the side that dials, right behind its HELLO. A link of the same run with
/// the same number is the one this one replaces: it is dropped at once, where it took traffic to nowhere until its
/// silence was noticed. An end from before 4.3 ignores it.
const SLOT: u8 = 13;
/// how often a link asks the other end for a sign of life
const PING_EVERY: Duration = Duration::from_secs(4);
/// a link that heard nothing for this long gets no new traffic while another one is fresh
pub const QUIET_MS: u64 = 10_000;
/// ... and after this long it is given up: a TCP connection rides out a longer outage by itself, a UDP one is
/// made again in a moment
pub(super) const DEAD_TCP_MS: u64 = 30_000;
const DEAD_UDP_MS: u64 = 20_000;
/// One frame that the link did not take for this long: the link is stuck. Longer than a line's short outage or a few
/// lost packets in a row (5 s of that ended every stream of a healthy link)
const STALL_MS: u64 = 15_000;
/// how often a sender that waits for room looks whether the link is stuck
const STALL_LOOK: Duration = Duration::from_secs(2);
/// how long a link stays open after its BYE, so the frame leaves (and is sent again if it was lost)
const BYE_LINGER: Duration = Duration::from_millis(250);
/// bytes one stream may have in flight before the other side says it has written them
const WINDOW: usize = 512 * 1024;
const CHUNK: usize = 16 * 1024;

/// Milliseconds on a monotonic clock of this process (3.85: it was the wall clock, and a clock step killed every
/// link as silent or kept a dead one). Starts far from 0, so "0 = never" still reads as long ago.
pub fn now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + (1 << 32)
}

/// The wall clock in ms (a time shown to people)
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Streams one link carries at most (3.85: an exit took any number of OPENs)
const MAX_SLOTS: usize = 4096;
/// Bytes a stream may have waiting to be written to its socket: the window and one frame of slack. A peer that
/// sends past the window it was given is cut off (the queue had no bound)
const MAX_QUEUED: usize = WINDOW + 2 * CHUNK;

fn frame(t: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + payload.len());
    f.push(t);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// A UDP packet of flow `id` as a frame: the target (empty on the way back) and the data. None: a target longer than
/// 255 bytes (its length is one byte) or a frame bigger than one record
pub(super) fn udp_frame(id: u32, target: &str, data: &[u8]) -> Option<Vec<u8>> {
    let len = 5 + 1 + target.len() + data.len();
    let target_len = u8::try_from(target.len()).ok()?;
    if len > super::link::MAX_RECORD {
        return None;
    }
    let mut f = Vec::with_capacity(len);
    f.push(UDP);
    f.extend_from_slice(&id.to_be_bytes());
    f.push(target_len);
    f.extend_from_slice(target.as_bytes());
    f.extend_from_slice(data);
    Some(f)
}

/// (the listening socket, the user's address)
pub type UdpBack = (Arc<UdpSocket>, SocketAddr);

/// The random name of one run of a tunnel's end
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Run([u8; 8]);

impl Default for Run {
    fn default() -> Run {
        Run(rand::random())
    }
}

/// What every link of one tunnel side shares.
#[derive(Default)]
pub struct Shared {
    /// which run of this end it is (`HELLO`)
    pub run: Run,
    /// every link of this side, for dropping the ones the other end left behind
    links: Mutex<Vec<Weak<Session>>>,
    /// counts the links: a later one has a higher number (`Session::born`)
    born: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub streams: AtomicU64,
    /// entry: UDP flow id -> (the listening socket, the user's address). Written when a flow begins or ends, read
    /// for every reply
    pub udp_back: RwLock<HashMap<u32, UdpBack>>,
    /// exit: the sockets that talk to the targets
    pub udp_out: Flows,
    /// exit: the only "host:port" targets the entry may ask for (empty = none: a smart-test tunnel forwards
    /// nothing, it only reaches the test services inside the exit)
    pub allowed: Mutex<HashSet<String>>,
}

impl Shared {
    fn add(&self, s: &Arc<Session>) {
        let mut l = self.links.lock().unwrap_or_else(|e| e.into_inner());
        l.retain(|w| w.strong_count() > 0);
        l.push(Arc::downgrade(s));
    }

    /// The links in use
    fn alive(&self) -> Vec<Arc<Session>> {
        let l = self.links.lock().unwrap_or_else(|e| e.into_inner());
        l.iter()
            .filter_map(|w| w.upgrade())
            .filter(|s| s.is_alive())
            .collect()
    }

    /// The other end of `s` is in its run `peer`: links to an earlier run of it lead nowhere, and the UDP flows of
    /// that run are over (this one counts its own from 1)
    fn hello(&self, s: &Arc<Session>, peer: Run) {
        if s.peer.set(peer).is_err() {
            return;
        }
        let mut newest = true;
        for o in self.alive() {
            if o.peer.get().is_some_and(|p| *p != peer) {
                if o.born < s.born {
                    o.kill();
                } else {
                    newest = false;
                }
            }
        }
        if newest {
            self.udp_out.keep_only(Owner::Run(peer.0));
        }
    }

    /// The other end calls `s` its link number `n`: an earlier one of that number is a link it has given up
    fn slot(&self, s: &Arc<Session>, n: u32) {
        if n >= super::engine::MAX_LINKS || s.slot.set(n).is_err() {
            return;
        }
        let Some(run) = s.peer.get() else { return };
        for o in self.alive() {
            if o.born == s.born || o.slot.get() != Some(&n) || o.peer.get() != Some(run) {
                continue;
            }
            // (a frame that was late: `s` itself may be the older one)
            if o.born < s.born {
                o.kill();
            } else {
                s.kill();
            }
        }
    }

    /// A link to `owner`, the one that was heard last
    pub(super) fn link_to(&self, owner: Owner) -> Option<Arc<Session>> {
        self.alive()
            .into_iter()
            .filter(|s| s.owner() == owner)
            .min_by_key(|s| s.quiet_ms())
    }

    /// The tunnel stops: its UDP flows end
    pub fn end(&self) {
        self.udp_back
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.udp_out.clear();
    }

    pub(super) fn may_dial(&self, target: &str) -> bool {
        let a = self.allowed.lock().unwrap_or_else(|e| e.into_inner());
        a.contains(target)
    }
}

struct Slot {
    data: Option<mpsc::UnboundedSender<Vec<u8>>>,
    credit: Arc<Semaphore>,
    /// bytes delivered and not yet written out (`MAX_QUEUED`)
    queued: Arc<AtomicUsize>,
}

pub struct Session {
    out: Queues,
    slots: Mutex<HashMap<u32, Slot>>,
    next_id: AtomicU32,
    entry: bool,
    pub shared: Arc<Shared>,
    pub rtt_ms: AtomicU64,
    last_rx: AtomicU64,
    alive: AtomicBool,
    dead_tx: watch::Sender<bool>,
    /// when the writer began the frame it is writing (ms; 0 = it waits for one)
    writing: AtomicU64,
    /// this end gave the link up: the other one is told, when the link still takes a frame
    farewell: AtomicBool,
    /// silence after which the link is given up (ms)
    dead_ms: u64,
    /// the other end's run, once it said it
    peer: OnceLock<Run>,
    /// its place among this side's links in time (`Shared::born`)
    born: u64,
    /// which of the tunnel's links this is, as the side that dials counts them (`SLOT`)
    slot: OnceLock<u32>,
    /// ... and, when that side is too old to say it, the free number this one gave it
    place: AtomicU32,
    pub since: u64,
    /// the datagram lane of a UDP transport (`dgram.rs`), when this link has one
    lane: Option<Arc<dgram::Lane>>,
}

/// What a new stream gets: its inbox, its window and its count of bytes in flight
type NewSlot = (
    mpsc::UnboundedReceiver<Vec<u8>>,
    Arc<Semaphore>,
    Arc<AtomicUsize>,
);

impl Session {
    /// Starts the reader, writer and keepalive tasks of a link and returns the session; with the datagram lane
    /// (`dgram.rs`) when its transport has one. The lane is in place before the reader runs, so the other end's
    /// `DGOK` can never arrive too early. The entry offers it; UDP uses it once the exit answered (an old exit
    /// never does, and nothing changes for it). `slot` = the link's number, on the side that dialed it.
    pub fn start_with(
        tx: Tx,
        rx: Rx,
        entry: bool,
        shared: Arc<Shared>,
        lane: Option<dgram::Lane>,
        slot: Option<u32>,
    ) -> Arc<Session> {
        let lane = lane.and_then(|l| l.port().take_inbox().map(|inbox| (Arc::new(l), inbox)));
        let (out, waiting) = outbox();
        let (dead_tx, _) = watch::channel(false);
        let s = Arc::new(Session {
            out,
            slots: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            entry,
            rtt_ms: AtomicU64::new(0),
            last_rx: AtomicU64::new(now_ms()),
            alive: AtomicBool::new(true),
            dead_tx,
            writing: AtomicU64::new(0),
            farewell: AtomicBool::new(false),
            dead_ms: if lane.is_some() {
                DEAD_UDP_MS
            } else {
                DEAD_TCP_MS
            },
            peer: OnceLock::new(),
            born: shared.born.fetch_add(1, Ordering::Relaxed),
            slot: slot.map(OnceLock::from).unwrap_or_default(),
            place: AtomicU32::new(0),
            since: wall_ms(),
            lane: lane.as_ref().map(|(l, _)| l.clone()),
            shared,
        });
        s.shared.add(&s);
        // the first frames of the link: the queue is empty, so it always has room
        let mut first = vec![frame(HELLO, 0, &s.shared.run.0)];
        first.extend(slot.map(|n| frame(SLOT, 0, &n.to_be_bytes())));
        if entry && s.lane.is_some() {
            first.push(frame(DGOK, 0, &[dgram::VERSION]));
        }
        for f in first {
            if !s.control(f) {
                eprintln!("tunnel link: its first frames could not be queued");
            }
        }
        tokio::spawn(writer(s.clone(), tx, waiting));
        tokio::spawn(reader(s.clone(), rx));
        tokio::spawn(keepalive(s.clone()));
        if let Some((l, inbox)) = lane {
            tokio::spawn(lane_reader(s.clone(), l, inbox));
        }
        s
    }

    /// Whether UDP goes on the datagram lane right now
    pub fn lane_on(&self) -> bool {
        self.lane.as_ref().is_some_and(|l| l.is_on())
    }

    /// The number of this link in its tunnel: the same one when it is made again
    pub fn number(&self) -> u32 {
        self.slot
            .get()
            .copied()
            .unwrap_or_else(|| self.place.load(Ordering::Relaxed))
    }

    /// The number of a link whose other end does not say one
    pub fn set_place(&self, n: u32) {
        self.place.store(n, Ordering::Relaxed);
    }

    /// Whose UDP flow numbers come on this link
    pub(super) fn owner(&self) -> Owner {
        match self.peer.get() {
            Some(run) => Owner::Run(run.0),
            None => Owner::Link(self.born),
        }
    }

    /// A UDP frame, sent or lost, but never waited for (4.3: it waited for room, and whoever read the packets of
    /// every user of a port stood still with it): on the datagram lane when there is one, else, or when it is too
    /// big for the lane, on the stream ahead of the TCP bytes. True: it is on its way.
    pub(super) fn try_send_udp_frame(&self, f: Vec<u8>) -> bool {
        if !self.is_alive() {
            return false;
        }
        match self.lane.as_ref().map(|l| l.send(&f)) {
            Some(dgram::Sent::Queued) => true,
            Some(dgram::Sent::Dropped) => false,
            Some(dgram::Sent::NotForLane) | None => self.out.udp.try_send(f).is_ok(),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// How long nothing came from the other end (ms)
    pub fn quiet_ms(&self) -> u64 {
        self.quiet_at(now_ms())
    }

    /// The same at the time `now` (`now_ms`)
    pub fn quiet_at(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_rx.load(Ordering::Relaxed))
    }

    /// Whether the frame being written has been on its way for too long
    fn stuck_at(&self, now: u64) -> bool {
        let since = self.writing.load(Ordering::Relaxed);
        since != 0 && now.saturating_sub(since) > STALL_MS
    }

    /// Tells the other end that this one goes away, and closes the link once that left. Waits for a place in the
    /// queue no longer than the link would stay open anyway.
    pub async fn bye(&self) {
        let bye = self.out.control.send(frame(BYE, 0, &[]));
        let sent = tokio::time::timeout(BYE_LINGER, bye).await;
        if !matches!(sent, Ok(Ok(()))) {
            // a link that takes nothing any more: the other end finds out by the silence
            self.kill();
            return;
        }
        if tokio::time::timeout(4 * BYE_LINGER, self.closed())
            .await
            .is_err()
        {
            self.kill();
        }
    }

    /// Waits until the link is gone.
    pub async fn closed(&self) {
        let mut w = self.dead_tx.subscribe();
        loop {
            if *w.borrow() || !self.is_alive() {
                return;
            }
            if w.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn kill(&self) {
        if self.alive.swap(false, Ordering::Relaxed) {
            self.dead_tx.send_replace(true);
            let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            for (_, s) in slots.drain() {
                s.credit.close();
            }
            drop(slots);
            // (the flows of a run go on over its other links)
            if let o @ Owner::Link(_) = self.owner() {
                self.shared.udp_out.close_of(o);
            }
        }
    }

    /// The link does not work any more as this end sees it. The other one may still hear it: it is told, so it does
    /// not send its users into a link nobody reads until it notices the silence itself.
    fn give_up(&self) {
        // (without an agreed lane there is nothing to put it on; the writer says it on the stream when it can)
        if let Some(l) = &self.lane {
            l.send(&frame(BYE, 0, &[]));
        }
        self.farewell.store(true, Ordering::Relaxed);
        self.kill();
    }

    /// A small answer of the reader (PONG, DGOK): queued at once or not at all. The reader never
    /// waits for room (a full queue stopped it, and with it the WIN frames that would have emptied the queue)
    fn control(&self, f: Vec<u8>) -> bool {
        self.is_alive() && self.out.control.try_send(f).is_ok()
    }

    /// Queues a frame, waiting for room. False: the link is gone. A stuck writer (a dead connection that has not
    /// failed yet) keeps the queue full and every sender waiting: the first one to notice gives the link up, so the
    /// tunnel makes a new one. A sender that only waits its turn behind a busy (but moving) writer goes on waiting.
    async fn send(&self, queue: &mpsc::Sender<Vec<u8>>, f: Vec<u8>) -> bool {
        while self.is_alive() {
            match tokio::time::timeout(STALL_LOOK, queue.reserve()).await {
                Ok(Ok(place)) => {
                    place.send(f);
                    return true;
                }
                Ok(Err(_)) => return false,
                Err(_) if self.stuck_at(now_ms()) => self.give_up(),
                Err(_) => {}
            }
        }
        false
    }

    /// A new stream `id`; None when the id is taken or the link carries `MAX_SLOTS` streams already
    fn add_slot(&self, id: u32) -> Option<NewSlot> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if slots.len() >= MAX_SLOTS || slots.contains_key(&id) {
            return None;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let credit = Arc::new(Semaphore::new(WINDOW));
        let queued = Arc::new(AtomicUsize::new(0));
        slots.insert(
            id,
            Slot {
                data: Some(tx),
                credit: credit.clone(),
                queued: queued.clone(),
            },
        );
        Some((rx, credit, queued))
    }

    fn remove(&self, id: u32) {
        if let Some(s) = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)
        {
            s.credit.close();
        }
    }

    /// entry: carries a user's TCP connection to `target` (dialed on the exit)
    pub async fn open_tcp(self: &Arc<Self>, user: TcpStream, target: &str) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let Some((rx, credit, queued)) = self.add_slot(id) else {
            return;
        };
        let open = frame(OPEN, id, target.as_bytes());
        if !self.send(&self.out.control, open).await {
            self.remove(id);
            return;
        }
        pipe(self.clone(), id, user, rx, credit, queued).await;
    }

    /// entry: one UDP packet of flow `id` to `target`. Never waits; false when it is lost (`try_send_udp_frame`, or
    /// a packet no frame can carry: the link stays)
    pub fn try_send_udp(&self, id: u32, target: &str, data: &[u8]) -> bool {
        let sent = udp_frame(id, target, data).is_some_and(|f| self.try_send_udp_frame(f));
        if sent {
            self.shared
                .tx_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        sent
    }

    /// Data for stream `id`. False when the peer sent past its window: that stream is reset
    fn deliver(&self, id: u32, data: Vec<u8>) -> bool {
        let slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = slots.get(&id) else {
            return true;
        };
        let Some(tx) = slot.data.as_ref() else {
            return true;
        };
        let n = data.len();
        if slot.queued.fetch_add(n, Ordering::Relaxed) + n > MAX_QUEUED {
            drop(slots);
            self.rst(id);
            return false;
        }
        // the stream's writer is gone: what is left for it is not written anywhere
        if tx.send(data).is_err() {
            slot.queued.fetch_sub(n, Ordering::Relaxed);
        }
        true
    }

    fn fin(&self, id: u32) {
        if let Some(s) = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&id)
        {
            s.data = None;
        }
    }

    fn rst(&self, id: u32) {
        if let Some(s) = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&id)
        {
            s.data = None;
            s.credit.close();
        }
    }

    fn window(&self, id: u32, n: usize) {
        if let Some(s) = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
        {
            s.credit.add_permits(n);
        }
    }
}

/// Returns once the session is dead, also when it died before this task subscribed (`changed` alone only sees
/// a kill that comes later, and a link killed as it came up kept its connection open)
async fn died(dead: &mut watch::Receiver<bool>) {
    loop {
        if *dead.borrow_and_update() {
            return;
        }
        if dead.changed().await.is_err() {
            return;
        }
    }
}

/// How long a dead link may take to close its socket gracefully
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

async fn writer(s: Arc<Session>, mut tx: Tx, mut waiting: Outbox) {
    let mut dead = s.dead_tx.subscribe();
    // whether the connection still takes a whole record: not after an error, and not after a write that was cut
    let mut usable = true;
    loop {
        let f = tokio::select! {
            biased;
            _ = died(&mut dead) => break,
            f = waiting.next() => f,
        };
        let Some(f) = f else { break };
        s.writing.store(now_ms(), Ordering::Relaxed);
        // (a link that is given up in the middle of a write that goes nowhere does not wait for its end)
        usable = tokio::select! {
            r = tx.send(&f) => r.is_ok(),
            _ = died(&mut dead) => false,
        };
        s.writing.store(0, Ordering::Relaxed);
        if !usable {
            break;
        }
        if f.first() == Some(&BYE) {
            tokio::time::sleep(BYE_LINGER).await;
            break;
        }
    }
    s.kill();
    if usable && s.farewell.load(Ordering::Relaxed) {
        let bye = frame(BYE, 0, &[]);
        if let Ok(Ok(())) = tokio::time::timeout(BYE_LINGER, tx.send(&bye)).await {
            tokio::time::sleep(BYE_LINGER).await;
        }
    }
    // a peer that stopped reading must not keep a dead link's socket open: the close is bounded
    if tokio::time::timeout(CLOSE_TIMEOUT, tx.close())
        .await
        .is_err()
    {
        eprintln!("tunnel link: close timed out, the socket is dropped");
    }
}

async fn reader(s: Arc<Session>, mut rx: Rx) {
    let mut dead = s.dead_tx.subscribe();
    loop {
        let r = tokio::select! {
            r = rx.recv() => r,
            _ = died(&mut dead) => break,
        };
        let Ok(f) = r else { break };
        if f.len() < 5 {
            break;
        }
        s.last_rx.store(now_ms(), Ordering::Relaxed);
        handle(&s, &f);
    }
    s.kill();
}

/// The datagram lane's reader: only UDP frames come this way, and the BYE of an end whose stream is stuck
async fn lane_reader(s: Arc<Session>, lane: Arc<dgram::Lane>, mut inbox: mpsc::Receiver<Vec<u8>>) {
    let mut dead = s.dead_tx.subscribe();
    loop {
        let w = tokio::select! {
            w = inbox.recv() => w,
            _ = died(&mut dead) => break,
        };
        let Some(w) = w else { break };
        let Some(f) = lane.open(&w) else { continue };
        if f.len() < 5 || !matches!(f[0], UDP | BYE) {
            continue;
        }
        s.last_rx.store(now_ms(), Ordering::Relaxed);
        handle(&s, &f);
    }
}

/// One frame from the other end (stream or datagram lane)
fn handle(s: &Arc<Session>, f: &[u8]) {
    let t = f[0];
    let id = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);
    let p = &f[5..];
    match t {
        DATA => {
            s.shared
                .rx_bytes
                .fetch_add(p.len() as u64, Ordering::Relaxed);
            if !s.deliver(id, p.to_vec()) && !s.control(frame(RST, id, &[])) {
                eprintln!(
                    "tunnel link: stream {} sent past its window and was cut",
                    id
                );
            }
        }
        WIN if p.len() == 4 => s.window(id, u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize),
        FIN => s.fin(id),
        RST => s.rst(id),
        OPEN if !s.entry => {
            let target = String::from_utf8_lossy(p).to_string();
            match s.add_slot(id) {
                Some((rx_d, credit, queued)) => {
                    tokio::spawn(exit_open(s.clone(), id, target, rx_d, credit, queued));
                }
                // an id in use is ignored (the stream that has it goes on); too many streams: this one is refused
                None => {
                    let taken = s
                        .slots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&id);
                    if !taken && !s.control(frame(RST, id, &[])) {
                        eprintln!("tunnel link: stream {} refused (too many), and the refusal could not be queued", id);
                    }
                }
            }
        }
        UDP => {
            if p.is_empty() {
                return;
            }
            let tl = p[0] as usize;
            if p.len() < 1 + tl {
                return;
            }
            let data = &p[1 + tl..];
            if s.entry {
                // a reply from the target: back to the user
                s.shared
                    .rx_bytes
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                let back = s
                    .shared
                    .udp_back
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned();
                // a socket that cannot take it now, an ICMP error of an earlier packet: a lost packet, as UDP is.
                // The flow stays: it is only entered once, when it begins
                if let Some((sock, addr)) = back {
                    if let Err(e) = sock.try_send_to(data, addr) {
                        if !dgram::transient(&e) {
                            static FAULT: crate::sys::Seldom = crate::sys::Seldom::new();
                            FAULT.say(|| format!("tunnel: a UDP reply to a user: {}", e));
                        }
                    }
                }
            } else {
                let target = String::from_utf8_lossy(&p[1..1 + tl]);
                if target == super::probe::ECHO {
                    // smart-tunnel test: echo straight back through the tunnel (the same lane a
                    // game packet would take, and lost like one when that is full)
                    s.shared
                        .rx_bytes
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    s.try_send_udp_frame(f.to_vec());
                } else {
                    s.shared
                        .rx_bytes
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    s.shared.udp_out.hand(s, id, &target, data);
                }
            }
        }
        // the other end has the datagram lane too: use it (the exit answers once)
        DGOK => {
            let version = p.first().copied().unwrap_or(0);
            if s.lane.as_ref().is_some_and(|l| l.agree(version))
                && !s.entry
                && !s.control(frame(DGOK, 0, &[dgram::VERSION]))
            {
                eprintln!("tunnel link: the datagram lane answer could not be queued");
            }
        }
        BYE => s.kill(),
        HELLO if p.len() == 8 => {
            let mut run = [0u8; 8];
            run.copy_from_slice(p);
            s.shared.hello(s, Run(run));
        }
        SLOT if p.len() == 4 => s
            .shared
            .slot(s, u32::from_be_bytes([p[0], p[1], p[2], p[3]])),
        // (a full queue: no PONG this time; the next PING is answered, a lost one only skips a sample)
        PING => {
            s.control(frame(PONG, 0, p));
        }
        PONG if p.len() == 8 => {
            let t0 = u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
            s.rtt_ms
                .store(now_ms().saturating_sub(t0), Ordering::Relaxed);
        }
        _ => {}
    }
}

async fn keepalive(s: Arc<Session>) {
    let mut dead = s.dead_tx.subscribe();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(PING_EVERY) => {}
            _ = died(&mut dead) => return,
        }
        if !s.is_alive() {
            return;
        }
        let now = now_ms();
        if s.quiet_at(now) > s.dead_ms || s.stuck_at(now) {
            // nothing came back, or nothing left, for that long: the path is stalled, a new link is made
            s.give_up();
            return;
        }
        let ping = frame(PING, 0, &now.to_be_bytes());
        if !s.send(&s.out.control, ping).await {
            return;
        }
    }
}

/// exit: dials the target of a stream the entry opened
async fn exit_open(
    s: Arc<Session>,
    id: u32,
    target: String,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    credit: Arc<Semaphore>,
    queued: Arc<AtomicUsize>,
) {
    // the smart-tunnel test service lives inside the exit itself
    let target = if target == super::probe::SPEED {
        super::probe::speed_addr().await.map(|a| a.to_string())
    } else if s.shared.may_dial(&target) {
        Some(target)
    } else {
        None
    };
    let tcp = match target {
        Some(t) => tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(t.as_str()))
            .await
            .ok()
            .and_then(|r| r.ok()),
        None => None,
    };
    match tcp {
        Some(tcp) => {
            // a socket without TCP_NODELAY still works, only with more delay on small writes
            if let Err(e) = tcp.set_nodelay(true) {
                eprintln!("tunnel stream {}: no TCP_NODELAY: {}", id, e);
            }
            pipe(s, id, tcp, rx, credit, queued).await;
        }
        None => {
            s.remove(id);
            // the link is going anyway when this cannot be sent
            s.send(&s.out.control, frame(RST, id, &[])).await;
        }
    }
}

/// TCP keepalive on a user's (or a target's) connection: a phone that vanished without closing (a
/// mobile network that dropped it, a NAT that forgot it) is found within a few minutes, so its stream,
/// task and socket go instead of waiting forever on a read that never comes
fn keepalive_on(tcp: &TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(120))
        .with_interval(Duration::from_secs(20))
        .with_retries(4);
    if let Err(e) = socket2::SockRef::from(tcp).set_tcp_keepalive(&ka) {
        eprintln!("tunnel stream: no TCP keepalive: {}", e);
    }
}

/// Copies one TCP connection both ways through the mux, with flow control
async fn pipe(
    s: Arc<Session>,
    id: u32,
    tcp: TcpStream,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    credit: Arc<Semaphore>,
    queued: Arc<AtomicUsize>,
) {
    if !s.is_alive() {
        s.remove(id);
        return;
    }
    keepalive_on(&tcp);
    s.shared.streams.fetch_add(1, Ordering::Relaxed);
    let (mut r, mut w) = tcp.into_split();
    let s1 = s.clone();
    let up = async move {
        let mut buf = vec![0u8; CHUNK];
        let mut dead = s1.dead_tx.subscribe();
        loop {
            let n = tokio::select! {
                res = r.read(&mut buf) => match res { Ok(0) | Err(_) => break, Ok(n) => n },
                _ = died(&mut dead) => break,
            };
            match credit.acquire_many(n as u32).await {
                Ok(p) => p.forget(),
                Err(_) => break,
            }
            s1.shared.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            if !s1.send(&s1.out.data, frame(DATA, id, &buf[..n])).await {
                break;
            }
        }
        // behind its last bytes (a link that is gone takes the stream with it: nothing to tell)
        s1.send(&s1.out.data, frame(FIN, id, &[])).await;
    };
    let s2 = s.clone();
    let down = async move {
        let mut dead = s2.dead_tx.subscribe();
        while let Some(d) = rx.recv().await {
            let n = d.len();
            // 3.85: a user that stopped reading no longer holds the stream once the link is gone
            let wrote = tokio::select! {
                r = w.write_all(&d) => r.is_ok(),
                _ = died(&mut dead) => false,
            };
            queued.fetch_sub(n, Ordering::Relaxed);
            if !wrote {
                // the user is gone: this end stops taking data for it (3.85: it went on queueing what the other
                // side still sent) and tells the other side to stop sending
                s2.rst(id);
                s2.send(&s2.out.control, frame(RST, id, &[])).await;
                break;
            }
            let more = frame(WIN, id, &(n as u32).to_be_bytes());
            if !s2.send(&s2.out.control, more).await {
                break;
            }
        }
        // the socket is closed with the task either way; a shutdown that fails has nothing left to tell
        if let Err(e) = w.shutdown().await {
            if e.kind() != std::io::ErrorKind::NotConnected {
                eprintln!("tunnel stream {}: {}", id, e);
            }
        }
    };
    tokio::join!(up, down);
    s.remove(id);
    s.shared.streams.fetch_sub(1, Ordering::Relaxed);
}

#[cfg(test)]
#[path = "mux_tests.rs"]
mod tests;
