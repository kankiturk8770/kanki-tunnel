//! The datagram lane: user UDP packets that skip the ordered stream of a link.
//!
//! A `game` link is one KCP stream: reliable and in order. That is right for TCP, but a game's UDP
//! packet that rides behind a lost packet waits until that one is sent again (head-of-line
//! blocking), and the ping jumps. On this lane every UDP packet of the mux travels on its own, next
//! to the KCP traffic, through the same relay: masked, FEC-coded and duplicated like the rest, but
//! never held for another packet. A lost one that FEC cannot rebuild is simply gone, as on a plain
//! UDP path (games and WireGuard expect that).
//!
//! Wire payload (inside the mask, inside the FEC shard): `MAGIC (4) | counter (8, BE) | AEAD`,
//! ChaCha20-Poly1305 with a key of its own per link and direction, derived from the link's key
//! exchange (`link::handshake`), nonce = the counter. Replays are refused with a sliding window.
//!
//! A frame that does not fit one datagram (a full packet of WireGuard, AmneziaWG, Hysteria2 or QUIC: 1200 to
//! 1500 bytes) goes in 2 or 3 pieces of about the same size, each a datagram of its own:
//! `MAGIC_FRAG (4) | counter (8, BE) | AEAD(message (4, BE) | index (1) | count (1) | piece)`. The pieces may
//! arrive in any order; a frame with a lost piece is a lost packet. The outer packet stays inside
//! `salamander::MAX_WIRE`, so IP never has to cut it, not even on a 1280-byte path.
//!
//! The same lane rides the other UDP transports: `kcp` (its obfuscation relay, like `game`), `faketcp` and `hq`
//! (QUIC's own unreliable datagrams, RFC 9221). TCP transports have no unordered path; there the UDP and TCP
//! links are only kept apart (`links.rs`).
//!
//! The lane is only used after both ends said so (`DGOK` mux frame, `mux.rs`), and pieces only after the other
//! end said that it puts them together (the version in its `DGOK`): an end from before 4.3 gets its big frames
//! on the stream as before.

use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// a payload with one whole frame
const MAGIC: [u8; 4] = [0xD9, b'k', b'g', 0x01];
/// a payload with one piece of a frame. It is authenticated with the payload, so neither kind can be turned
/// into the other
const MAGIC_FRAG: [u8; 4] = [0xD9, b'k', b'g', 0x02];
const HEAD: usize = 4 + 8;
const TAG: usize = 16;
/// in front of every piece: message (4), index (1), count (1)
const FRAG_HEAD: usize = 4 + 1 + 1;
/// Largest wire payload: the same budget as one KCP datagram of the game transport
pub const MAX_WIRE: usize = 1080;
/// Largest mux frame this lane carries (in pieces): every UDP packet of a 1500-byte network with the mux header.
/// A bigger one takes the stream
pub(super) const MAX_DGRAM_FRAME: usize = 2048;
/// Most pieces of one frame: two for a full VPN packet, three where the carrier's datagrams are small (QUIC)
const MAX_FRAGS: usize = 3;
/// What this end says about itself in `DGOK`: 1 = it puts frames together from pieces
pub const VERSION: u8 = 1;
/// Packets waiting between the relay and the session; past it the newest are dropped (a game
/// packet that would wait longer is useless anyway)
const QUEUE: usize = 1024;
/// how far behind the newest a payload may arrive (at thousands a second, a path that reorders by a few
/// milliseconds is hundreds of payloads)
const WINDOW: u64 = 2048;
const WORDS: usize = WINDOW as usize / 64;
/// Frames that wait for a missing piece, at most; past it the oldest is given up
const MAX_PARTIAL: usize = 256;
/// ... and for this long: a piece that is later than this is lost, or worth nothing to a game
const PARTIAL_FOR: Duration = Duration::from_secs(1);

pub fn looks_like(p: &[u8]) -> bool {
    p.len() > HEAD + TAG && (p[..4] == MAGIC || p[..4] == MAGIC_FRAG)
}

/// Errors of a UDP send or receive that say nothing about the socket itself: an ICMP error from the peer,
/// an interrupted call, a full socket buffer (ENOBUFS), an unreachable network for a moment. The packet is
/// lost (the protocols above resend), the socket stays in use.
pub(super) fn transient(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | Interrupted
            | WouldBlock
            | TimedOut
            | NotConnected
            | OutOfMemory
    ) || matches!(
        e.raw_os_error(),
        Some(105) | Some(111) | Some(113) | Some(101)
    )
}

/// One unmasked packet to its place: the datagram lane (a full queue drops it: a late datagram is worth
/// nothing) or the local KCP / QUIC socket (`to` = None: a connected one). A packet that cannot go is a lost
/// UDP packet and the protocol above resends it; only an error of the socket itself is logged.
pub(super) async fn deliver(
    what: &str,
    pkt: Vec<u8>,
    lane_in: &mpsc::Sender<Vec<u8>>,
    sock: &tokio::net::UdpSocket,
    to: Option<std::net::SocketAddr>,
) {
    if looks_like(&pkt) {
        if let Err(mpsc::error::TrySendError::Closed(_)) = lane_in.try_send(pkt) {
            eprintln!("{}: the datagram lane is closed", what);
        }
        return;
    }
    let r = match to {
        Some(a) => sock.send_to(&pkt, a).await,
        None => sock.send(&pkt).await,
    };
    if let Err(e) = r {
        if !transient(&e) {
            eprintln!("{}: local socket: {}", what, e);
        }
    }
}

/// The relay's half: what the session wants sent, and where received payloads go.
pub struct RelayEnd {
    pub out: mpsc::Receiver<Vec<u8>>,
    pub inbox: mpsc::Sender<Vec<u8>>,
}

/// The session's half, handed over with the link (`link::Raw::Dg`).
pub struct Port {
    out: mpsc::Sender<Vec<u8>>,
    inbox: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    /// biggest wire payload the carrier takes (QUIC datagrams may be smaller than MAX_WIRE)
    max: usize,
}

impl Port {
    /// A lane on a carrier that takes payloads of `max` bytes. Every payload goes once (4.3: the carriers without
    /// FEC sent each one twice, twice the bandwidth and packet rate for a provider's policer to cut); a second
    /// copy is made only by `game`, when the admin asks for it (`dup`).
    pub fn pair(max: usize) -> (Arc<Port>, RelayEnd) {
        let (out_tx, out_rx) = mpsc::channel(QUEUE);
        let (in_tx, in_rx) = mpsc::channel(QUEUE);
        (
            Arc::new(Port {
                out: out_tx,
                inbox: Mutex::new(Some(in_rx)),
                max: max.min(MAX_WIRE),
            }),
            RelayEnd {
                out: out_rx,
                inbox: in_tx,
            },
        )
    }

    /// The received payloads (once: the session's reader takes them)
    pub fn take_inbox(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.inbox.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// The two keys of a link's datagram lane (`link::handshake`)
#[derive(Clone)]
pub struct Keys {
    pub tx: [u8; 32],
    pub rx: [u8; 32],
}

/// A key of this lane from a link key: separate from the stream's, so the two never share a nonce
pub fn derive(link_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kanki-tunnel-dgram-v1");
    h.update(link_key);
    h.finalize().into()
}

/// Sliding replay window (the WireGuard way): the highest counter seen and a ring of bits, one per counter
/// of the last `WINDOW`; the words the top moves over are cleared as it moves
struct Replay {
    top: u64,
    bits: [u64; WORDS],
    any: bool,
}

impl Default for Replay {
    fn default() -> Replay {
        Replay {
            top: 0,
            bits: [0; WORDS],
            any: false,
        }
    }
}

impl Replay {
    fn check(&mut self, n: u64) -> bool {
        let word = |n: u64| (n / 64) as usize % WORDS;
        if !self.any {
            self.any = true;
            self.top = n;
        }
        if n > self.top {
            let steps = (n / 64 - self.top / 64).min(WORDS as u64);
            for i in 0..steps {
                self.bits[word(n - i * 64)] = 0;
            }
            self.top = n;
        } else if self.top - n > WINDOW - 64 {
            // (the last word of the ring is being reused by the top)
            return false;
        }
        let bit = 1u64 << (n % 64);
        let w = &mut self.bits[word(n)];
        if *w & bit != 0 {
            return false;
        }
        *w |= bit;
        true
    }
}

/// A frame of which some pieces are here
struct Partial {
    since: Instant,
    parts: [Option<Vec<u8>>; MAX_FRAGS],
    count: usize,
}

/// The frames that wait for a missing piece (bounded: `MAX_PARTIAL`, `PARTIAL_FOR`)
#[derive(Default)]
struct Partials {
    open: HashMap<u32, Partial>,
    swept: Option<Instant>,
}

impl Partials {
    /// One piece (`message | index | count | bytes`). The whole frame, once this was the last one missing.
    fn add(&mut self, piece: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (head, data) = piece.split_at_checked(FRAG_HEAD)?;
        let id = u32::from_be_bytes(head[..4].try_into().ok()?);
        let (index, count) = (head[4] as usize, head[5] as usize);
        if !(2..=MAX_FRAGS).contains(&count) || index >= count || data.is_empty() {
            return None;
        }
        self.sweep(now);
        if self.open.len() >= MAX_PARTIAL && !self.open.contains_key(&id) {
            if let Some(oldest) = self
                .open
                .iter()
                .min_by_key(|(_, p)| p.since)
                .map(|(k, _)| *k)
            {
                self.open.remove(&oldest);
            }
        }
        let p = self.open.entry(id).or_insert_with(|| Partial {
            since: now,
            parts: Default::default(),
            count,
        });
        if p.count != count || p.parts[index].is_some() {
            return None;
        }
        p.parts[index] = Some(data.to_vec());
        if p.parts[..count].iter().any(|x| x.is_none()) {
            return None;
        }
        let frame = self.open.remove(&id)?.parts.into_iter().flatten().fold(
            Vec::with_capacity(MAX_DGRAM_FRAME),
            |mut f, part| {
                f.extend_from_slice(&part);
                f
            },
        );
        (frame.len() <= MAX_DGRAM_FRAME).then_some(frame)
    }

    /// Gives up what waited too long (looked at a few times a second, not for every piece)
    fn sweep(&mut self, now: Instant) {
        if self
            .swept
            .is_some_and(|t| now.saturating_duration_since(t) < PARTIAL_FOR / 4)
        {
            return;
        }
        self.swept = Some(now);
        self.open
            .retain(|_, p| now.saturating_duration_since(p.since) < PARTIAL_FOR);
    }
}

/// What became of a frame given to the lane
#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    /// it is on its way
    Queued,
    /// the lane is behind: the packet is lost, as on any full UDP path. It must not take the stream instead,
    /// where it would wait behind everything there and overtake nothing
    Dropped,
    /// the lane does not carry it (not agreed yet, or too big for it): it goes on the stream
    NotForLane,
}

/// One link's lane, owned by its mux session.
pub struct Lane {
    port: Arc<Port>,
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    /// every payload has a number of its own, whichever kind it is
    ctr: AtomicU64,
    /// the frames sent in pieces, counted
    message: AtomicU32,
    replay: Mutex<Replay>,
    partials: Mutex<Partials>,
    /// the other end said it has the lane too
    on: AtomicBool,
    /// ... and that it puts frames together from pieces
    pieces: AtomicBool,
}

fn nonce(n: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    b
}

impl Lane {
    pub fn new(port: Arc<Port>, k: &Keys) -> Lane {
        Lane {
            port,
            tx: ChaCha20Poly1305::new(Key::from_slice(&k.tx)),
            rx: ChaCha20Poly1305::new(Key::from_slice(&k.rx)),
            ctr: AtomicU64::new(0),
            message: AtomicU32::new(0),
            replay: Mutex::new(Replay::default()),
            partials: Mutex::new(Partials::default()),
            on: AtomicBool::new(false),
            pieces: AtomicBool::new(false),
        }
    }
    pub fn port(&self) -> &Arc<Port> {
        &self.port
    }
    /// The other end has the lane, in this `version` (0 = before 4.3). True the first time.
    pub fn agree(&self, version: u8) -> bool {
        self.pieces.store(version >= 1, Ordering::Relaxed);
        !self.on.swap(true, Ordering::AcqRel)
    }
    /// Whether both ends agreed on the lane
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    /// One wire payload: `magic | counter | AEAD(head, body)`
    fn seal(&self, magic: [u8; 4], head: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let n = self.ctr.fetch_add(1, Ordering::Relaxed);
        let mut v = Vec::with_capacity(HEAD + head.len() + body.len() + TAG);
        v.extend_from_slice(&magic);
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(head);
        v.extend_from_slice(body);
        let aad: &[u8] = if magic == MAGIC_FRAG { &magic } else { &[] };
        let tag = self
            .tx
            .encrypt_in_place_detached(Nonce::from_slice(&nonce(n)), aad, &mut v[HEAD..])
            .ok()?;
        v.extend_from_slice(&tag);
        Some(v)
    }

    /// The wire payloads of a frame: one, or its pieces. None: the lane does not carry it.
    fn payloads(&self, frame: &[u8]) -> Option<Vec<Vec<u8>>> {
        if frame.len() + HEAD + TAG <= self.port.max {
            return Some(vec![self.seal(MAGIC, &[], frame)?]);
        }
        let room = self.port.max.checked_sub(HEAD + TAG + FRAG_HEAD)?;
        if !self.pieces.load(Ordering::Relaxed)
            || frame.len() > MAX_DGRAM_FRAME
            || frame.len() > room * MAX_FRAGS
        {
            return None;
        }
        // pieces of about the same size: two full datagrams and a crumb would be three packets to lose
        let count = frame.len().div_ceil(room);
        let id = self.message.fetch_add(1, Ordering::Relaxed);
        frame
            .chunks(frame.len().div_ceil(count))
            .enumerate()
            .map(|(i, part)| {
                let mut head = [0u8; FRAG_HEAD];
                head[..4].copy_from_slice(&id.to_be_bytes());
                head[4] = i as u8;
                head[5] = count as u8;
                self.seal(MAGIC_FRAG, &head, part)
            })
            .collect()
    }

    /// Sends a frame on the lane, whole or not at all; never waits
    pub fn send(&self, frame: &[u8]) -> Sent {
        if !self.is_on() {
            return Sent::NotForLane;
        }
        let Some(all) = self.payloads(frame) else {
            return Sent::NotForLane;
        };
        let Ok(places) = self.port.out.try_reserve_many(all.len()) else {
            return Sent::Dropped;
        };
        for (place, w) in places.zip(all) {
            place.send(w);
        }
        Sent::Queued
    }

    /// wire payload -> frame (None: not ours, damaged or replayed, or a piece of a frame that is not complete)
    pub fn open(&self, w: &[u8]) -> Option<Vec<u8>> {
        if !looks_like(w) {
            return None;
        }
        let piece = w[..4] == MAGIC_FRAG;
        let n = u64::from_be_bytes(w[4..HEAD].try_into().ok()?);
        let f = self
            .rx
            .decrypt(
                Nonce::from_slice(&nonce(n)),
                Payload {
                    msg: &w[HEAD..],
                    aad: if piece { &MAGIC_FRAG } else { &[] },
                },
            )
            .ok()?;
        if !self
            .replay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(n)
        {
            return None;
        }
        if !piece {
            return Some(f);
        }
        self.partials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(&f, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the largest mux frame that goes in one datagram
    const MAX_FRAME: usize = MAX_WIRE - HEAD - TAG;

    /// Two ends of one link that agreed on the lane in `version`, and their relays
    fn agreed(max: usize, version: u8) -> [(Lane, RelayEnd); 2] {
        let (a, b) = ([7u8; 32], [9u8; 32]);
        [(a, b), (b, a)].map(|(tx, rx)| {
            let (port, end) = Port::pair(max);
            let lane = Lane::new(
                port,
                &Keys {
                    tx: derive(&tx),
                    rx: derive(&rx),
                },
            );
            assert!(lane.agree(version) && !lane.agree(version));
            (lane, end)
        })
    }

    fn drain(end: &mut RelayEnd) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| end.out.try_recv().ok()).collect()
    }

    fn packet(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn frames_cross_once_and_in_any_order() {
        let [(x, mut ex), (y, _ey)] = agreed(MAX_WIRE, VERSION);
        for i in 0..5u8 {
            assert_eq!(x.send(&[i; 40]), Sent::Queued);
        }
        let w = drain(&mut ex);
        assert!(w.len() == 5 && looks_like(&w[0]));
        // out of order is fine, twice is not (the duplicate copy of a packet)
        for i in [3usize, 0, 4, 1, 2] {
            assert_eq!(y.open(&w[i]).unwrap(), vec![i as u8; 40]);
        }
        assert!(y.open(&w[2]).is_none());
        // the wrong direction's key, damage, and a KCP-looking packet are refused
        assert!(x.open(&w[0]).is_none());
        assert_eq!(x.send(&[1; 10]), Sent::Queued);
        let mut bad = drain(&mut ex).remove(0);
        let l = bad.len();
        bad[l - 1] ^= 1;
        assert!(y.open(&bad).is_none());
        assert!(y.open(&(1..=29).collect::<Vec<u8>>()).is_none());
    }

    #[test]
    fn sends_only_after_both_ends_agreed() {
        let (p, mut end) = Port::pair(MAX_WIRE);
        let k = [3u8; 32];
        let x = Lane::new(p, &Keys { tx: k, rx: k });
        assert_eq!(x.send(b"frame"), Sent::NotForLane);
        assert!(x.agree(VERSION));
        assert_eq!(x.send(b"frame"), Sent::Queued);
        let w = end.out.try_recv().unwrap();
        assert_eq!(x.open(&w).unwrap(), b"frame");
    }

    /// 4.3: the packets of WireGuard, AmneziaWG, Hysteria2 and QUIC (they took the ordered stream) cross in two
    /// datagrams that fit every path, in any order
    #[test]
    fn full_vpn_packets_cross_in_two_datagrams() {
        let [(x, mut ex), (y, _ey)] = agreed(MAX_WIRE, VERSION);
        // the mux header, the target's length and the longest usual target
        let mux = 5 + 1 + "[2001:db8:1111:2222:3333:4444:5555:6666]:51820".len();
        for udp in [1200, 1312, 1350, 1452, 1500] {
            for swapped in [false, true] {
                let frame = packet(mux + udp);
                assert_eq!(x.send(&frame), Sent::Queued);
                let mut w = drain(&mut ex);
                assert_eq!(w.len(), 2, "{udp}");
                assert!(w.iter().all(|w| w.len() <= MAX_WIRE && looks_like(w)));
                assert!(w[0].len().abs_diff(w[1].len()) <= 1, "balanced");
                if swapped {
                    w.reverse();
                }
                assert!(y.open(&w[0]).is_none(), "half a packet is no packet");
                assert_eq!(y.open(&w[1]).unwrap(), frame, "{udp}");
                assert!(y.open(&w[0]).is_none() && y.open(&w[1]).is_none(), "once");
            }
        }
        // the edges: the biggest whole frame, the biggest in pieces, and one byte more
        // (1300 and 1550: a full packet of an AmneziaWG link of 1280 and of 1500 in here cost the same)
        for (len, n) in [
            (MAX_FRAME, 1),
            (MAX_FRAME + 1, 2),
            (1300, 2),
            (1550, 2),
            (MAX_DGRAM_FRAME, 2),
        ] {
            assert_eq!(x.send(&packet(len)), Sent::Queued);
            assert_eq!(drain(&mut ex).len(), n, "{len}");
        }
        assert_eq!(x.send(&packet(MAX_DGRAM_FRAME + 1)), Sent::NotForLane);
        assert!(drain(&mut ex).is_empty());
    }

    /// Many big packets whose datagrams arrive all mixed up, one datagram lost: only its packet is missing
    #[test]
    fn pieces_of_many_packets_find_together() {
        let [(x, mut ex), (y, _ey)] = agreed(MAX_WIRE, VERSION);
        let sent: Vec<Vec<u8>> = (0..100u8).map(|i| vec![i; 1470]).collect();
        for f in &sent {
            assert_eq!(x.send(f), Sent::Queued);
        }
        let mut w = drain(&mut ex);
        assert_eq!(w.len(), 200);
        w.remove(77);
        // (a fixed shuffle: 71 and 199 have no common factor)
        let got: Vec<Vec<u8>> = (0..199).filter_map(|i| y.open(&w[i * 71 % 199])).collect();
        assert_eq!(got.len(), 99);
        assert!(got.iter().all(|f| sent.contains(f) && f[0] != 77 / 2));
    }

    /// A lost piece holds nothing for long, and a flood of halves only so much
    #[test]
    fn halves_are_given_up_after_a_second_and_bounded() {
        let half = |id: u32, i: u8| {
            let mut p = id.to_be_bytes().to_vec();
            p.extend_from_slice(&[i, 2, id as u8]);
            p
        };
        let mut t = Partials::default();
        let t0 = Instant::now();
        assert!(t.add(&half(1, 0), t0).is_none());
        // just in time, and too late
        assert_eq!(
            t.add(&half(1, 1), t0 + PARTIAL_FOR / 2).unwrap(),
            vec![1, 1]
        );
        assert!(t.add(&half(2, 0), t0 + PARTIAL_FOR).is_none());
        assert!(t.add(&half(2, 1), t0 + PARTIAL_FOR * 3).is_none());
        // the oldest goes first
        let t1 = t0 + PARTIAL_FOR * 10;
        for id in 0..(MAX_PARTIAL as u32 + 5) {
            let at = t1 + Duration::from_micros(id as u64);
            assert!(t.add(&half(100 + id, 0), at).is_none());
            assert!(t.open.len() <= MAX_PARTIAL);
        }
        let t2 = t1 + Duration::from_millis(2);
        assert!(t.add(&half(100, 1), t2).is_none(), "it was given up");
        assert!(t.add(&half(100 + MAX_PARTIAL as u32, 1), t2).is_some());
    }

    #[test]
    fn a_piece_that_makes_no_sense_is_refused() {
        let mut t = Partials::default();
        let now = Instant::now();
        for (index, count, body) in [
            (0u8, 0u8, &b"x"[..]),
            (0, 1, b"x"),
            (2, 2, b"x"),
            (0, MAX_FRAGS as u8 + 1, b"x"),
            (0, 2, b""),
        ] {
            let mut p = vec![0, 0, 0, 1, index, count];
            p.extend_from_slice(body);
            assert!(t.add(&p, now).is_none());
        }
        assert!(t.add(&[0, 0, 0], now).is_none());
        assert!(t.open.is_empty(), "nothing is kept of them");
        // pieces that do not agree on their number, and more bytes than a frame has
        assert!(t.add(&[0, 0, 0, 1, 0, 2, 9], now).is_none());
        assert!(t.add(&[0, 0, 0, 1, 1, 3, 9], now).is_none());
        assert_eq!(t.add(&[0, 0, 0, 1, 1, 2, 9], now).unwrap(), vec![9, 9]);
        let mut big = vec![0, 0, 0, 2, 0, 2];
        big.resize(FRAG_HEAD + MAX_DGRAM_FRAME, 1);
        assert!(t.add(&big, now).is_none());
        big[4] = 1;
        assert!(t.add(&big, now).is_none());
    }

    /// The first bytes say which kind it is and are authenticated: a whole frame does not pass as a piece
    #[test]
    fn a_payload_cannot_be_turned_into_the_other_kind() {
        let [(x, mut ex), (y, _ey)] = agreed(MAX_WIRE, VERSION);
        assert_eq!(x.send(&[0; 40]), Sent::Queued);
        assert_eq!(x.send(&packet(1400)), Sent::Queued);
        let w = drain(&mut ex);
        for (w, kind) in [(&w[0], MAGIC_FRAG), (&w[1], MAGIC)] {
            let mut forged = w.clone();
            forged[..4].copy_from_slice(&kind);
            assert!(y.open(&forged).is_none());
        }
        // (and a forged one does not use up the number of the real one)
        assert_eq!(y.open(&w[0]).unwrap(), [0; 40]);
    }

    /// An end from before 4.3 answers `DGOK` without a version: it gets no piece, its big frames take the stream
    #[test]
    fn an_older_end_gets_no_pieces() {
        let [(x, mut ex), _] = agreed(MAX_WIRE, 0);
        assert_eq!(x.send(&packet(MAX_FRAME)), Sent::Queued);
        assert_eq!(x.send(&packet(MAX_FRAME + 1)), Sent::NotForLane);
        assert_eq!(drain(&mut ex).len(), 1);
    }

    /// QUIC may take less in one datagram: three pieces, and what does not fit in them takes the stream
    #[test]
    fn a_small_carrier_takes_three_pieces() {
        let max = 700;
        let [(x, mut ex), (y, _ey)] = agreed(max, VERSION);
        let frame = packet(1480);
        assert_eq!(x.send(&frame), Sent::Queued);
        let w = drain(&mut ex);
        assert!(w.len() == 3 && w.iter().all(|w| w.len() <= max));
        assert!(y.open(&w[2]).is_none() && y.open(&w[0]).is_none());
        assert_eq!(y.open(&w[1]).unwrap(), frame);
        assert_eq!(
            x.send(&packet(3 * (max - HEAD - TAG - FRAG_HEAD) + 1)),
            Sent::NotForLane
        );
        // a carrier too small for anything
        let [(x, _ex), _] = agreed(20, VERSION);
        assert_eq!(x.send(b"frame"), Sent::NotForLane);
    }

    /// A lane that is behind loses the packet (it went on the ordered stream, where it waited and came out of
    /// order), and never half of one; every payload goes once
    #[test]
    fn a_full_lane_drops_whole_packets() {
        let [(x, mut ex), (y, _ey)] = agreed(MAX_WIRE, VERSION);
        for _ in 0..QUEUE - 1 {
            assert_eq!(x.send(b"small"), Sent::Queued);
        }
        assert_eq!(
            x.send(&packet(1400)),
            Sent::Dropped,
            "one place, two pieces"
        );
        assert_eq!(x.send(b"last"), Sent::Queued);
        assert_eq!(x.send(b"over"), Sent::Dropped);
        let w = drain(&mut ex);
        assert_eq!(w.len(), QUEUE);
        assert_eq!(w.iter().filter(|w| y.open(w).is_some()).count(), QUEUE);
    }

    #[test]
    fn replay_window() {
        let mut r = Replay::default();
        assert!(r.check(10));
        assert!(r.check(12));
        assert!(r.check(11));
        assert!(!r.check(11));
        // far ahead: what is behind the window is refused, what is inside it is taken once
        let top = 5 * WINDOW + 7;
        assert!(r.check(top));
        assert!(!r.check(top - WINDOW));
        assert!(!r.check(12));
        for back in [1, 63, 64, 65, 1000, WINDOW - 64] {
            assert!(r.check(top - back), "{}", back);
            assert!(!r.check(top - back), "{}", back);
        }
        // the same answers as a plain list of what was seen, over a stream that jumps and turns back
        let mut r = Replay::default();
        let mut seen = std::collections::HashSet::new();
        let (mut top, mut x) = (0u64, 7u64);
        for _ in 0..20_000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let jump = (x >> 33) % 200;
            let n = if (x >> 60) < 6 {
                top + jump
            } else {
                top.saturating_sub(jump)
            };
            assert_eq!(r.check(n), seen.insert(n), "{} (top {})", n, top);
            top = top.max(n);
        }
    }
}
