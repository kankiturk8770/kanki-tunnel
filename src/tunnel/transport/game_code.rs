//! What goes over the wire of a `game` link (`game.rs`): FEC shards, plain payloads, reports, and how much FEC the
//! line needs right now (Game-FEC Pro).

use super::fec::{FecDecoder, FecEncoder, Shard};
use super::game::GameOpts;
use super::salamander::Mask;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::Instant;

const FEC_DATA: u8 = 0xF3;
const FEC_PARITY: u8 = 0xF4;
/// Game-FEC Pro: what this end sent and what it lost of the other's
const STAT: u8 = 0xF5;
/// Game-FEC Pro: a payload without FEC
const PLAIN: u8 = 0xF6;
/// Several of these pass between the first loss and the repairs for it (it is counted, reported, answered): at 500 ms
/// a game on a line that had just gone bad played 2 s without any
const STAT_EVERY: Duration = Duration::from_millis(200);
/// Game-FEC Pro, by the loss the other end saw: (data, parity) of a group. Under 1 % nothing, 1-5 %
/// 10:1, 5-10 % 8:1, 10-15 % 5:1, 15-30 % 4:2, past 30 % the circuit breaker's 4:4 (repairs never more
/// than the data: twice the bytes at most)
pub(super) const SHAPES: [(usize, usize); 6] = [(10, 0), (10, 1), (8, 1), (5, 1), (4, 2), (4, 4)];
const LEVEL_AT: [u32; 5] = [10, 50, 100, 150, 300];
/// the shape before the first report: light, so a new link is protected but cheap
pub(super) const START: usize = 1;
/// reports in a row that want less before the repairs go down a step (up at once): 3 s
const CALM: u8 = 15;

fn level_for(loss_permille: u32) -> usize {
    LEVEL_AT.iter().take_while(|x| loss_permille >= **x).count()
}

/// Payloads of the other end between two of its reports, at least: fewer say nothing yet
const ENOUGH: u32 = 20;
/// Reports in a row with fewer than that: the line is quiet, and the loss it had is no longer known. From then on
/// each report takes a tenth off (30 % is under 1 % in 6 s)
const QUIET_REPORTS: u32 = 10;

/// The other end's payloads as we count them, from one of its reports to the next
#[derive(Clone, Copy)]
struct Mark {
    /// the other end's sent count at its last report we used, and our received count then
    sent: u32,
    recv: u32,
    /// payloads missing at that report, out of `of`: lost, or only later than the report. Below zero: that many came
    /// after a report that was later than them
    missing: i64,
    of: u32,
    /// reports since
    waited: u32,
}

/// One link's loss accounting for Game-FEC Pro (shared by its sending and its receiving half)
#[derive(Default)]
pub struct Adapt {
    sent: AtomicU32,
    recv: AtomicU32,
    mark: Mutex<Option<Mark>>,
    /// what we lose of the other end's payloads (per mille), what the other end loses of ours
    in_loss: AtomicU32,
    out_loss: AtomicU32,
    /// the repairs now (index into SHAPES), for the panel
    pub level: AtomicU32,
}

impl Adapt {
    /// The other end's report: it has sent `sent` payloads, and loses `loss` per mille of ours.
    ///
    /// A report overtakes payloads, and payloads overtake a report (the path has several ways, and its repairs are
    /// sent apart in time). So what is missing at one report counts as lost only when it is still missing at the
    /// next: a line that only swaps packets has no loss, and gets no repairs it does not need.
    fn on_stat(&self, sent: u32, loss: u32) {
        self.out_loss.store(loss.min(1000), Ordering::Relaxed);
        let recv = self.recv.load(Ordering::Relaxed);
        let fresh = Mark {
            sent,
            recv,
            missing: 0,
            of: 0,
            waited: 0,
        };
        let mut mark = self.mark.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = mark.as_mut() else {
            *mark = Some(fresh);
            return;
        };
        let ds = sent.wrapping_sub(m.sent);
        // the other end started again (a new relay): count from here
        if ds > 1 << 24 {
            *mark = Some(fresh);
            return;
        }
        if ds < ENOUGH {
            // keep counting from the same mark
            m.waited += 1;
            if m.waited > QUIET_REPORTS {
                let old = self.in_loss.load(Ordering::Relaxed);
                self.in_loss.store(old * 9 / 10, Ordering::Relaxed);
            }
            return;
        }
        let missing = m.missing + ds as i64 - recv.wrapping_sub(m.recv) as i64;
        let lost = m.missing.min(missing).max(0);
        if m.of > 0 {
            let now = (lost * 1000 / m.of as i64) as u32;
            let old = self.in_loss.load(Ordering::Relaxed);
            self.in_loss
                .store((old + now).div_ceil(2), Ordering::Relaxed);
        }
        *m = Mark {
            // a path that doubles packets gives more than it owes: no more of it is kept than reports can be late by
            missing: (missing - lost).max(-(ds as i64) / 4),
            of: ds,
            ..fresh
        };
    }
    /// (what we lose, what the other end loses), per mille
    pub fn losses(&self) -> (u32, u32) {
        (
            self.in_loss.load(Ordering::Relaxed),
            self.out_loss.load(Ordering::Relaxed),
        )
    }
}

/// Payloads that may wait for their time in one direction
const LATER_MAX: usize = 2048;

/// What a payload is to Game-FEC Pro
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Kind {
    /// the KCP stream
    Stream,
    /// a game datagram (lane)
    Game,
}
/// a group closes at the latest this long after its first packet (game traffic is latency-bound)
const FEC_DELAY: Duration = Duration::from_millis(4);
/// A group closed early (sparse traffic: a game sends one packet every 15-30 ms) has its repair shards spread
/// out this far apart, and a duplicated datagram's second copy goes this long after the first: sent right
/// behind the packet, one short outage of the link (tens of ms) took the packet and all its repairs at once.
/// The packet itself still goes at once; only a rebuilt one comes a little later.
const PARITY_GAP: Duration = Duration::from_millis(10);
const DUP_GAP: Duration = Duration::from_millis(20);
// ------------------------------------------------------------------ codec helpers

/// One payload, masked, over `sock`
async fn send_masked(sock: &UdpSocket, to: Option<SocketAddr>, mask: &Mask, payload: &[u8]) {
    let mut buf = Vec::with_capacity(1400);
    mask.seal(payload, &mut buf);
    send_one(sock, to, &buf).await;
}

/// One datagram out; a lost one (full buffer, ICMP report) is what UDP is, anything else is logged
async fn send_one(sock: &UdpSocket, to: Option<SocketAddr>, b: &[u8]) {
    let r = match to {
        Some(t) => sock.send_to(b, t).await,
        None => sock.send(b).await,
    };
    if let Err(e) = r {
        if !super::dgram::transient(&e) {
            eprintln!("game link: sending: {}", e);
        }
    }
}

/// Game-FEC Pro: a report or a plain payload is handled here; everything else goes on to `decode_in`
/// (None: handled)
fn pro_in<'a>(ad: Option<&Adapt>, payload: &'a [u8]) -> Option<Result<&'a [u8], ()>> {
    let Some(ad) = ad else { return Some(Err(())) };
    match payload.first().copied() {
        Some(STAT) if payload.len() >= 7 => {
            ad.on_stat(
                u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]),
                u16::from_be_bytes([payload[5], payload[6]]) as u32,
            );
            None
        }
        Some(PLAIN) if payload.len() > 1 => {
            ad.recv.fetch_add(1, Ordering::Relaxed);
            Some(Ok(&payload[1..]))
        }
        _ => {
            ad.recv.fetch_add(1, Ordering::Relaxed);
            Some(Err(()))
        }
    }
}

/// The datagrams one incoming payload yields: the Game-FEC Pro kinds first, then `decode_in`
pub(super) fn decode_any(
    dec: Option<&mut FecDecoder>,
    ad: Option<&Adapt>,
    payload: &[u8],
) -> Vec<Vec<u8>> {
    match pro_in(ad, payload) {
        None => vec![],
        Some(Ok(p)) => vec![p.to_vec()],
        Some(Err(())) => decode_in(dec, payload),
    }
}

/// The KCP datagram that can be seen in a payload without decoding it (`coded`: this link has FEC)
pub(super) fn kcp_of(coded: bool, payload: &[u8]) -> Option<&[u8]> {
    match payload.first().copied() {
        _ if !coded => Some(payload),
        Some(PLAIN) => payload.get(1..),
        Some(FEC_DATA) => data_of(payload),
        _ => None,
    }
}

/// The datagram of a data shard payload: `len (2, LE) | datagram` behind the 6-byte head
fn data_of(payload: &[u8]) -> Option<&[u8]> {
    let len = u16::from_le_bytes([*payload.get(6)?, *payload.get(7)?]) as usize;
    payload.get(8..8 + len).filter(|p| !p.is_empty())
}

/// The KCP datagrams a masked, maybe FEC-coded, incoming payload yields.
fn decode_in(dec: Option<&mut FecDecoder>, payload: &[u8]) -> Vec<Vec<u8>> {
    match dec {
        None => vec![payload.to_vec()],
        Some(d) => match payload.first().copied() {
            Some(FEC_DATA) if payload.len() > 8 => {
                let group = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                // KCP gets the datagram only, the decoder the whole shard
                let Some(pkt) = data_of(payload) else {
                    return vec![];
                };
                let mut out = vec![pkt.to_vec()];
                out.extend(d.data(group, payload[5], &payload[6..]));
                out
            }
            Some(FEC_PARITY) if payload.len() > 8 => {
                let group = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                d.parity(group, payload[5], payload[6], payload[7], &payload[8..])
            }
            // not ours (or FEC was toggled on one side only): drop
            _ => vec![],
        },
    }
}

/// A shard as a wire payload, with the data count of its group when it is a repair
type Job = (Option<u8>, Vec<u8>);

fn collect(jobs: &mut Vec<Job>) -> impl FnMut(Shard<'_>) + '_ {
    |s| jobs.push((parity_of(&s), shard_payload(&s)))
}

/// The FEC encoders of one direction. The game and the stream are coded apart: in a common group a game packet of
/// 100 bytes was padded to the stream's 1080, and so was each of its repairs. Their group numbers come from one
/// counter, because the other end has one decoder.
struct Coders {
    game: FecEncoder,
    /// None: the stream goes plain (Game-FEC Pro)
    stream: Option<FecEncoder>,
    next: u32,
}

impl Coders {
    fn each(&mut self) -> impl Iterator<Item = &mut FecEncoder> {
        [Some(&mut self.game), self.stream.as_mut()]
            .into_iter()
            .flatten()
    }
    fn deadline(&self) -> Option<Instant> {
        let stream = self.stream.as_ref().and_then(FecEncoder::deadline);
        [self.game.deadline(), stream].into_iter().flatten().min()
    }
}

/// The encoders plus the shard sender of one direction, with the payloads that wait for their time
/// (spread repair shards, second copies).
pub(super) struct Out {
    enc: Option<Coders>,
    data: usize,
    /// payloads waiting for their time, soonest first (3.85: at most `LATER_MAX`; it had no bound, and was searched
    /// whole for every deadline)
    later: BinaryHeap<Reverse<(Instant, u64, Vec<u8>)>>,
    /// order of payloads with the same time
    seq: u64,
    /// Game-FEC Pro: the link's accounting, the shape now, reports that wanted less, the next report
    pro: Option<Arc<Adapt>>,
    level: usize,
    calm: u8,
    next_stat: Instant,
}

impl Out {
    pub(super) fn with(g: GameOpts, ad: Option<Arc<Adapt>>) -> Out {
        let pro = g.pro.then(|| ad.unwrap_or_default());
        let (data, parity) = if g.pro {
            SHAPES[START]
        } else {
            (g.fec_data as usize, g.fec_parity as usize)
        };
        let enc = g.fec_on().then(|| Coders {
            game: if g.pro {
                FecEncoder::adaptive(data, parity, FEC_DELAY)
            } else {
                FecEncoder::new(data, parity, FEC_DELAY)
            },
            stream: (!g.pro).then(|| FecEncoder::new(data, parity, FEC_DELAY)),
            next: 0,
        });
        if let Some(a) = &pro {
            a.level.store(START as u32, Ordering::Relaxed);
        }
        Out {
            enc,
            data,
            later: BinaryHeap::new(),
            seq: 0,
            pro,
            level: START,
            calm: 0,
            next_stat: Instant::now() + STAT_EVERY,
        }
    }
    pub(super) fn deadline(&self) -> Option<Instant> {
        let a = self.enc.as_ref().and_then(Coders::deadline);
        let b = self.later.peek().map(|x| x.0 .0);
        let c = self.pro.as_ref().map(|_| self.next_stat);
        [a, b, c].into_iter().flatten().min()
    }
    /// One masked payload out (counted for Game-FEC Pro)
    async fn wire(&self, sock: &UdpSocket, to: Option<SocketAddr>, mask: &Mask, p: &[u8]) {
        if let Some(a) = &self.pro {
            a.sent.fetch_add(1, Ordering::Relaxed);
        }
        send_masked(sock, to, mask, p).await;
    }
    /// Game-FEC Pro: the report to the other end, and the shape from what it lost of ours
    async fn report(&mut self, sock: &UdpSocket, to: Option<SocketAddr>, mask: &Mask, dup: bool) {
        let Some(a) = self.pro.clone() else { return };
        let now = Instant::now();
        if now < self.next_stat {
            return;
        }
        self.next_stat = now + STAT_EVERY;
        let (inl, outl) = a.losses();
        let mut p = Vec::with_capacity(7);
        p.push(STAT);
        p.extend_from_slice(&a.sent.load(Ordering::Relaxed).to_be_bytes());
        p.extend_from_slice(&(inl.min(1000) as u16).to_be_bytes());
        send_masked(sock, to, mask, &p).await;
        let want = level_for(outl);
        if want >= self.level {
            return self.take(want, sock, to, mask, dup).await;
        }
        self.calm += 1;
        if self.calm >= CALM {
            self.take(self.level - 1, sock, to, mask, dup).await;
        }
    }
    /// Game-FEC Pro: from now on the repairs of `level`
    async fn take(
        &mut self,
        level: usize,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        dup: bool,
    ) {
        self.level = level;
        self.calm = 0;
        if let Some(a) = &self.pro {
            a.level.store(level as u32, Ordering::Relaxed);
        }
        let (d, pp) = SHAPES[level];
        if let Some(c) = self.enc.as_mut().filter(|c| c.game.shape() != (d, pp)) {
            self.data = d;
            let mut jobs = vec![];
            c.game.set_shape(d, pp, &mut collect(&mut jobs));
            self.shards(sock, to, mask, jobs, dup).await;
        }
    }
    /// A payload for later; past `LATER_MAX` waiting it is dropped (a repair or a second copy: the first copy went)
    fn wait(&mut self, at: Instant, p: Vec<u8>) {
        if self.later.len() >= LATER_MAX {
            return;
        }
        self.seq += 1;
        self.later.push(Reverse((at, self.seq, p)));
    }
    /// 3.85: what is due goes before anything new is taken (with a steady stream of new packets the timer branch of
    /// the loop never won, and repairs and copies waited without end)
    pub(super) async fn flush_if_due(
        &mut self,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        dup: bool,
    ) {
        if self.deadline().is_some_and(|d| d <= Instant::now()) {
            self.flush_due(sock, to, mask, dup).await;
        }
    }
    /// One payload now (its second copy later when `dup`)
    async fn send(
        &mut self,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        p: Vec<u8>,
        dup: bool,
        now: Instant,
    ) {
        self.wire(sock, to, mask, &p).await;
        if dup {
            self.wait(now + DUP_GAP, p);
        }
    }
    /// The shards of a group: data now; the repairs of a group closed early spread out in time
    async fn shards(
        &mut self,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        jobs: Vec<Job>,
        dup: bool,
    ) {
        // after the encoding (it takes a moment): the gaps count from when the shards really leave
        let now = Instant::now();
        let mut k = 0u32;
        for (sparse, p) in jobs {
            match sparse {
                Some(n) if (n as usize) < self.data => {
                    k += 1;
                    let at = now + PARITY_GAP * k;
                    self.wait(at, p.clone());
                    if dup {
                        self.wait(at + DUP_GAP, p);
                    }
                }
                _ => self.send(sock, to, mask, p, dup, now).await,
            }
        }
    }
    /// Turns one datagram into wire payloads and sends them: with Game-FEC Pro only the game is coded
    pub(super) async fn push_as(
        &mut self,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        pkt: &[u8],
        dup: bool,
        kind: Kind,
    ) {
        // what the other end loses is answered with its next packet, not with our next report
        let want = self.pro.as_ref().map_or(0, |a| level_for(a.losses().1));
        if want > self.level {
            self.take(want, sock, to, mask, dup).await;
        }
        let now = Instant::now();
        let Some(c) = &mut self.enc else {
            return self.send(sock, to, mask, pkt.to_vec(), dup, now).await;
        };
        let enc = match kind {
            Kind::Game => Some(&mut c.game),
            Kind::Stream => c.stream.as_mut(),
        };
        let Some(enc) = enc else {
            let mut p = Vec::with_capacity(1 + pkt.len());
            p.push(PLAIN);
            p.extend_from_slice(pkt);
            return self.wire(sock, to, mask, &p).await;
        };
        let mut jobs = vec![];
        enc.push(pkt, now, &mut c.next, &mut collect(&mut jobs));
        self.shards(sock, to, mask, jobs, dup).await;
    }
    /// Closes the due FEC groups and sends what waited for its time (called when the timer fires).
    pub(super) async fn flush_due(
        &mut self,
        sock: &UdpSocket,
        to: Option<SocketAddr>,
        mask: &Mask,
        dup: bool,
    ) {
        let now = Instant::now();
        if let Some(c) = &mut self.enc {
            let mut jobs = vec![];
            for enc in c.each() {
                enc.close_if_due(now, &mut collect(&mut jobs));
            }
            self.shards(sock, to, mask, jobs, dup).await;
        }
        let now = Instant::now();
        let mut due: Vec<Vec<u8>> = vec![];
        while self.later.peek().is_some_and(|x| x.0 .0 <= now) {
            if let Some(Reverse((_, _, p))) = self.later.pop() {
                due.push(p);
            }
        }
        for p in due {
            self.wire(sock, to, mask, &p).await;
        }
        self.report(sock, to, mask, dup).await;
    }
}

/// Some(data count of its group) for a repair shard
fn parity_of(s: &Shard<'_>) -> Option<u8> {
    match s {
        Shard::Parity { data_count, .. } => Some(*data_count),
        _ => None,
    }
}

fn shard_payload(s: &Shard<'_>) -> Vec<u8> {
    match s {
        Shard::Data {
            group,
            index,
            shard,
        } => {
            let mut v = Vec::with_capacity(6 + shard.len());
            v.push(FEC_DATA);
            v.extend_from_slice(&group.to_be_bytes());
            v.push(*index);
            v.extend_from_slice(shard);
            v
        }
        Shard::Parity {
            group,
            index,
            data_count,
            parity_count,
            shard,
        } => {
            let mut v = Vec::with_capacity(8 + shard.len());
            v.push(FEC_PARITY);
            v.extend_from_slice(&group.to_be_bytes());
            v.push(*index);
            v.push(*data_count);
            v.push(*parity_count);
            v.extend_from_slice(shard);
            v
        }
    }
}

/// Waits until `dl`, or forever without one (the FEC group timer in a `select!`)
pub(super) async fn sleep_until_opt(dl: Option<Instant>) {
    match dl {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(i: usize) -> Vec<u8> {
        (0..(30 + i * 53 % 1000))
            .map(|b| (b * 3 + i) as u8)
            .collect()
    }

    /// Encodes `packets` the way `Out::push` does and feeds the wire payloads (minus `lost`)
    /// through `decode_in`: KCP must get exactly the original datagrams.
    fn roundtrip(packets: &[Vec<u8>], lost: &[usize]) -> Vec<Vec<u8>> {
        let (mut enc, mut next) = (FecEncoder::new(8, 3, FEC_DELAY), 0);
        let mut wire: Vec<Vec<u8>> = vec![];
        for p in packets {
            enc.push(p, Instant::now(), &mut next, &mut |s: Shard<'_>| {
                wire.push(shard_payload(&s))
            });
        }
        let mut dec = FecDecoder::default();
        let mut got = vec![];
        for (i, w) in wire.iter().enumerate() {
            if !lost.contains(&i) {
                got.extend(decode_in(Some(&mut dec), w));
            }
        }
        got.sort();
        got
    }

    /// Runs the relay's timer for `span` and returns the first byte of every payload that arrives, with its time
    async fn listen(
        out: &mut Out,
        (tx, rx): (&UdpSocket, &UdpSocket),
        mask: &Mask,
        dup: bool,
        span: Duration,
    ) -> Vec<(u8, Duration)> {
        let to = rx.local_addr().unwrap();
        let (t0, mut got, mut b) = (Instant::now(), vec![], vec![0u8; 2048]);
        let end = tokio::time::sleep(span);
        tokio::pin!(end);
        loop {
            tokio::select! {
                biased;
                r = rx.recv(&mut b) => {
                    let (s, _) = mask.open(&mut b[..r.unwrap()]).unwrap();
                    got.push((b[s], t0.elapsed()));
                }
                _ = sleep_until_opt(out.deadline()) => out.flush_due(tx, Some(to), mask, dup).await,
                _ = &mut end => return got,
            }
        }
    }

    fn opts(data: u8, parity: u8, dup: bool) -> GameOpts {
        GameOpts {
            fec_data: data,
            fec_parity: parity,
            dup,
            pro: false,
        }
    }

    /// A lone game packet: the packet goes at once, its repair 10 ms after its group closed (an outage of a few ms no
    /// longer takes both), and no more than one of them; `dup` doubles each, 20 ms apart
    #[tokio::test(start_paused = true)]
    async fn the_repairs_of_a_lone_packet_are_spread_out() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = Some(rx.local_addr().unwrap());
        let mask = Mask::new("token-for-tests-0123456789");
        let ms = Duration::from_millis;
        for (dup, want) in [
            (false, vec![(FEC_DATA, 0), (FEC_PARITY, 14)]),
            (
                true,
                vec![
                    (FEC_DATA, 0),
                    (FEC_PARITY, 14),
                    (FEC_DATA, 20),
                    (FEC_PARITY, 34),
                ],
            ),
        ] {
            let mut out = Out::with(opts(8, 3, dup), None);
            out.push_as(&tx, to, &mask, &packet(1), dup, Kind::Game)
                .await;
            let got = listen(&mut out, (&tx, &rx), &mask, dup, ms(200)).await;
            assert_eq!(got.len(), want.len(), "{got:?}");
            for ((kind, at), (want, near)) in got.iter().zip(want) {
                // (the timer counts whole milliseconds)
                assert!(
                    *kind == want && *at >= ms(near) && *at <= ms(near + 3),
                    "{got:?}"
                );
            }
        }
    }

    /// 4.3: a small game packet between the stream's big ones is a group of its own: its repair is as small as it is,
    /// and the stream's groups fill as if it was not there
    #[tokio::test(start_paused = true)]
    async fn the_game_and_the_stream_are_coded_apart() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = Some(rx.local_addr().unwrap());
        let mask = Mask::new("token-for-tests-0123456789");
        let mut out = Out::with(opts(4, 2, false), None);
        let (small, big) = (vec![7u8; 60], vec![9u8; 1000]);
        for i in 0..4 {
            out.push_as(&tx, to, &mask, &big, false, Kind::Stream).await;
            if i == 1 {
                out.push_as(&tx, to, &mask, &small, false, Kind::Game).await;
            }
        }
        let mut b = vec![0u8; 2048];
        let mut shards = vec![];
        for _ in 0..7 {
            let n = rx.recv(&mut b).await.unwrap();
            let (s, e) = mask.open(&mut b[..n]).unwrap();
            shards.push(b[s..e].to_vec());
        }
        let group = |p: &[u8]| u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
        assert_eq!(
            shards.iter().map(|p| (p[0], group(p))).collect::<Vec<_>>(),
            [
                (FEC_DATA, 0),
                (FEC_DATA, 0),
                (FEC_DATA, 1),
                (FEC_DATA, 0),
                (FEC_DATA, 0),
                (FEC_PARITY, 0),
                (FEC_PARITY, 0)
            ]
        );
        tokio::time::advance(FEC_DELAY).await;
        out.flush_due(&tx, to, &mask, false).await;
        tokio::time::advance(PARITY_GAP).await;
        out.flush_due(&tx, to, &mask, false).await;
        let n = rx.recv(&mut b).await.unwrap();
        let (s, e) = mask.open(&mut b[..n]).unwrap();
        let repair = &b[s..e];
        assert_eq!((repair[0], group(repair)), (FEC_PARITY, 1));
        assert_eq!(repair.len(), 8 + 2 + small.len());
        // and it brings the lost packet back
        let mut dec = FecDecoder::default();
        for p in shards.iter().filter(|p| group(p) == 0) {
            decode_in(Some(&mut dec), p);
        }
        assert_eq!(decode_in(Some(&mut dec), repair), vec![small]);
    }

    #[test]
    fn fec_data_shards_reach_kcp_without_the_length() {
        let packets: Vec<_> = (0..8).map(packet).collect();
        let mut want = packets.clone();
        want.sort();
        assert_eq!(roundtrip(&packets, &[]), want, "all data shards received");
        assert_eq!(
            roundtrip(&packets, &[3]),
            want,
            "data shard 3 rebuilt from parity"
        );
    }

    #[test]
    fn bad_data_shard_length_is_dropped() {
        let mut dec = FecDecoder::default();
        // claims 200 bytes, carries 3
        let bad = [FEC_DATA, 0, 0, 0, 0, 0, 200, 0, 1, 2, 3];
        assert!(decode_in(Some(&mut dec), &bad).is_empty());
    }
    #[test]
    fn the_repairs_follow_the_loss() {
        assert_eq!(SHAPES[level_for(0)], (10, 0));
        assert_eq!(SHAPES[level_for(9)], (10, 0));
        assert_eq!(SHAPES[level_for(10)], (10, 1));
        assert_eq!(SHAPES[level_for(70)], (8, 1));
        assert_eq!(SHAPES[level_for(149)], (5, 1));
        assert_eq!(SHAPES[level_for(200)], (4, 2));
        assert_eq!(SHAPES[level_for(1000)], (4, 4));
        // never more repairs than data
        assert!(SHAPES.iter().all(|(d, p)| p <= d));
        assert!(GameOpts::parse("auto", true).pro && !GameOpts::parse("auto", true).dup);
        assert!(!GameOpts::parse("8:3", false).pro);
    }

    /// Reports as the other end sends them: payloads sent since the last one, payloads that came until this one
    fn reports(a: &Adapt, sent: &mut u32, steps: &[(u32, u32)]) -> Vec<u32> {
        steps
            .iter()
            .map(|(s, r)| {
                *sent = sent.wrapping_add(*s);
                a.recv.fetch_add(*r, Ordering::Relaxed);
                a.on_stat(*sent, 0);
                a.losses().0
            })
            .collect()
    }

    #[test]
    fn loss_is_counted_from_the_reports() {
        let a = Adapt::default();
        let mut sent = u32::MAX - 150;
        // 10 of 100 missing: lost once they are still missing at the next report (smoothed: half of it at a time)
        assert_eq!(
            reports(&a, &mut sent, &[(0, 0), (100, 90), (100, 90), (100, 90)]),
            [0, 0, 50, 75],
            "also when the count wraps"
        );
        assert_eq!(
            reports(&a, &mut sent, &[(100, 100), (100, 100), (100, 100)]),
            [88, 44, 22],
            "the last loss is seen a report later, then the line is clean"
        );
        a.on_stat(sent, 25);
        assert_eq!(a.losses().1, 25);
        // the other end started again: count from there
        sent = 3;
        assert_eq!(
            reports(&a, &mut sent, &[(0, 0), (40, 40), (40, 40)]),
            [22, 22, 11]
        );
    }

    /// 4.3: a line that swaps packets around the reports loses nothing (each early report was counted as loss, and
    /// what came after it was thrown away)
    #[test]
    fn swapped_packets_are_no_loss() {
        let a = Adapt::default();
        let mut sent = 0;
        // every report 10 payloads early, then reports that overtake more, that are overtaken, both by turns
        let steps = [
            (100, 90),
            (100, 100),
            (100, 100),
            (100, 90),
            (100, 110),
            (100, 85),
            (100, 115),
            (100, 120),
            (100, 80),
            (100, 120),
            (100, 80),
            (100, 100),
        ];
        assert!(reports(&a, &mut sent, &steps).iter().all(|l| *l == 0));
        // real loss on the same line is still seen
        let lossy = [
            (100, 70),
            (100, 90),
            (100, 80),
            (100, 80),
            (100, 80),
            (100, 80),
        ];
        let seen = reports(&a, &mut sent, &lossy);
        assert!(seen.last().is_some_and(|l| *l >= 150), "{seen:?}");
    }

    /// 4.3: on a line gone quiet the old loss fades (it stayed for good, and so did its repairs)
    #[test]
    fn a_quiet_line_forgets_its_loss() {
        let a = Adapt::default();
        let mut sent = 0;
        reports(
            &a,
            &mut sent,
            &[(0, 0), (100, 60), (100, 60), (100, 60), (100, 60)],
        );
        let bad = a.losses().0;
        assert!(bad >= 300, "{bad}");
        // a slow game: enough every other report, so it keeps what it knows
        let slow = reports(&a, &mut sent, &[(10, 6), (10, 6), (10, 6), (10, 6)]);
        assert!(slow.iter().all(|l| *l >= 300), "{slow:?}");
        // nothing but a ping now and then, for 10 s
        let quiet = reports(&a, &mut sent, &[(0, 0); 50]);
        assert!(quiet.windows(2).all(|w| w[1] <= w[0]));
        assert!(quiet.last().is_some_and(|l| *l < 10), "{quiet:?}");
    }

    /// 3.85: a big report gap counts in u64 (it overflowed u32), and what waits is bounded and goes in time order
    #[tokio::test(start_paused = true)]
    async fn big_reports_count_right_and_waiting_payloads_are_bounded() {
        let a = Adapt::default();
        // the other end sent 2^23 more, none came: 100 % (5 000 000 * 1000 overflowed u32)
        assert_eq!(
            reports(&a, &mut 0, &[(0, 0), (1 << 23, 0), (100, 100)]),
            [0, 0, 500],
            "half of 100 % (smoothed)"
        );

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        let mask = Mask::new("t");
        let mut out = Out::with(GameOpts::default(), None);
        let now = Instant::now();
        for i in 0..(LATER_MAX + 100) {
            out.wait(
                now + Duration::from_millis(300 + 999 - (i % 1000) as u64),
                vec![i as u8; 20],
            );
        }
        assert_eq!(out.later.len(), LATER_MAX);
        assert_eq!(
            out.deadline(),
            Some(now + Duration::from_millis(300)),
            "the soonest one decides"
        );
        // nothing is due yet: nothing goes; once due, only the due ones go
        out.flush_if_due(&tx, Some(to), &mask, false).await;
        assert_eq!(out.later.len(), LATER_MAX);
        tokio::time::advance(Duration::from_millis(350)).await;
        let at = Instant::now();
        out.flush_if_due(&tx, Some(to), &mask, false).await;
        let left = out.later.len();
        assert!(left < LATER_MAX && left > LATER_MAX - 400, "{left}");
        assert!(
            out.deadline().is_some_and(|d| d > at),
            "only what was due went"
        );
        let mut b = [0u8; 128];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), rx.recv(&mut b))
                .await
                .is_ok(),
            "the due ones were sent"
        );
        assert!(
            super::super::dgram::transient(&std::io::Error::from_raw_os_error(105))
                && !super::super::dgram::transient(&std::io::Error::from_raw_os_error(9))
        );
    }

    /// How long a line that goes bad (every tenth payload of ours lost, from right after one of our reports) has no
    /// repairs. Both ends as they are, 10 ms at a time; the other end's reports go `behind` ours
    async fn unprotected(behind: Duration) -> Duration {
        let step = Duration::from_millis(10);
        let socks = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let addrs = [0, 1].map(|i: usize| socks[i].local_addr().unwrap());
        let mask = Mask::new("token-for-tests-0123456789");
        let ads = [Arc::new(Adapt::default()), Arc::new(Adapt::default())];
        let mut ends =
            [0, 1].map(|i: usize| Out::with(GameOpts::parse("auto", false), Some(ads[i].clone())));
        ends[1].next_stat += behind;
        let mut b = vec![0u8; 2048];
        let mut sent = 0u32;
        let mut bad: Option<Instant> = None;
        for _ in 0..2000 {
            tokio::time::advance(step).await;
            for i in 0..3 {
                ends[0]
                    .push_as(
                        &socks[0],
                        Some(addrs[1]),
                        &mask,
                        &packet(i),
                        false,
                        Kind::Game,
                    )
                    .await;
            }
            for i in [0, 1] {
                ends[i]
                    .flush_if_due(&socks[i], Some(addrs[1 - i]), &mask, false)
                    .await;
                while let Ok(n) = socks[1 - i].try_recv(&mut b) {
                    sent += (i == 0) as u32;
                    if i == 0 && bad.is_some() && sent.is_multiple_of(10) {
                        continue;
                    }
                    let (s, e) = mask.open(&mut b[..n]).unwrap();
                    decode_any(None, Some(&ads[1 - i]), &b[s..e]);
                }
            }
            match bad {
                Some(since) if ends[0].level > 0 => return since.elapsed(),
                // clean for so long that there are no repairs, and our report just left
                None if ends[0].level == 0
                    && ends[0].next_stat > Instant::now() + STAT_EVERY - step =>
                {
                    bad = Some(Instant::now());
                }
                _ => {}
            }
        }
        panic!("no repairs");
    }

    /// 4.3: a line that goes bad has its repairs within a second (it took two, and until then a game lost what the
    /// line lost), however the reports of the two ends fall
    #[tokio::test(start_paused = true)]
    async fn a_line_gone_bad_gets_its_repairs_within_a_second() {
        for behind in [0, 50, 100, 190] {
            let took = unprotected(Duration::from_millis(behind)).await;
            assert!(took <= Duration::from_secs(1), "{behind}: {took:?}");
        }
    }

    /// Game-FEC Pro on the wire: the stream goes plain, the game is coded; a clean line sends no
    /// repairs, a bad one sends some but never more than the data (a lone game packet: one repair)
    #[tokio::test(start_paused = true)]
    async fn pro_codes_only_the_game_and_follows_the_line() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        let mask = Mask::new("token-for-tests-0123456789");
        let ad = Arc::new(Adapt::default());
        let mut out = Out::with(GameOpts::parse("auto", false), Some(ad.clone()));
        let mut b = vec![0u8; 2048];
        let got = |b: &mut Vec<u8>, n: usize| -> Vec<u8> {
            let (s, e) = mask.open(&mut b[..n]).unwrap();
            b[s..e].to_vec()
        };
        out.push_as(&tx, Some(to), &mask, b"stream-bytes", false, Kind::Stream)
            .await;
        let n = rx.recv(&mut b).await.unwrap();
        assert_eq!(got(&mut b, n), [&[PLAIN][..], b"stream-bytes"].concat());
        // the other end says it loses 40 %: the very next packet has the breaker's shape
        ad.on_stat(0, 400);
        // a lone game packet: the data shard, and after the group closes one repair only (capped)
        out.push_as(&tx, Some(to), &mask, &packet(3), false, Kind::Game)
            .await;
        assert_eq!(out.enc.as_ref().unwrap().game.shape(), (4, 4));
        let n = rx.recv(&mut b).await.unwrap();
        assert_eq!(got(&mut b, n)[0], FEC_DATA);
        let kinds = listen(
            &mut out,
            (&tx, &rx),
            &mask,
            false,
            Duration::from_millis(400),
        )
        .await;
        assert_eq!(
            kinds.iter().filter(|k| k.0 == FEC_PARITY).count(),
            1,
            "{:?}",
            kinds
        );
        // a clean line for a while: the repairs go down step by step, to none
        for _ in 0..(CALM as usize * SHAPES.len()) {
            ad.on_stat(0, 0);
            out.next_stat = Instant::now();
            out.flush_due(&tx, Some(to), &mask, false).await;
        }
        assert_eq!(out.enc.as_ref().unwrap().game.shape(), (10, 0));
        listen(
            &mut out,
            (&tx, &rx),
            &mask,
            false,
            Duration::from_millis(100),
        )
        .await;
        out.push_as(&tx, Some(to), &mask, &packet(4), false, Kind::Game)
            .await;
        let kinds = listen(
            &mut out,
            (&tx, &rx),
            &mask,
            false,
            Duration::from_millis(300),
        )
        .await;
        assert!(
            kinds.iter().any(|k| k.0 == FEC_DATA) && !kinds.iter().any(|k| k.0 == FEC_PARITY),
            "{:?}",
            kinds
        );
        // and the receiving side reads all three kinds
        let mut dec = FecDecoder::default();
        let r = Adapt::default();
        assert_eq!(
            decode_any(Some(&mut dec), Some(&r), &[&[PLAIN][..], b"x"].concat()),
            vec![b"x".to_vec()]
        );
        assert!(decode_any(Some(&mut dec), Some(&r), &[STAT, 0, 0, 0, 9, 0, 7]).is_empty());
        assert_eq!(r.losses().1, 7);
    }
}
