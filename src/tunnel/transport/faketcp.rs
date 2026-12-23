//! `faketcp`: UDP traffic inside fake TCP packets (the udp2raw idea), for networks that throttle,
//! cut or suspect UDP — on the wire there is only a normal-looking TCP session on one port.
//!
//! Both ends craft IP/TCP headers by hand over raw sockets (root / CAP_NET_RAW needed, which the
//! tunnel agents have). A fake three-way handshake (SYN, SYN-ACK, ACK) opens a "connection", then
//! every payload travels as a PSH-ACK segment with plausible sequence numbers. The payload itself
//! is masked with the same Salamander-style mask as `hq`/`kcp` (`salamander.rs`), so a DPI box
//! sees a TCP flow carrying random-looking bytes with no fixed pattern.
//!
//! The kernel knows nothing about these packets and would answer them with RST: like udp2raw we drop our own
//! outgoing RSTs for the fake port, and keep the connection tracking of our own machine out of it (`ft_rules.rs`).
//! The packets themselves and the raw sockets are in `ft_wire.rs`. KCP then runs over this channel through a private
//! loopback socket, exactly like the `kcp` transport runs over the UDP obfuscation relay.
//!
//! IPv4 only.

use super::ft_rules::Guard;
use super::ft_wire::{
    build_packet, build_with, dropped, no_options, parse_packet, raw_pair, Raw, FLAG_ACK, FLAG_FIN,
    FLAG_PSH, FLAG_RST, FLAG_SYN, SYN_OPTIONS,
};
use super::link::{Bag, Inbox, Res};
use super::obfs::{deep_socket, LOOPBACK};
use super::peers::{Client, Peers, Pipe, Relay};
use super::salamander::Mask;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// largest payload in one fake segment (stays under a 1500-byte path MTU with headers)
const MAX_SEG: usize = 1300;
/// bytes that may come before an end that sends nothing itself acknowledges them: half the window of an end from before
/// 4.1, which has no window scale
const ACK_EVERY: i32 = 32 * 1024;
/// how often a link knocks before it gives up
const SYNS: usize = 4;
/// A link of this machine only came up once connection tracking followed it: the next ones start that way
static NEEDS_TRACKING: AtomicBool = AtomicBool::new(false);

// ------------------------------------------------------------------ client

/// Client side of a fake-TCP channel: a private loopback UDP socket for KCP, carried to the
/// server in fake TCP segments.
pub struct FtClient {
    pub local: SocketAddr,
    /// the datagram lane of this link (`dgram.rs`)
    pub port: Arc<super::dgram::Port>,
    tasks: Vec<JoinHandle<()>>,
    _rules: Guard,
    /// a real TCP socket bound to our fake port: no other program gets the port while the link lives
    _hold: tokio::net::TcpSocket,
}

impl Drop for FtClient {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The sequence numbers of one end of a fake connection. Atomics: the sending task moves `seq` and the receiving task
/// `ack` (3.85: the sender copied the whole state and wrote it back after its send, undoing an `ack` the receiver had
/// moved meanwhile)
pub struct Numbers {
    /// our next sequence number
    seq: AtomicU32,
    /// the other end's next sequence number (what we acknowledge)
    ack: AtomicU32,
    /// what our last segment acknowledged
    told: AtomicU32,
}

impl Numbers {
    fn new(seq: u32, ack: u32) -> Numbers {
        Numbers {
            seq: AtomicU32::new(seq),
            ack: AtomicU32::new(ack),
            told: AtomicU32::new(ack),
        }
    }

    /// the numbers of the next segment of `len` bytes: (seq, ack); `seq` moves past it
    fn next(&self, len: usize) -> (u32, u32) {
        let ack = self.ack.load(Ordering::Relaxed);
        self.told.store(ack, Ordering::Relaxed);
        (self.seq.fetch_add(len as u32, Ordering::Relaxed), ack)
    }

    /// A segment of the other end that ends before `end` came. The acknowledgement only moves forward (4.3: a segment
    /// that was overtaken moved it back, and a firewall on the way that follows the numbers takes such an end for a
    /// forged one). True when so much came since our last segment that it needs an answer of its own.
    fn came(&self, end: u32) -> bool {
        let ahead = |of: u32| end.wrapping_sub(of) as i32;
        let moved = self
            .ack
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                (ahead(now) > 0).then_some(end)
            });
        moved.is_ok() && ahead(self.told.load(Ordering::Relaxed)) >= ACK_EVERY
    }
}

/// An acknowledgement without data. The other end's traffic may all be one way (the datagram lane of a download), and
/// a firewall on the way lets no more bytes pass unanswered than the window says.
async fn acknowledge(raw: &Raw, me: SocketAddrV4, to: SocketAddrV4, nums: &Numbers) {
    let (seq, ack) = nums.next(0);
    if let Err(e) = raw
        .send(to, &build_packet(me, to, seq, ack, FLAG_ACK, &[]))
        .await
    {
        eprintln!("faketcp: sending an acknowledgement: {}", e);
    }
}

/// A SYN-ACK answers our SYN only when it acknowledges our first sequence number
fn answers_syn(flags: u8, ack: u32, iss: u32) -> bool {
    flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK) && ack == iss.wrapping_add(1)
}

/// Whether a segment from `src` to `dst` belongs to our link: from the server, to our fake port.
/// The raw socket sees every TCP packet of the machine, also those of the tunnel's other links.
fn for_link(src: SocketAddrV4, dst: SocketAddrV4, server: SocketAddrV4, my_port: u16) -> bool {
    src == server && dst.port() == my_port
}

/// Connects to the `faketcp` server at `remote` (host:port) and returns the loopback address KCP
/// should dial. The fake handshake is retried a few times.
pub async fn client(remote: SocketAddr, token: &str) -> Res<FtClient> {
    let SocketAddr::V4(server) = remote else {
        return Err("faketcp needs an IPv4 address for the other side".into());
    };
    let mask = Arc::new(Mask::new(token));
    let my_ip = {
        // which local address would reach the server: ask the routing table via a UDP socket
        let probe = UdpSocket::bind("0.0.0.0:0").await?;
        probe.connect(server).await?;
        match probe.local_addr()? {
            SocketAddr::V4(a) => *a.ip(),
            _ => return Err("the route to the server is not IPv4".into()),
        }
    };
    // our fake source port, fixed for the life of this link: a free one the kernel picks, held by a real
    // (never connected) socket so no other program takes it meanwhile (a random number could be in use)
    let hold = tokio::net::TcpSocket::new_v4()?;
    hold.bind(SocketAddr::V4(SocketAddrV4::new(my_ip, 0)))?;
    let my_port = hold.local_addr()?.port();
    let raw = Arc::new(raw_pair(my_port).map_err(|e| {
        format!(
            "raw sockets failed (faketcp needs root or CAP_NET_RAW): {}",
            e
        )
    })?);
    let me = SocketAddrV4::new(my_ip, my_port);
    crate::sys::loose_windows();
    // the rules go in before the SYN: otherwise our kernel answers the SYN-ACK with a RST
    let track = NEEDS_TRACKING.load(Ordering::Relaxed);
    let mut rules = Guard::add(my_port, Some(server), track).await?;
    // fake three-way handshake
    let iss = rand::random::<u32>();
    let mut conn: Option<Numbers> = None;
    for attempt in 0..SYNS {
        if attempt == SYNS / 2 && rules.untracked() {
            // no answer: a firewall of this machine that is not iptables (firewalld) may let in only what it tracks
            rules.track().await?;
        }
        let syn = build_packet(me, server, iss, 0, FLAG_SYN, &[]);
        raw.send(server, &syn).await?;
        let t0 = Instant::now();
        let mut buf = vec![0u8; 65535];
        while t0.elapsed() < Duration::from_secs(4) {
            let n = match tokio::time::timeout(Duration::from_millis(500), raw.recv(&mut buf)).await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    if !dropped(&e) {
                        return Err(format!("faketcp: raw socket: {}", e).into());
                    }
                    continue;
                }
                Err(_) => continue,
            };
            let Some((src, dst, seq, ack, flags, _pl)) = parse_packet(&buf[..n]) else {
                continue;
            };
            // a RST is not the answer either: the server's kernel sends one when its rule is missing
            if !for_link(src, dst, server, my_port) || flags & FLAG_RST != 0 {
                continue;
            }
            // 3.85: only a SYN-ACK of our SYN (one that acknowledges our first number) opens the link
            if answers_syn(flags, ack, iss) {
                let c = Numbers::new(iss.wrapping_add(1), seq.wrapping_add(1));
                let (sq, ak) = c.next(0);
                let ackp = build_packet(me, server, sq, ak, FLAG_ACK, &[]);
                raw.send(server, &ackp).await?;
                conn = Some(c);
                if !track && attempt >= SYNS / 2 && !rules.untracked() {
                    NEEDS_TRACKING.store(true, Ordering::Relaxed);
                }
                break;
            }
        }
        if conn.is_some() {
            break;
        }
    }
    let Some(conn) = conn else {
        return Err(
            "faketcp handshake failed (is the port open, and does the server run faketcp?)".into(),
        );
    };

    let inner = Arc::new(deep_socket(LOOPBACK).await?);
    let local = inner.local_addr()?;
    let kcp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let state = Arc::new(conn);

    // KCP -> mask -> fake TCP segment
    let (inner1, raw1, mask1, ka1, st1) = (
        inner.clone(),
        raw.clone(),
        mask.clone(),
        kcp_addr.clone(),
        state.clone(),
    );
    let (port, lane) = super::dgram::Port::pair(super::dgram::MAX_WIRE);
    let super::dgram::RelayEnd {
        out: mut lane_out,
        inbox: lane_in,
    } = lane;
    let out_task = tokio::spawn(async move {
        let mut a = vec![0u8; 65535];
        let mut w: Vec<u8> = Vec::with_capacity(2048);
        loop {
            // KCP, or a datagram-lane payload (always under MAX_SEG: one segment)
            let n = tokio::select! {
                r = inner1.recv_from(&mut a) => {
                    let (n, from) = match r {
                        Ok(x) => x,
                        Err(e) if super::dgram::transient(&e) => continue,
                        Err(e) => {
                            eprintln!("faketcp: local KCP socket: {}", e);
                            break;
                        }
                    };
                    *ka1.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                    n
                }
                Some(d) = lane_out.recv() => {
                    a[..d.len()].copy_from_slice(&d);
                    d.len()
                }
            };
            let mut off = 0;
            while off < n {
                let take = (n - off).min(MAX_SEG);
                w.clear();
                mask1.seal(&a[off..off + take], &mut w);
                let (sq, ak) = st1.next(w.len());
                let pkt = build_packet(me, server, sq, ak, FLAG_PSH | FLAG_ACK, &w);
                if let Err(e) = raw1.send(server, &pkt).await {
                    eprintln!("faketcp: sending to the server: {}", e);
                    return;
                }
                off += take;
            }
        }
    });
    // fake TCP segment -> unmask -> KCP
    let in_task = tokio::spawn(async move {
        let mut b = vec![0u8; 65535];
        loop {
            let n = match raw.recv(&mut b).await {
                Ok(n) => n,
                Err(e) => {
                    if !dropped(&e) {
                        eprintln!("faketcp: raw socket: {}", e);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
            let Some((src, dst, seq, _ack, flags, pl)) = parse_packet(&b[..n]) else {
                continue;
            };
            if !for_link(src, dst, server, my_port) || pl.is_empty() {
                continue;
            }
            if flags & (FLAG_RST | FLAG_FIN) != 0 {
                continue;
            }
            let mut p = pl.to_vec();
            let Some((s, e)) = mask.open(&mut p) else {
                continue;
            };
            // acknowledge only segments that really are ours
            if state.came(seq.wrapping_add(pl.len() as u32)) {
                acknowledge(&raw, me, server, &state).await;
            }
            let dst = *kcp_addr.lock().unwrap_or_else(|e| e.into_inner());
            let pkt = p[s..e].to_vec();
            if super::dgram::looks_like(&pkt) || dst.is_some() {
                super::dgram::deliver("faketcp", pkt, &lane_in, &inner, dst).await;
            }
        }
    });
    Ok(FtClient {
        local,
        port,
        tasks: vec![out_task, in_task],
        _rules: rules,
        _hold: hold,
    })
}

// ------------------------------------------------------------------ server

/// Client-bound pump: KCP -> mask -> fake TCP segment, for one client (`ways`: from our address to its).
async fn ft_pump(
    mut pipe: Pipe,
    raw: Arc<Raw>,
    mask: Arc<Mask>,
    (srv, cli): (SocketAddrV4, SocketAddrV4),
    nums: Arc<Numbers>,
) {
    let mut b = vec![0u8; 65535];
    let mut w: Vec<u8> = Vec::with_capacity(2048);
    loop {
        // KCP, or a datagram-lane payload (always under MAX_SEG: one segment)
        let n = tokio::select! {
            r = pipe.sock.recv(&mut b) => match r {
                Ok(n) => {
                    pipe.proven.store(true, Ordering::Relaxed);
                    n
                }
                Err(e) if super::dgram::transient(&e) => continue,
                Err(e) => {
                    eprintln!("faketcp: local KCP socket: {}", e);
                    break;
                }
            },
            Some(d) = pipe.lane_out.recv() => {
                b[..d.len()].copy_from_slice(&d);
                d.len()
            }
        };
        let mut off = 0;
        while off < n {
            let take = (n - off).min(MAX_SEG);
            w.clear();
            mask.seal(&b[off..off + take], &mut w);
            let (sq, ak) = nums.next(w.len());
            let pkt = build_packet(srv, cli, sq, ak, FLAG_PSH | FLAG_ACK, &w);
            if let Err(e) = raw.send(cli, &pkt).await {
                eprintln!("faketcp: sending to a client: {}", e);
                return;
            }
            off += take;
        }
    }
}

/// The SYN-ACK from `srv` answering a SYN from `cli` with sequence number `seq`; `iss` is our
/// first sequence number. Nothing is kept: the client's first data segment brings `iss + 1` back
/// in its ack field. `bare`: the SYN had no options (a client before 4.1): the answer has none either, as a real
/// stack never answers with one it was not offered, and the firewall of that client threw the segments away.
fn syn_ack(srv: SocketAddrV4, cli: SocketAddrV4, seq: u32, iss: u32, bare: bool) -> Vec<u8> {
    let options: &[u8] = if bare { &[] } else { &SYN_OPTIONS };
    build_with(
        srv,
        cli,
        iss,
        seq.wrapping_add(1),
        FLAG_SYN | FLAG_ACK,
        options,
        &[],
    )
}

/// Listens for fake-TCP clients on TCP port `port` and relays them to the KCP listener at
/// `kcp_local`. The rules live as long as the returned guard.
pub async fn server(
    port: u16,
    token: &str,
    kcp_local: SocketAddr,
) -> Res<(Relay<Arc<Numbers>>, Guard)> {
    let raw = Arc::new(raw_pair(port).map_err(|e| {
        format!(
            "raw sockets failed (faketcp needs root or CAP_NET_RAW): {}",
            e
        )
    })?);
    let mask = Arc::new(Mask::new(token));
    crate::sys::loose_windows();
    let rules = Guard::add(port, None, false).await?;
    let peers: Arc<Peers<Arc<Numbers>>> = Peers::new("faketcp", kcp_local);
    let reaper = tokio::spawn(peers.clone().reap_forever());
    let peers1 = peers.clone();
    let main = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = match raw.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if !dropped(&e) {
                        eprintln!("faketcp: raw socket: {}", e);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
            let Some((src, dst, seq, ack, flags, pl)) = parse_packet(&buf[..n]) else {
                continue;
            };
            if dst.port() != port {
                continue;
            }
            // a new fake connection: answer it without keeping anything, so spoofed SYNs cost
            // nothing; the client is entered with its first segment that unmasks
            if flags & FLAG_SYN != 0 && flags & FLAG_ACK == 0 {
                let answer = syn_ack(dst, src, seq, rand::random(), no_options(&buf[..n]));
                if let Err(e) = raw.send(src, &answer).await {
                    eprintln!("faketcp: answering a SYN: {}", e);
                }
                continue;
            }
            // like udp2raw, RST and FIN are ignored: anyone can forge them, and the client's kernel
            // may send RSTs too. A client that is gone is forgotten by the idle timeout.
            if flags & (FLAG_RST | FLAG_FIN) != 0 || pl.is_empty() {
                continue;
            }
            let mut plv = pl.to_vec();
            let Some((s, e)) = mask.open(&mut plv) else {
                continue;
            };
            let end = seq.wrapping_add(pl.len() as u32);
            let start = |pipe| {
                // our sequence numbers go on from what the client acknowledges (our iss + 1)
                let nums = Arc::new(Numbers::new(ack, end));
                let run = ft_pump(pipe, raw.clone(), mask.clone(), (dst, src), nums.clone());
                (run, nums)
            };
            let from = SocketAddr::V4(src);
            let Some(Client {
                sock,
                lane_in,
                more: nums,
            }) = peers1.client(from, Some(&plv[s..e]), start).await
            else {
                continue;
            };
            if nums.came(end) {
                acknowledge(&raw, dst, src, &nums).await;
            }
            super::dgram::deliver("faketcp", plv[s..e].to_vec(), &lane_in, &sock, None).await;
        }
    });
    // a firewall switched on after the tunnel started
    let windows = tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            crate::sys::loose_windows();
        }
    });
    let relay = Relay {
        tasks: vec![main, reaper, windows],
        peers,
    };
    Ok((relay, rules))
}

// ------------------------------------------------------------------ engine glue

/// the fake TCP headers (40 bytes) plus the mask head and padding must fit the wire budget
const KCP_MTU: usize = 1150;

/// Starts a `faketcp` listener: KCP on a private loopback socket, the fake-TCP channel on the
/// public TCP port.
pub async fn serve_faketcp(
    port: u16,
    token: &str,
    out: Inbox,
    sem: Arc<tokio::sync::Semaphore>,
) -> Res<Bag> {
    let (inner, local) = super::kcp::listen(KCP_MTU).await?;
    let (relay, rules) = server(port, token, local).await?;
    Ok(Bag {
        tasks: vec![super::kcp::accept_loop(
            "faketcp", inner, relay, rules, out, sem,
        )],
        endpoints: vec![],
        // (packets are read raw: no socket holds the port)
        ports: vec![],
    })
}

/// Dials a `faketcp` server through the fake-TCP channel (with its datagram lane).
pub async fn dial_faketcp(remote: &str, token: &str) -> Res<super::link::Raw> {
    // fake TCP is IPv4 only: the first IPv4 address of the name, looked up in at most 5 s
    let addr: SocketAddr =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(remote))
            .await
            .map_err(|_| "looking up the tunnel address timed out")??
            .find(|a| a.is_ipv4())
            .ok_or("the tunnel address has no IPv4 address (faketcp needs one)")?;
    let relay = client(addr, token).await?;
    let stream = super::kcp::dial(KCP_MTU, relay.local).await?;
    let port = relay.port.clone();
    Ok(super::link::Raw::Dg(
        Box::new(FtIo {
            stream,
            _relay: relay,
        }),
        port,
    ))
}

/// A KCP stream that also owns its fake-TCP relay.
pub struct FtIo {
    stream: tokio_kcp::KcpStream,
    _relay: FtClient,
}

impl tokio::io::AsyncRead for FtIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.stream), cx, buf)
    }
}
impl tokio::io::AsyncWrite for FtIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.stream), cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.stream), cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.stream), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::ft_wire::tcp_checksum;
    use super::*;

    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn syn_ack_is_built_from_the_syn_alone() {
        let (srv, cli) = (addr("10.0.0.2:443"), addr("10.0.0.1:20001"));
        let pkt = syn_ack(srv, cli, u32::MAX, 1000, false);
        let (src, dst, seq, ack, flags, pl) = parse_packet(&pkt).unwrap();
        assert_eq!((src, dst), (srv, cli));
        assert_eq!(seq, 1000);
        // the client's sequence number + 1, wrapping
        assert_eq!(ack, 0);
        assert_eq!(flags, FLAG_SYN | FLAG_ACK);
        assert!(pl.is_empty());
    }

    /// 4.1: a server not updated yet sends a SYN without options: offered none, the answer carries none (with them its
    /// downloads fell from 65 to 1 Mbit/s until it was updated)
    #[test]
    fn a_syn_without_options_is_answered_without_them() {
        let (srv, cli) = (addr("10.0.0.2:443"), addr("10.0.0.1:20001"));
        let new = build_packet(cli, srv, 5, 0, FLAG_SYN, &[]);
        let old = build_with(cli, srv, 5, 0, FLAG_SYN, &[], &[]);
        assert!(!no_options(&new) && no_options(&old));
        let answer = |syn: &[u8]| syn_ack(srv, cli, 5, 9, no_options(syn));
        assert!(answer(&new)[40..] == SYN_OPTIONS && answer(&old).len() == 40);
        for p in [answer(&new), answer(&old)] {
            let (_, _, seq, ack, flags, pl) = parse_packet(&p).unwrap();
            assert_eq!((seq, ack, flags), (9, 6, FLAG_SYN | FLAG_ACK));
            assert!(pl.is_empty() && tcp_checksum(*srv.ip(), *cli.ip(), &p[20..]) == 0);
        }
    }

    #[test]
    fn link_filter_wants_server_and_our_port() {
        let (srv, me) = (addr("10.0.0.2:443"), 20001);
        assert!(for_link(srv, addr("10.0.0.1:20001"), srv, me));
        // another link of the same tunnel: same server, other port
        assert!(!for_link(srv, addr("10.0.0.1:20002"), srv, me));
        assert!(!for_link(
            addr("10.0.0.3:443"),
            addr("10.0.0.1:20001"),
            srv,
            me
        ));
        assert!(!for_link(
            addr("10.0.0.2:444"),
            addr("10.0.0.1:20001"),
            srv,
            me
        ));
    }

    /// 3.85: only a SYN-ACK that acknowledges our SYN opens the link (a forged one with any number did)
    #[test]
    fn only_the_answer_to_our_syn_counts() {
        let iss = u32::MAX;
        assert!(answers_syn(FLAG_SYN | FLAG_ACK, 0, iss));
        assert!(!answers_syn(FLAG_SYN | FLAG_ACK, 1, iss));
        assert!(!answers_syn(FLAG_SYN, 0, iss));
        assert!(!answers_syn(FLAG_ACK, 0, iss));
    }

    /// 3.85: the sender and the receiver move their own numbers: no acknowledgement is undone by a send, and
    /// every byte sent moves the sequence number once
    #[test]
    fn sending_never_undoes_an_acknowledgement() {
        let c = Arc::new(Numbers::new(0, 0));
        let rx = {
            let c = c.clone();
            std::thread::spawn(move || {
                for i in 1..=100_000u32 {
                    c.came(i);
                }
            })
        };
        let tx: Vec<_> = (0..4)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        c.next(7);
                    }
                })
            })
            .collect();
        for t in tx {
            t.join().expect("sender");
        }
        rx.join().expect("receiver");
        assert_eq!(c.next(0), (4 * 10_000 * 7, 100_000), "the last one stays");
    }

    /// 4.3: a segment that was overtaken does not move the acknowledgement back, also where the numbers wrap
    #[test]
    fn the_acknowledgement_never_goes_back() {
        let c = Numbers::new(1, u32::MAX - 1000);
        let ends = [500u32, 1000, 1500, 2000].map(|n| (u32::MAX - 1000).wrapping_add(n));
        let mut seen = vec![];
        for i in [0, 2, 1, 3, 0, 2] {
            c.came(ends[i]);
            seen.push(c.next(0).1);
        }
        assert_eq!(seen, [ends[0], ends[2], ends[2], ends[3], ends[3], ends[3]]);
    }

    /// 4.3: an end that only receives answers every 32 KB; one that sends has said it with its own segments
    #[test]
    fn one_way_traffic_is_acknowledged() {
        let segments = |sends: bool| {
            let c = Numbers::new(1, 0);
            let mut own = 0;
            for i in 1..=1000u32 {
                if sends && i % 10 == 0 {
                    c.next(100);
                }
                if c.came(i * 1200) {
                    assert_eq!(c.next(0).1, i * 1200);
                    own += 1;
                }
            }
            own
        };
        // 28 segments of 1200 bytes are the first to pass 32 KB
        assert_eq!(segments(false), 1000 / 28);
        assert_eq!(segments(true), 0);
    }
}
