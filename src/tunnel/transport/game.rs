//! `game`: the gaming transport — KCP at its fastest setting over the masked UDP relay of
//! `obfs.rs`, with Reed-Solomon FEC (`fec.rs`) and optional packet duplication, so a lost packet
//! is rebuilt on the spot (or arrives twice) instead of waiting for a resend round trip.
//!
//! ```text
//!  user UDP/game traffic -> mux over a Kanki link -> KCP (fastest, stream mode)
//!  KCP datagram -> [ FEC data shard + parity shards ] -> [ duplicate? ] -> mask -> wire
//! ```
//!
//! Wire payloads (inside the mask, so none of this is visible):
//! * FEC off: the raw KCP datagram, like the `kcp` transport.
//! * FEC on:  `0xF3 | group (4, BE) | index (1) | shard` for a data shard and
//!   `0xF4 | group (4, BE) | index (1) | data count (1) | parity count (1) | shard`
//!   for a parity shard, where `shard` is `len (2, LE) | KCP datagram`.
//!
//! Both ends get the same settings from the panel, so there is no negotiation. Duplication
//! sends every masked datagram twice (two different masks, so the copies do not look alike).
//!
//! **Game-FEC Pro** (FEC `auto`, both agents 3.57.0 or newer): the repairs follow the line. Every
//! half second each end tells the other how many payloads it sent and how many of the other's it
//! lost (`0xF5 | sent (4, BE) | loss per mille (2, BE)`), and each end shapes its own FEC groups from
//! what the other lost: none on a clean line (under 1 %), 10:1 to 5:1 up to 15 %, more past it, never
//! more repair bytes than data bytes (a 30 %+ outage cannot make it flood). Only the game is coded:
//! the KCP stream (TCP of the users, control) goes as plain payloads, `0xF6 | payload`. Duplication is off.

use super::fec::FecDecoder;
use super::game_code::{decode_any, kcp_of, sleep_until_opt, Adapt, Kind, Out, SHAPES, START};
use super::link::{held, Bag, BoxIo, Gone, Held, Inbox, Res};
use super::obfs::{deep_socket, LOOPBACK};
use super::peers::{Client, Peers, Pipe, Relay};
use super::salamander::Mask;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// How the `game` transport protects packets. `fec_data`/`fec_parity` 0 = FEC off.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(default)]
pub struct GameOpts {
    /// FEC group: data shards (1-64) and parity shards (1-32)
    pub fec_data: u8,
    pub fec_parity: u8,
    /// send every datagram twice (costs bandwidth, survives burst loss)
    pub dup: bool,
    /// Game-FEC Pro: FEC that follows the line, only the game coded (FEC "auto")
    pub pro: bool,
}

impl GameOpts {
    pub fn fec_on(&self) -> bool {
        self.pro || (self.fec_data >= 1 && self.fec_parity >= 1)
    }
    /// "8:3" style spec string -> options ("" keeps the defaults of the transport)
    pub fn parse(fec: &str, dup: bool) -> GameOpts {
        let mut g = GameOpts {
            fec_data: 8,
            fec_parity: 3,
            dup,
            pro: false,
        };
        let f = fec.trim();
        if f.is_empty() {
            return g;
        }
        if f == "auto" {
            let (d, p) = SHAPES[START];
            return GameOpts {
                fec_data: d as u8,
                fec_parity: p as u8,
                dup: false,
                pro: true,
            };
        }
        if f == "off" || f == "0" {
            g.fec_data = 0;
            g.fec_parity = 0;
            return g;
        }
        if let Some((a, b)) = f.split_once(':') {
            g.fec_data = a.trim().parse().unwrap_or(8);
            g.fec_parity = b.trim().parse().unwrap_or(3);
        } else if let Ok(a) = f.parse() {
            g.fec_data = a;
        }
        g.fec_data = g.fec_data.min(64);
        g.fec_parity = g.fec_parity.min(32);
        g
    }
}

// ------------------------------------------------------------------ client relay

/// Client side: binds a private loopback socket for KCP to dial and relays to `remote` with the
/// mask, FEC and duplication. The relay lives until this guard is dropped.
pub struct ClientGame {
    pub local: SocketAddr,
    /// the datagram lane of this link (`dgram.rs`)
    pub port: Arc<super::dgram::Port>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ClientGame {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub async fn client(remote: SocketAddr, token: &str, g: GameOpts) -> Res<ClientGame> {
    let mask = Arc::new(Mask::new(token));
    let bind: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let outer = Arc::new(deep_socket(bind).await?);
    outer.connect(remote).await?;
    let inner = Arc::new(deep_socket(LOOPBACK).await?);
    let local = inner.local_addr()?;
    let kcp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (port, lane) = super::dgram::Port::pair(super::dgram::MAX_WIRE);
    let super::dgram::RelayEnd {
        out: mut lane_out,
        inbox: lane_in,
    } = lane;
    let ad: Option<Arc<Adapt>> = g.pro.then(|| Arc::new(Adapt::default()));

    // KCP and the datagram lane -> FEC/dup -> mask -> peer. Whoever has a packet gets a turn (4.3: the lane went
    // first, and as long as it had packets KCP sent nothing: no acknowledgement, no ping, and the link was given up)
    let (inner1, outer1, ka1, mask1, ad1) = (
        inner.clone(),
        outer.clone(),
        kcp_addr.clone(),
        mask.clone(),
        ad.clone(),
    );
    let out_task = tokio::spawn(async move {
        let mut out = Out::with(g, ad1);
        let mut a = vec![0u8; 65535];
        loop {
            out.flush_if_due(&outer1, None, &mask1, g.dup).await;
            let dl = out.deadline();
            tokio::select! {
                Some(w) = lane_out.recv() => out.push_as(&outer1, None, &mask1, &w, g.dup, Kind::Game).await,
                r = inner1.recv_from(&mut a) => match r {
                    Ok((n, from)) => {
                        *ka1.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                        out.push_as(&outer1, None, &mask1, &a[..n], g.dup, Kind::Stream).await;
                    }
                    Err(e) if super::dgram::transient(&e) => continue,
                    Err(e) => {
                        eprintln!("game link: local KCP socket: {}", e);
                        break;
                    }
                },
                _ = sleep_until_opt(dl) => out.flush_due(&outer1, None, &mask1, g.dup).await,
            }
        }
    });
    // peer -> unmask -> FEC decode -> KCP
    let in_task = tokio::spawn(async move {
        let mut dec = if g.fec_on() {
            Some(FecDecoder::default())
        } else {
            None
        };
        let mut b = vec![0u8; 65535];
        loop {
            let n = match outer.recv(&mut b).await {
                Ok(n) => n,
                Err(e) if super::dgram::transient(&e) => continue,
                Err(e) => {
                    eprintln!("game link: {}", e);
                    break;
                }
            };
            let dst = *kcp_addr.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dst) = dst else { continue };
            let Some((s, e)) = mask.open(&mut b[..n]) else {
                continue;
            };
            let payload = b[s..e].to_vec();
            for pkt in decode_any(dec.as_mut(), ad.as_deref(), &payload) {
                super::dgram::deliver("game link", pkt, &lane_in, &inner, Some(dst)).await;
            }
        }
    });
    Ok(ClientGame {
        local,
        port,
        tasks: vec![out_task, in_task],
    })
}

// ------------------------------------------------------------------ server relay

/// What the relay keeps for each client: its FEC decoder, and its loss accounting (Game-FEC Pro)
#[derive(Clone)]
pub struct Coding {
    dec: Arc<Mutex<FecDecoder>>,
    ad: Option<Arc<Adapt>>,
}

/// KCP and the datagram lane -> FEC/dup -> mask -> client, for one client. Whoever has a packet gets a turn.
async fn pump(
    mut pipe: Pipe,
    public: Arc<Held<UdpSocket>>,
    mask: Arc<Mask>,
    to: SocketAddr,
    g: GameOpts,
    ad: Option<Arc<Adapt>>,
) {
    let mut out = Out::with(g, ad);
    let mut b = vec![0u8; 65535];
    loop {
        out.flush_if_due(&public, Some(to), &mask, g.dup).await;
        let dl = out.deadline();
        tokio::select! {
            Some(w) = pipe.lane_out.recv() => out.push_as(&public, Some(to), &mask, &w, g.dup, Kind::Game).await,
            r = pipe.sock.recv(&mut b) => match r {
                Ok(n) => {
                    pipe.proven.store(true, Ordering::Relaxed);
                    out.push_as(&public, Some(to), &mask, &b[..n], g.dup, Kind::Stream).await;
                }
                Err(e) if super::dgram::transient(&e) => continue,
                Err(e) => {
                    eprintln!("game link: local KCP socket: {}", e);
                    break;
                }
            },
            _ = sleep_until_opt(dl) => out.flush_due(&public, Some(to), &mask, g.dup).await,
        }
    }
}

/// Server side: owns the public UDP socket, unwraps incoming datagrams and forwards them (in the
/// clear) to the local KCP listener, and wraps KCP's replies back out. One relay serves every
/// client on the port.
pub async fn server(
    port: u16,
    token: &str,
    kcp_local: SocketAddr,
    g: GameOpts,
) -> Res<(Relay<Coding>, Gone)> {
    let mask = Arc::new(Mask::new(token));
    let (public, gone) = held(deep_socket(format!("0.0.0.0:{}", port)).await?);
    let public = Arc::new(public);
    let peers: Arc<Peers<Coding>> = Peers::new("game link", kcp_local);
    let reaper = tokio::spawn(peers.clone().reap_forever());
    let peers1 = peers.clone();
    let main_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = match public.recv_from(&mut buf).await {
                Ok(x) => x,
                Err(e) => {
                    if !super::dgram::transient(&e) {
                        eprintln!("game link: public socket: {}", e);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            // not ours (a scanner, a probe, noise): no peer, no socket, no answer
            let Some((s, e)) = mask.open(&mut buf[..n]) else {
                continue;
            };
            let payload = &buf[s..e];
            let start = |pipe| {
                let ad: Option<Arc<Adapt>> = g.pro.then(|| Arc::new(Adapt::default()));
                let run = pump(pipe, public.clone(), mask.clone(), from, g, ad.clone());
                let dec = Arc::new(Mutex::new(FecDecoder::default()));
                (run, Coding { dec, ad })
            };
            let kcp = kcp_of(g.fec_on(), payload);
            let Some(Client {
                sock,
                lane_in,
                more,
            }) = peers1.client(from, kcp, start).await
            else {
                continue;
            };
            let packets = {
                // FEC state lives per client; without FEC payloads pass through
                let mut d = more.dec.lock().unwrap_or_else(|e| e.into_inner());
                decode_any(g.fec_on().then_some(&mut *d), more.ad.as_deref(), payload)
            };
            for pkt in packets {
                super::dgram::deliver("game link", pkt, &lane_in, &sock, None).await;
            }
        }
    });
    let relay = Relay {
        tasks: vec![main_task, reaper],
        peers,
    };
    Ok((relay, gone))
}

// ------------------------------------------------------------------ engine glue

/// 1080 leaves room for the FEC shard header (8) and the mask head and padding within the
/// 1232-byte wire budget of salamander.rs
const KCP_MTU: usize = 1080;

/// Starts a `game` listener: KCP on a private loopback socket, the FEC/mask relay on the public
/// UDP port.
pub async fn serve_game(
    port: u16,
    token: &str,
    g: GameOpts,
    out: Inbox,
    sem: Arc<tokio::sync::Semaphore>,
) -> Res<Bag> {
    let (inner, local) = super::kcp::listen(KCP_MTU).await?;
    let (relay, gone) = server(port, token, local, g).await?;
    Ok(Bag {
        tasks: vec![super::kcp::accept_loop("game", inner, relay, (), out, sem)],
        endpoints: vec![],
        ports: vec![gone],
    })
}

/// Dials a `game` server through the FEC/mask relay; the stream and its datagram lane.
pub async fn dial_game(
    remote: &str,
    token: &str,
    g: GameOpts,
) -> Res<(BoxIo, Arc<super::dgram::Port>)> {
    let addr = super::quic::resolve(remote).await?;
    let relay = client(addr, token, g).await?;
    let port = relay.port.clone();
    let stream = super::kcp::dial(KCP_MTU, relay.local).await?;
    Ok((
        Box::new(GameIo {
            stream,
            _relay: relay,
        }),
        port,
    ))
}

/// A KCP stream that also owns its game relay.
pub struct GameIo {
    stream: tokio_kcp::KcpStream,
    _relay: ClientGame,
}

impl tokio::io::AsyncRead for GameIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.stream), cx, buf)
    }
}
impl tokio::io::AsyncWrite for GameIo {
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
    use super::super::dgram::{Keys, Lane, Sent};
    use super::*;

    /// 4.3: KCP gets its turn while the datagram lane is never empty (it got none: its acknowledgements and pings waited
    /// until the lane had a gap, and a busy link was given up as dead)
    #[tokio::test]
    async fn a_busy_lane_does_not_starve_kcp() {
        let far = deep_socket(LOOPBACK).await.expect("bind");
        let mask = Mask::new("token-for-tests-0123456789");
        let link = client(
            far.local_addr().expect("addr"),
            "token-for-tests-0123456789",
            GameOpts::default(),
        )
        .await
        .expect("relay");
        let keys = Keys {
            tx: [1; 32],
            rx: [2; 32],
        };
        let lane = Lane::new(link.port.clone(), &keys);
        lane.agree(0);
        let flood = tokio::spawn(async move {
            loop {
                // full again after every turn of the relay
                while matches!(lane.send(&[1u8; 100]), Sent::Queued) {}
                tokio::task::yield_now().await;
            }
        });
        let mut b = vec![0u8; 2048];
        let kcp = UdpSocket::bind(LOOPBACK).await.expect("bind");
        for _ in 0..500 {
            far.recv(&mut b).await.expect("the lane's packets");
        }
        kcp.send_to(b"kcp", link.local).await.expect("send");
        // half of the turns are KCP's: a few packets of the lane may still go first
        let mut before = 0;
        loop {
            let n = far.recv(&mut b).await.expect("recv");
            let Some((s, e)) = mask.open(&mut b[..n]) else {
                panic!("not masked")
            };
            if &b[s..e] == b"kcp" {
                break;
            }
            before += 1;
            assert!(before < 20_000, "KCP waits for the lane");
        }
        flood.abort();
    }
}
