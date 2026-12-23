//! KCP as the UDP transports (`kcp`, `game`, `faketcp`) use it: one place for its settings and its sockets.
//!
//! KCP itself always runs on a private loopback socket; the transport's relay owns the public one, masks what goes
//! out and unmasks what comes in, so nothing with a KCP header is ever on the wire.
//!
//! Both sockets are deep ones (`obfs::deep_socket`): the kernel's 208 KB are a few hundred packets, and at a full
//! window some of them were lost between the relay and KCP, on the same machine.

use super::link::{BoxIo, Inbox, Raw, Res};
use super::peers::Relay;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_kcp::{KcpConfig, KcpListener, KcpNoDelayConfig, KcpStream};

/// Segments one link may have on the way (and keeps for the other end). It was 1024: 1.1 MB per link that nothing held
/// back, so a line slower than that was filled with seconds of queue, and every packet on it, also a game's, waited
/// there. Measured for one link on a 60 ms line: 512 carry 66 Mbit/s without loss and 28 Mbit/s at 3 % loss, 256 half
/// of that. KCP's own congestion control (`nc: false`) is no way out: it takes every lost or late packet for a full
/// line, falls to one segment and stayed under 1 Mbit/s on the same line.
const WINDOW: u16 = 512;

/// KCP's settings for datagrams of at most `mtu` bytes
pub fn config(mtu: usize) -> KcpConfig {
    KcpConfig {
        mtu,
        stream: true,
        nodelay: KcpNoDelayConfig {
            nodelay: true,
            interval: 10,
            // sent again after three later ones were acknowledged: a path that swaps neighbours (ECMP) made two of
            // them often enough, and each time a packet that was not lost went twice
            resend: 3,
            nc: true,
        },
        wnd_size: (WINDOW, WINDOW),
        session_expire: Duration::from_secs(45),
        // a write and an acknowledgement leave at once, not at the next 10 ms tick
        flush_write: true,
        flush_acks_input: true,
        ..Default::default()
    }
}

/// The KCP side of a listener and the address its relay forwards to
pub async fn listen(mtu: usize) -> Res<(KcpListener, SocketAddr)> {
    let l = KcpListener::from_socket(
        config(mtu),
        super::obfs::deep_socket(super::obfs::LOOPBACK).await?,
    )
    .await?;
    let addr = l.local_addr()?;
    Ok((l, addr))
}

/// Hands the streams of a listener to the engine, each with the datagram lane of its client. The relay (and what
/// else has to live as long, `keep`) goes with this task.
pub fn accept_loop<X: Clone + Send + 'static, K: Send + 'static>(
    what: &'static str,
    mut inner: KcpListener,
    relay: Relay<X>,
    keep: K,
    out: Inbox,
    sem: Arc<Semaphore>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _keep = keep;
        loop {
            let (stream, from) = match inner.accept().await {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("{}: the KCP listener ended: {}", what, e);
                    break;
                }
            };
            // half-open and concurrent sessions are bounded like the QUIC listener's: the permit is held for
            // the life of the stream, so a flood of handshakes cannot exhaust the server
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let io: BoxIo = Box::new(super::quic::KcpHeld {
                stream,
                _permit: permit,
            });
            let raw = match relay.peers.take_port(&from) {
                Some(p) => Raw::Dg(io, p),
                None => Raw::Stream(io),
            };
            if out.send((raw, what.to_string())).await.is_err() {
                break;
            }
        }
    })
}

/// A KCP stream to the relay at `relay`
pub async fn dial(mtu: usize, relay: SocketAddr) -> Res<KcpStream> {
    Ok(KcpStream::connect_with_socket(
        &config(mtu),
        super::obfs::deep_socket(super::obfs::LOOPBACK).await?,
        relay,
    )
    .await?)
}

/// What the head of a KCP datagram says: the number of its session (`conv`), and whether this is the first data of
/// it (a push with sequence number 0). None: not a KCP datagram
pub fn head(p: &[u8]) -> Option<(u32, bool)> {
    const HEAD: usize = 24;
    const PUSH: u8 = 81;
    const LAST_CMD: u8 = 84;
    if p.len() < HEAD || !(PUSH..=LAST_CMD).contains(&p[4]) {
        return None;
    }
    let u32_at = |i: usize| u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
    Some((u32_at(0), p[4] == PUSH && u32_at(12) == 0))
}
