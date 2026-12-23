//! UDP obfuscation for KCP, so nothing on the wire looks like KCP.
//!
//! KCP's own 24-byte header is sent in the clear, which lets deep packet inspection recognise
//! "this is KCP" even though the payload is encrypted. To hide it, every UDP datagram is wrapped
//! with the same mask the `hq` transport uses (see `salamander.rs`):
//!
//!   [ 8-byte random salt ][ mask( pad length | random pad | kcp datagram ) ][ 8-byte HMAC ]
//!
//! The key comes from the tunnel token, so only the two ends can unwrap it; everyone else sees a
//! short random-looking UDP datagram with a varying length, and a datagram whose HMAC does not match
//! (forged, changed or cut) is dropped without any answer. We do this with a relay: KCP talks to a private loopback socket,
//! and this relay carries the bytes to the real peer, wrapping on the way out and unwrapping on
//! the way in. KCP and quinn stay unchanged.
//!
//! Both relays stop their tasks when they are dropped (a link that ends must not leave sockets and
//! tasks behind); the server keeps its clients in `peers.rs`.

use super::link::{held, Gone, Held, Res};
use super::peers::{Client, Peers, Pipe, Relay};
use super::salamander::Mask;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// Where a relay's private sockets listen
pub(super) const LOOPBACK: &str = "127.0.0.1:0";

/// A UDP socket of a relay, with deep buffers
pub(super) async fn deep_socket(
    addr: impl tokio::net::ToSocketAddrs + Copy,
) -> std::io::Result<UdpSocket> {
    let s = crate::sys::bind_port(|| UdpSocket::bind(addr)).await?;
    crate::sys::deep_buffers(&s);
    Ok(s)
}

/// Client side: binds a private loopback socket for KCP to dial, and relays to `remote` with
/// obfuscation. `local` is the loopback address KCP should connect to. The relay lives until this
/// guard is dropped.
pub struct ClientObfs {
    pub local: SocketAddr,
    /// the datagram lane of this link (`dgram.rs`)
    pub port: Arc<super::dgram::Port>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ClientObfs {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub async fn client(remote: SocketAddr, token: &str) -> Res<ClientObfs> {
    let mask = Arc::new(Mask::new(token));
    // socket that talks (obfuscated) to the real peer
    let bind: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let outer = Arc::new(deep_socket(bind).await?);
    outer.connect(remote).await?;
    // socket that KCP will talk to, in the clear, on loopback
    let inner = Arc::new(deep_socket(LOOPBACK).await?);
    let local = inner.local_addr()?;
    // KCP's loopback source address, learned from its first packet; shared with the inbound task
    let kcp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (port, lane) = super::dgram::Port::pair(super::dgram::MAX_WIRE);
    let super::dgram::RelayEnd {
        out: mut lane_out,
        inbox: lane_in,
    } = lane;
    // KCP and the datagram lane -> mask -> peer
    let (inner1, outer1, ka1, mask1) =
        (inner.clone(), outer.clone(), kcp_addr.clone(), mask.clone());
    let out_task = tokio::spawn(async move {
        let mut a = vec![0u8; 65535];
        let mut w: Vec<u8> = Vec::with_capacity(2048);
        loop {
            tokio::select! {
                r = inner1.recv_from(&mut a) => {
                    let Ok((n, from)) = r else { break };
                    *ka1.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                    w.clear();
                    mask1.seal(&a[..n], &mut w);
                }
                Some(d) = lane_out.recv() => {
                    w.clear();
                    mask1.seal(&d, &mut w);
                }
            }
            if let Err(e) = outer1.send(&w).await {
                if !super::dgram::transient(&e) {
                    eprintln!("kcp obfs: sending to the server: {}", e);
                    break;
                }
            }
        }
    });
    // peer -> unmask -> KCP
    let in_task = tokio::spawn(async move {
        let mut b = vec![0u8; 65535];
        loop {
            let n = match outer.recv(&mut b).await {
                Ok(n) => n,
                // an ICMP "port unreachable" from a server that is not up yet, a full buffer: keep waiting
                Err(e) if super::dgram::transient(&e) => continue,
                Err(e) => {
                    eprintln!("kcp obfs: receiving from the server: {}", e);
                    break;
                }
            };
            let dst = *kcp_addr.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(dst) = dst {
                if let Some((s, e)) = mask.open(&mut b[..n]) {
                    super::dgram::deliver(
                        "kcp obfs",
                        b[s..e].to_vec(),
                        &lane_in,
                        &inner,
                        Some(dst),
                    )
                    .await;
                }
            }
        }
    });
    Ok(ClientObfs {
        local,
        port,
        tasks: vec![out_task, in_task],
    })
}

/// KCP and the datagram lane -> mask -> client, for one client. The first answer KCP gives proves the peer.
async fn pump(mut pipe: Pipe, public: Arc<Held<UdpSocket>>, mask: Arc<Mask>, to: SocketAddr) {
    let mut b = vec![0u8; 65535];
    let mut w: Vec<u8> = Vec::with_capacity(2048);
    loop {
        tokio::select! {
            r = pipe.sock.recv(&mut b) => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) if super::dgram::transient(&e) => continue,
                    Err(e) => {
                        eprintln!("kcp obfs: local KCP socket: {}", e);
                        break;
                    }
                };
                pipe.proven.store(true, Ordering::Relaxed);
                w.clear();
                mask.seal(&b[..n], &mut w);
            }
            Some(d) = pipe.lane_out.recv() => {
                w.clear();
                mask.seal(&d, &mut w);
            }
        }
        if let Err(e) = public.send_to(&w, to).await {
            if !super::dgram::transient(&e) {
                eprintln!("kcp obfs: sending to a client: {}", e);
                break;
            }
        }
    }
}

/// Server side: owns the public UDP socket, unwraps incoming datagrams and forwards them (in the
/// clear) to the local KCP listener, and wraps KCP's replies back out to the right client. One relay
/// serves every client on the port.
pub async fn server(port: u16, token: &str, kcp_local: SocketAddr) -> Res<(Relay<()>, Gone)> {
    let mask = Arc::new(Mask::new(token));
    let (public, gone) = held(deep_socket(("0.0.0.0", port)).await?);
    let public = Arc::new(public);
    let peers: Arc<Peers<()>> = Peers::new("kcp obfs", kcp_local);
    let reaper = tokio::spawn(peers.clone().reap_forever());
    let peers1 = peers.clone();
    let main_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = match public.recv_from(&mut buf).await {
                Ok(x) => x,
                Err(e) => {
                    if !super::dgram::transient(&e) {
                        eprintln!("kcp obfs: public socket: {}", e);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            // not ours (a scanner, a probe, noise): no peer, no socket, no answer
            let Some((s, e)) = mask.open(&mut buf[..n]) else {
                continue;
            };
            let start = |pipe| (pump(pipe, public.clone(), mask.clone(), from), ());
            let Some(Client { sock, lane_in, .. }) =
                peers1.client(from, Some(&buf[s..e]), start).await
            else {
                continue;
            };
            super::dgram::deliver("kcp obfs", buf[s..e].to_vec(), &lane_in, &sock, None).await;
        }
    });
    let relay = Relay {
        tasks: vec![main_task, reaper],
        peers,
    };
    Ok((relay, gone))
}
