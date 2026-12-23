//! Kanki Tunnel: the link between two servers.
//!
//! A link is one connection (tcp, websocket or websocket over TLS) that carries encrypted records.
//! Handshake: both sides send an X25519 public key and 16 random bytes; the keys are derived with
//! HKDF-SHA256 from the shared secret, salted with the tunnel token, so a side without the right
//! token cannot read or write a single record (mutual authentication + forward secrecy).
//! Records are ChaCha20-Poly1305 with a counter nonce; on a byte stream the length is sealed too,
//! so nothing on the wire has fixed bytes.

use chacha20poly1305::aead::{Aead, AeadInPlace};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

pub type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// largest plaintext record (a mux frame)
pub const MAX_RECORD: usize = 65535 - 16;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

// ------------------------------------------------------------------ crypto

pub struct Cipher {
    aead: ChaCha20Poly1305,
    n: u64,
    /// padded records (`hq`, `h2`): every record carries its real length and a random
    /// amount of filler, so the size on the wire does not tell what the record is
    pad: bool,
}

/// How much filler a record of `len` bytes gets at most: small control records (window updates,
/// pings, acks) get the most, big data records almost none (it would only cost speed).
fn record_pad(len: usize) -> usize {
    let max = if len < 128 {
        192
    } else if len < 512 {
        128
    } else if len < 1400 {
        64
    } else {
        16
    };
    (rand::thread_rng().next_u32() as usize) % (max + 1)
}

impl Cipher {
    fn new(k: &[u8], pad: bool) -> Self {
        Cipher {
            aead: ChaCha20Poly1305::new(Key::from_slice(k)),
            n: 0,
            pad,
        }
    }
    /// How long the body of a record of `len` bytes is: with its real length and filler when padding is on
    fn body_len(&self, len: usize) -> usize {
        if !self.pad {
            return len;
        }
        let room = 65535usize.saturating_sub(2 + len);
        2 + len + record_pad(len).min(room)
    }
    /// Appends the record `pt` to `out`, its body of `body` bytes (from `body_len`), sealed where it lies
    fn seal_record(&mut self, pt: &[u8], body: usize, out: &mut Vec<u8>) -> Res<()> {
        let from = out.len();
        if self.pad {
            out.extend_from_slice(&(pt.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(pt);
        out.resize(from + body, 0);
        self.seal_tail(out, from)
    }
    /// what was opened -> the plain record
    fn unpack(&self, v: Vec<u8>) -> Res<Vec<u8>> {
        if !self.pad {
            return Ok(v);
        }
        if v.len() < 2 {
            return Err("short record".into());
        }
        let n = u16::from_be_bytes([v[0], v[1]]) as usize;
        if 2 + n > v.len() {
            return Err("bad padded record".into());
        }
        Ok(v[2..2 + n].to_vec())
    }
    fn nonce(&mut self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[..8].copy_from_slice(&self.n.to_le_bytes());
        self.n = self.n.wrapping_add(1);
        b
    }
    /// Seals `out[from..]` in place and appends the tag
    fn seal_tail(&mut self, out: &mut Vec<u8>, from: usize) -> Res<()> {
        let n = self.nonce();
        let tag = self
            .aead
            .encrypt_in_place_detached(Nonce::from_slice(&n), b"", &mut out[from..])
            .map_err(|_| "a record could not be sealed")?;
        out.extend_from_slice(&tag);
        Ok(())
    }
    fn open(&mut self, ct: &[u8]) -> Res<Vec<u8>> {
        let n = self.nonce();
        self.aead
            .decrypt(Nonce::from_slice(&n), ct)
            .map_err(|_| "bad record (wrong token or damaged data)".into())
    }
}

fn derive(token: &str, shared: &[u8], hello_c: &[u8], hello_s: &[u8]) -> Res<([u8; 32], [u8; 32])> {
    let salt = Sha256::digest(format!("kanki-tunnel|{}", token).as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt[..]), shared);
    let mut info = b"kanki-tunnel-v1".to_vec();
    info.extend_from_slice(hello_c);
    info.extend_from_slice(hello_s);
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm).map_err(|_| "hkdf")?;
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[..32]);
    s2c.copy_from_slice(&okm[32..]);
    Ok((c2s, s2c))
}

// ------------------------------------------------------------------ raw connection (before the handshake)

#[allow(clippy::large_enum_variant)] // one short-lived value per connection: boxing it buys nothing
pub enum Raw {
    Stream(BoxIo),
    Ws(WebSocketStream<BoxIo>),
    /// a `game` stream with its datagram lane (`dgram.rs`)
    Dg(BoxIo, Arc<super::dgram::Port>),
}

impl Raw {
    /// The datagram lane that came with this connection, if any
    pub fn port(&self) -> Option<Arc<super::dgram::Port>> {
        match self {
            Raw::Dg(_, p) => Some(p.clone()),
            _ => None,
        }
    }
    async fn send_raw(&mut self, b: &[u8]) -> Res<()> {
        match self {
            Raw::Stream(s) | Raw::Dg(s, _) => {
                s.write_all(b).await?;
                s.flush().await?;
            }
            Raw::Ws(w) => w.send(Message::Binary(b.to_vec())).await?,
        }
        Ok(())
    }
    async fn recv_raw(&mut self, n: usize) -> Res<Vec<u8>> {
        match self {
            Raw::Stream(s) | Raw::Dg(s, _) => {
                let mut b = vec![0u8; n];
                s.read_exact(&mut b).await?;
                Ok(b)
            }
            Raw::Ws(w) => loop {
                match w.next().await {
                    Some(Ok(Message::Binary(b))) => {
                        if b.len() != n {
                            return Err("bad hello".into());
                        }
                        return Ok(b);
                    }
                    Some(Ok(Message::Close(_))) | None => return Err("closed".into()),
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => return Err(e.into()),
                }
            },
        }
    }
    pub(super) fn split(self, tx: Cipher, rx: Cipher) -> (Tx, Rx) {
        match self {
            Raw::Stream(s) | Raw::Dg(s, _) => {
                let (r, w) = tokio::io::split(s);
                let r = BufReader::with_capacity(READ_BUFFER, r);
                (Tx::Stream(w, tx, Vec::new()), Rx::Stream(r, rx))
            }
            Raw::Ws(ws) => {
                let (w, r) = ws.split();
                (Tx::Ws(w, tx), Rx::Ws(r, rx))
            }
        }
    }
}

// ------------------------------------------------------------------ encrypted halves

/// AEAD tag
const TAG: usize = 16;
/// What one read may take from a byte stream: a record is read in two parts (its length, then the rest), and with this
/// several records come with one system call
const READ_BUFFER: usize = 64 * 1024;

pub enum Tx {
    /// (the buffer a record is built and sealed in, kept from one to the next)
    Stream(WriteHalf<BoxIo>, Cipher, Vec<u8>),
    Ws(SplitSink<WebSocketStream<BoxIo>, Message>, Cipher),
}

pub enum Rx {
    Stream(BufReader<ReadHalf<BoxIo>>, Cipher),
    Ws(SplitStream<WebSocketStream<BoxIo>>, Cipher),
}

impl Tx {
    pub async fn send(&mut self, pt: &[u8]) -> Res<()> {
        if pt.len() > MAX_RECORD {
            return Err("record too large".into());
        }
        match self {
            Tx::Stream(w, c, buf) => {
                let body = c.body_len(pt.len());
                buf.clear();
                buf.reserve(2 + TAG + body + TAG);
                buf.extend_from_slice(&(body as u16).to_be_bytes());
                c.seal_tail(buf, 0)?;
                c.seal_record(pt, body, buf)?;
                w.write_all(buf).await?;
                w.flush().await?;
            }
            Tx::Ws(w, c) => {
                let body = c.body_len(pt.len());
                let mut ct = Vec::with_capacity(body + TAG);
                c.seal_record(pt, body, &mut ct)?;
                w.send(Message::Binary(ct)).await?;
            }
        }
        Ok(())
    }
    pub async fn close(&mut self) {
        match self {
            // a link that is closing: an error only says the other side went first
            Tx::Stream(w, _, _) => {
                if let Err(e) = w.shutdown().await {
                    log_close(&e.to_string());
                }
            }
            Tx::Ws(w, _) => {
                if let Err(e) = w.close().await {
                    log_close(&e.to_string());
                }
            }
        }
    }
}

impl Rx {
    pub async fn recv(&mut self) -> Res<Vec<u8>> {
        match self {
            Rx::Stream(r, c) => {
                let mut lb = [0u8; 18];
                r.read_exact(&mut lb).await?;
                let l = c.open(&lb)?;
                if l.len() != 2 {
                    return Err("bad length".into());
                }
                let n = u16::from_be_bytes([l[0], l[1]]) as usize;
                let mut b = vec![0u8; n + 16];
                r.read_exact(&mut b).await?;
                let v = c.open(&b)?;
                c.unpack(v)
            }
            Rx::Ws(r, c) => loop {
                match r.next().await {
                    Some(Ok(Message::Binary(b))) => {
                        let v = c.open(&b)?;
                        return c.unpack(v);
                    }
                    Some(Ok(Message::Close(_))) | None => return Err("closed".into()),
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => return Err(e.into()),
                }
            },
        }
    }
}

/// Runs the key exchange on a raw connection. `client` = the side that dialed. `pad` = padded
/// records (both sides must agree: the engine turns it on for `hq` and `h2`).
pub async fn handshake(
    raw: Raw,
    token: &str,
    client: bool,
    pad: bool,
) -> Res<(Tx, Rx, super::dgram::Keys)> {
    match tokio::time::timeout(
        Duration::from_secs(12),
        handshake_inner(raw, token, client, pad),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err("handshake timeout".into()),
    }
}

async fn handshake_inner(
    mut raw: Raw,
    token: &str,
    client: bool,
    pad: bool,
) -> Res<(Tx, Rx, super::dgram::Keys)> {
    // a fresh key for this handshake only (dropped, and wiped, when it ends)
    let mut sk = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut sk)?;
    let secret = x25519_dalek::StaticSecret::from(sk);
    sk.fill(0);
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut mine = [0u8; 48];
    mine[..32].copy_from_slice(public.as_bytes());
    rand::rngs::OsRng.fill_bytes(&mut mine[32..]);
    let theirs = if client {
        raw.send_raw(&mine).await?;
        raw.recv_raw(48).await?
    } else {
        let t = raw.recv_raw(48).await?;
        raw.send_raw(&mine).await?;
        t
    };
    let mut tp = [0u8; 32];
    tp.copy_from_slice(&theirs[..32]);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(tp));
    // a low-order point from the other side makes the shared secret a known value (all zeros): the keys
    // would then hang on the token alone
    if !shared.was_contributory() {
        return Err("the other side sent a weak key".into());
    }
    let (hc, hs) = if client {
        (&mine[..], &theirs[..])
    } else {
        (&theirs[..], &mine[..])
    };
    let (c2s, s2c) = derive(token, shared.as_bytes(), hc, hs)?;
    let (txk, rxk) = if client { (c2s, s2c) } else { (s2c, c2s) };
    let lane = super::dgram::Keys {
        tx: super::dgram::derive(&txk),
        rx: super::dgram::derive(&rxk),
    };
    let (mut tx, mut rx) = raw.split(Cipher::new(&txk, pad), Cipher::new(&rxk, pad));
    if client {
        tx.send(b"KT1").await?;
        let ok = rx.recv().await?;
        if ok != b"OK" {
            return Err("the other side did not accept the token".into());
        }
    } else {
        let hi = rx.recv().await?;
        if hi != b"KT1" {
            return Err("bad hello".into());
        }
        tx.send(b"OK").await?;
    }
    Ok((tx, rx, lane))
}

// ------------------------------------------------------------------ transports

/// What the kernel may hold of a link that it has not sent yet. Its send buffer grows to megabytes, and what is in it
/// is past the priorities of the mux: a ping, or a game packet, waited behind all of it. (What is under way does not
/// count, so a long line is still filled.)
const NOT_SENT: u32 = 128 * 1024;

fn tune(s: &TcpStream) {
    if let Err(e) = s.set_nodelay(true) {
        eprintln!("tunnel link: TCP_NODELAY: {}", e);
    }
    if let Err(e) = socket2::SockRef::from(s).set_tcp_notsent_lowat(NOT_SENT) {
        eprintln!("tunnel link: TCP_NOTSENT_LOWAT: {}", e);
    }
}

/// The biggest TCP segment of a link: packets of 1400 bytes (1420 over IPv6), for the routes between Iran and abroad
/// that carry no more than 1420 and say so to nobody. There a link stood still, in each direction, until the kernel
/// had probed its way down (seconds). It is part of what the ends agree on in the handshake, so one end that knows it
/// is enough for both directions.
const SEGMENT: u32 = 1360;

/// Before the handshake: on a socket that is not connected yet, or on a listener (what it accepts has the same)
fn fit_route<S: std::os::fd::AsFd>(s: &S) {
    if let Err(e) = socket2::SockRef::from(s).set_tcp_mss(SEGMENT) {
        eprintln!("tunnel link: TCP_MAXSEG: {}", e);
    }
}

/// A close that failed because the link was already gone says nothing; anything else is logged
fn log_close(e: &str) {
    let gone = [
        "closed",
        "reset",
        "broken pipe",
        "not connected",
        "AlreadyClosed",
    ]
    .iter()
    .any(|x| e.contains(x));
    if !gone {
        eprintln!("tunnel link: closing: {}", e);
    }
}

/// Size limits for WebSocket messages. Nothing in the tunnel is bigger than one record (about
/// 64 KB), and the default limit (64 MiB) would let a stranger who has not proven anything yet
/// make the server buffer that much per connection.
pub(super) fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(1 << 20),
        max_frame_size: Some(1 << 20),
        ..Default::default()
    }
}

/// A TCP stream whose first bytes leave in many tiny segments (2 to 9 bytes each, random).
///
/// Used for the TLS ClientHello of the `wss` transport: a DPI box that looks for the SNI
/// inside the first packet without putting the pieces back together sees nothing readable. A real
/// server (the CDN) reassembles the stream and does not notice. The chunk sizes are random per
/// write and the fragmented run length is random per connection, so the splitting itself is not a
/// fixed fingerprint either.
pub struct FragIo {
    inner: TcpStream,
    left: usize,
}

impl FragIo {
    pub fn new(inner: TcpStream, first_bytes: usize) -> FragIo {
        FragIo {
            inner,
            left: first_bytes,
        }
    }
}

impl AsyncRead for FragIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.left > 0 && !buf.is_empty() {
            let chunk = 2 + (rand::random::<u32>() % 8) as usize;
            let n = buf.len().min(chunk).min(self.left);
            let r = Pin::new(&mut self.inner).poll_write(cx, &buf[..n]);
            if let Poll::Ready(Ok(w)) = r {
                self.left = self.left.saturating_sub(w);
            }
            return r;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A plausible, randomized certificate name for the throwaway self-signed certs: a fixed name
/// (the old www.bing.com / www.cloudflare.com) is a static fingerprint a scanner can enumerate
/// the whole internet for. Identity is proven by the token handshake inside the TLS, never by
/// this certificate.
pub(crate) fn random_cert_name() -> String {
    const DOMAINS: &[&str] = &[
        "cdn.cloudflare.net",
        "edge.microsoft.com",
        "static.apple.com",
        "ssl.gstatic.com",
        "cdn.jsdelivr.net",
        "update.googleapis.com",
        "eu-central-1.amazonaws.com",
        "fastly.net",
    ];
    let mut r = [0u8; 6];
    for b in &mut r {
        *b = (rand::random::<u32>() % 256) as u8;
    }
    let host: String = r.iter().map(|b| format!("{:02x}", b)).collect();
    let d = DOMAINS[(rand::random::<u32>() as usize) % DOMAINS.len()];
    format!("{}.{}", host, d)
}

/// How many bytes at the start of a connection are sent in tiny pieces (covers the ClientHello,
/// which is 250-600 bytes with common extensions). Random per connection, 260-620 bytes.
pub(super) fn frag_bytes() -> usize {
    260 + (rand::random::<u32>() % 360) as usize
}

/// Connects to `remote` and returns the TCP stream (10 s limit), with TCP_NODELAY on.
pub(super) async fn tcp_connect(remote: &str) -> Res<TcpStream> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), connect_any(remote))
        .await
        .map_err(|_| "connect timeout")??;
    tune(&tcp);
    Ok(tcp)
}

/// The first address of `remote` that answers, else what the last one said
async fn connect_any(remote: &str) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "the name has no address");
    for addr in tokio::net::lookup_host(remote).await? {
        match connect_one(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn connect_one(addr: std::net::SocketAddr) -> std::io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    fit_route(&sock);
    sock.connect(addr).await
}

/// TLS client handshake over a fresh TCP stream (12 s limit); with `frag` the ClientHello leaves
/// in tiny pieces.
pub(super) async fn tls_connect(
    connector: &tokio_rustls::TlsConnector,
    sni: &str,
    tcp: TcpStream,
    frag: bool,
) -> Res<BoxIo> {
    let name = server_name(sni)?;
    let limit = Duration::from_secs(12);
    let io: BoxIo = if frag {
        Box::new(
            tokio::time::timeout(
                limit,
                connector.connect(name, FragIo::new(tcp, frag_bytes())),
            )
            .await
            .map_err(|_| "tls timeout")??,
        )
    } else {
        Box::new(
            tokio::time::timeout(limit, connector.connect(name, tcp))
                .await
                .map_err(|_| "tls timeout")??,
        )
    };
    Ok(io)
}

/// Dials the other side over the chosen transport and returns the raw connection.
/// `remote` = "host:port"; `sni` (TLS name: wss / h2 / hq), `host` (HTTP Host: wss /
/// h2) and `path` (wss / h2). `frag` splits the TLS hello (wss / h2). `slot` = the number of the link in its
/// tunnel. A transport outside `engine::TRANSPORTS` is refused.
///
/// `hq` is QUIC under a masking layer (see `salamander.rs`); `h2` is WebSocket over HTTP/2 over
/// TLS 1.3 (see `h2ws.rs`).
#[allow(clippy::too_many_arguments)]
pub async fn dial(
    transport: &str,
    remote: &str,
    sni: &str,
    host_header: &str,
    path: &str,
    token: &str,
    frag: bool,
    gopt: super::game::GameOpts,
    slot: u32,
) -> Res<Raw> {
    let (path, req_host, sni_name) = request_parts(remote, sni, host_header, path);
    match transport {
        // UDP-based transports do not start from a TCP connection
        "kcp" => return super::quic::kcp_dial(remote, token).await,
        "game" => {
            let (io, port) = super::game::dial_game(remote, token, gopt).await?;
            return Ok(Raw::Dg(io, port));
        }
        "faketcp" => return super::faketcp::dial_faketcp(remote, token).await,
        "hq" => return super::hq::dial(remote, sni, token).await,
        "h2" => {
            let udp = super::links::for_udp(slot);
            return super::h2ws::dial(remote, &sni_name, &req_host, &path, frag, udp).await;
        }
        "tcp" | "wss" => {}
        other => return Err(format!("unknown transport: {}", other).into()),
    }
    let tcp = tcp_connect(remote).await?;
    match transport {
        "wss" => {
            // SNI spoof: the TLS hello carries `sni`; with `frag` it leaves in tiny pieces. The
            // cipher suites are listed in Chrome's order so the hello is less different from a
            // browser's (a plain rustls hello is itself a recognisable fingerprint).
            let io = tls_connect(
                &tls_connector_with(&[b"http/1.1"], true)?,
                &sni_name,
                tcp,
                frag,
            )
            .await?;
            ws_upgrade(&req_host, &path, io).await
        }
        _ => Ok(Raw::Stream(Box::new(tcp))),
    }
}

/// How long the WebSocket upgrade (the HTTP request and its answer) may take: a server or an edge that takes
/// the connection and never answers must not hold the dial for ever
#[cfg(not(test))]
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(12);
#[cfg(test)]
const UPGRADE_TIMEOUT: Duration = Duration::from_millis(500);

async fn ws_upgrade(req_host: &str, path: &str, io: BoxIo) -> Res<Raw> {
    let url = format!("ws://{}{}", req_host, path);
    let (ws, _) = tokio::time::timeout(
        UPGRADE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(url.as_str(), io, Some(ws_config())),
    )
    .await
    .map_err(|_| "the server did not answer the WebSocket request")??;
    Ok(Raw::Ws(ws))
}

/// (path, HTTP Host, TLS name) of a dial. The path always starts with "/". The TLS name is the
/// SNI that was written, else the address. The HTTP Host is the one written, else the TLS name;
/// when a list was typed into the field only its first name is used.
pub(super) fn request_parts(
    remote: &str,
    sni: &str,
    host_header: &str,
    path: &str,
) -> (String, String, String) {
    let host = remote
        .rsplit_once(':')
        .map(|x| x.0)
        .unwrap_or(remote)
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let sni_name = if sni.is_empty() {
        host.clone()
    } else {
        sni.to_string()
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };
    let req_host = if host_header.trim().is_empty() {
        sni_name.clone()
    } else {
        host_header.trim().to_string()
    };
    let req_host = req_host
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .find(|x| !x.is_empty())
        .unwrap_or(&host)
        .to_string();
    // an IPv6 address in a URL and a Host header is written in brackets
    let req_host = if req_host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{}]", req_host)
    } else {
        req_host
    };
    (path, req_host, sni_name)
}

/// A link still there this long after it was handed over has passed the token handshake (`handshake` gives up
/// after 12 s and the engine drops a link that fails it): until then a listener keeps the connection's pending slot
#[cfg(not(test))]
pub(super) const PROVEN_AFTER: Duration = Duration::from_secs(13);
/// (the same rule in the tests, without their waiting 13 s)
#[cfg(test)]
pub(super) const PROVEN_AFTER: Duration = Duration::from_millis(400);

/// How many half-open connections (TLS / WebSocket / QUIC handshakes that have not yet become a
/// link) a listener keeps at the same time. More than this are dropped at once.
const MAX_PENDING: usize = 256;

/// A listener's public socket, whoever holds it (the task that reads it, a pump per client, a QUIC driver): the
/// `Gone` made with it wakes when the last of them has let go, the socket is closed and its port is free.
pub struct Held<S> {
    // (dropped in this order: the socket first)
    sock: S,
    _here: tokio::sync::mpsc::Sender<std::convert::Infallible>,
}

/// The other end of a `Held` socket
pub struct Gone(tokio::sync::mpsc::Receiver<std::convert::Infallible>);

pub fn held<S>(sock: S) -> (Held<S>, Gone) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    (Held { sock, _here: tx }, Gone(rx))
}

impl<S> std::ops::Deref for Held<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.sock
    }
}

/// How long a listener that closes waits for its port (QUIC says goodbye to its connections first)
const PORT_WAIT: Duration = Duration::from_secs(3);

/// What a running listener owns: background tasks, QUIC endpoints and its public sockets. Dropping it stops them
/// all; `close` also waits until the ports are free.
#[derive(Default)]
pub struct Bag {
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
    pub endpoints: Vec<quinn::Endpoint>,
    pub ports: Vec<Gone>,
}

impl Bag {
    pub fn merge(&mut self, mut other: Bag) {
        self.tasks.append(&mut other.tasks);
        self.endpoints.append(&mut other.endpoints);
        self.ports.append(&mut other.ports);
    }

    /// Stops everything and waits until the ports are free: whoever binds them next does not find them taken (4.2:
    /// an aborted task lets go of its socket a moment later, and a tunnel started again in that moment waited three
    /// seconds for its own port)
    pub async fn close(mut self) -> Result<(), &'static str> {
        let ports = std::mem::take(&mut self.ports);
        drop(self);
        let all = async {
            for mut p in ports {
                // nothing is ever sent: it answers when the socket is closed
                p.0.recv().await;
            }
        };
        tokio::time::timeout(PORT_WAIT, all)
            .await
            .map_err(|_| "its port is still held")
    }
}

impl Drop for Bag {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        for e in &self.endpoints {
            e.close(0u32.into(), b"bye");
        }
    }
}

/// Where the listener's tasks put the connections that are ready for the token handshake.
pub type Inbox = tokio::sync::mpsc::Sender<(Raw, String)>;

/// A listener for any transport.
///
/// Every transport accepts in its own background task. What takes time (the TLS handshake, the
/// WebSocket upgrade, the HTTP/2 setup, the QUIC handshake) is done in a task of its own per
/// connection, with a limit on how many run at once, so one slow or hostile client cannot hold the
/// door for everybody else. Finished connections arrive through a channel: `accept()` just waits
/// on it.
pub struct Listener {
    rx: tokio::sync::mpsc::Receiver<(Raw, String)>,
}

impl Listener {
    /// Binds the right kind of listener for the transport on `0.0.0.0:port`; it takes links as long as the bag that
    /// comes with it lives.
    /// (`faketcp` listens for raw TCP packets and needs no real TCP socket.)
    pub async fn bind(
        transport: &str,
        port: u16,
        cert: &str,
        key: &str,
        token: &str,
        gopt: super::game::GameOpts,
    ) -> Res<(Listener, Bag)> {
        let (tx, rx) = tokio::sync::mpsc::channel::<(Raw, String)>(64);
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING));
        let mut bag = Bag::default();
        match transport {
            "kcp" => bag.merge(super::quic::serve_kcp(port, token, tx, sem).await?),
            "game" => bag.merge(super::game::serve_game(port, token, gopt, tx, sem).await?),
            "faketcp" => bag.merge(super::faketcp::serve_faketcp(port, token, tx, sem).await?),
            "hq" => bag.merge(super::hq::serve(port, token, tx, sem).await?),
            "h2" => {
                let tls = Arc::new(super::h2ws::acceptor(cert, key)?);
                bag.merge(serve_tcp("h2", port, Some(tls), tx, sem).await?);
            }
            "wss" => {
                let tls = Arc::new(tls_acceptor(cert, key)?);
                bag.merge(serve_tcp(transport, port, Some(tls), tx, sem).await?);
            }
            "tcp" => bag.merge(serve_tcp(transport, port, None, tx, sem).await?),
            other => return Err(format!("unknown transport: {}", other).into()),
        }
        Ok((Listener { rx }, bag))
    }

    /// Waits for the next connection that is ready for the token handshake, and returns it with
    /// the peer's address.
    pub async fn accept(&mut self) -> Res<(Raw, String)> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| "the listener stopped".into())
    }
}

/// TCP accept loop of a transport (`tcp`, `wss`, `h2`).
async fn serve_tcp(
    transport: &str,
    port: u16,
    tls: Option<Arc<tokio_rustls::TlsAcceptor>>,
    out: Inbox,
    sem: Arc<tokio::sync::Semaphore>,
) -> Res<Bag> {
    let l = crate::sys::bind_port(|| TcpListener::bind(("0.0.0.0", port))).await?;
    fit_route(&l);
    let (l, gone) = held(l);
    let transport = transport.to_string();
    let task = tokio::spawn(async move {
        loop {
            let (tcp, peer) = match l.accept().await {
                Ok(x) => x,
                Err(_) => {
                    // for example "too many open files": do not spin
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // before the transport takes it: `h2` once missed this, and every small packet it carried waited
            // for the other side's delayed ACK (20 ms and more of ping)
            tune(&tcp);
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                // too many half-open connections: refuse this one
                drop(tcp);
                continue;
            };
            let (out, tls, transport) = (out.clone(), tls.clone(), transport.clone());
            tokio::spawn(async move {
                let peer = peer.ip().to_string();
                if transport == "h2" {
                    if let Some(acc) = tls {
                        super::h2ws::serve_conn(tcp, acc, peer, out, permit).await;
                    }
                    return;
                }
                let _permit = permit;
                if let Ok(raw) = accept_tcp(&transport, tcp, tls.as_deref()).await {
                    // the engine stopped taking links (the listener is going away): this one is dropped
                    if let Err(e) = out.send((raw, peer)).await {
                        eprintln!(
                            "tunnel link: a link from {} came as the listener stopped",
                            (e.0).1
                        );
                    }
                }
            });
        }
    });
    Ok(Bag {
        tasks: vec![task],
        endpoints: vec![],
        ports: vec![gone],
    })
}

/// Turns an accepted TCP connection into a raw connection for the transport.
pub async fn accept_tcp(
    transport: &str,
    tcp: TcpStream,
    tls: Option<&tokio_rustls::TlsAcceptor>,
) -> Res<Raw> {
    match transport {
        "wss" => {
            let acc = tls.ok_or("no TLS certificate")?;
            let t = tokio::time::timeout(Duration::from_secs(10), acc.accept(tcp))
                .await
                .map_err(|_| "tls timeout")??;
            let io: BoxIo = Box::new(t);
            let ws = tokio::time::timeout(
                Duration::from_secs(10),
                tokio_tungstenite::accept_async_with_config(io, Some(ws_config())),
            )
            .await
            .map_err(|_| "ws timeout")??;
            Ok(Raw::Ws(ws))
        }
        _ => Ok(Raw::Stream(Box::new(tcp))),
    }
}

// ------------------------------------------------------------------ TLS (wss)

pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(super) fn server_name(s: &str) -> Res<rustls::pki_types::ServerName<'static>> {
    rustls::pki_types::ServerName::try_from(s.to_string())
        .map_err(|_| format!("bad server name: {}", s).into())
}

/// A TLS acceptor with a self-signed certificate (the token handshake inside proves each side),
/// or with the given certificate files.
pub fn tls_acceptor(cert_file: &str, key_file: &str) -> Res<tokio_rustls::TlsAcceptor> {
    tls_acceptor_with(cert_file, key_file, &[], false)
}

/// Same, with the ALPN protocols the server offers (in order of preference) and, with
/// `tls13_only`, nothing older than TLS 1.3.
pub(crate) fn tls_acceptor_with(
    cert_file: &str,
    key_file: &str,
    alpn: &[&[u8]],
    tls13_only: bool,
) -> Res<tokio_rustls::TlsAcceptor> {
    let (certs, key) = if !cert_file.is_empty() && !key_file.is_empty() {
        let c = std::fs::read(cert_file)?;
        let k = std::fs::read(key_file)?;
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> = pem_blocks(&c)
            .into_iter()
            .filter(|(l, _)| l == "CERTIFICATE")
            .map(|(_, d)| rustls::pki_types::CertificateDer::from(d))
            .collect();
        let key = pem_key(&k).ok_or("no private key (PKCS#8, EC or RSA) in the key file")?;
        if certs.is_empty() {
            return Err("no certificate in the certificate file".into());
        }
        (certs, key)
    } else {
        let ck = rcgen::generate_simple_self_signed(vec![random_cert_name()])?;
        let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        (vec![cert], key)
    };
    let builder = rustls::ServerConfig::builder_with_provider(provider());
    let builder = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        builder.with_safe_default_protocol_versions()?
    };
    let mut cfg = builder.with_no_client_auth().with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// Very small PEM reader: (label, body) of every "-----BEGIN <label>-----" block
pub(crate) fn pem_blocks(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(data);
    let mut out = vec![];
    let mut cur: Option<(String, String)> = None;
    for line in text.lines() {
        let l = line.trim();
        if let Some(label) = l
            .strip_prefix("-----BEGIN ")
            .and_then(|x| x.strip_suffix("-----"))
        {
            cur = Some((label.trim().to_string(), String::new()));
        } else if l.starts_with("-----END") {
            if let Some((label, b)) = cur.take() {
                if let Some(d) = b64decode(&b) {
                    out.push((label, d));
                }
            }
        } else if let Some((_, b)) = cur.as_mut() {
            b.push_str(l);
        }
    }
    out
}

/// The first private key of a PEM file, of the kind its label says: "PRIVATE KEY" is PKCS#8, "EC PRIVATE KEY"
/// is SEC1 and "RSA PRIVATE KEY" PKCS#1 (an EC or RSA key read as PKCS#8 is refused by rustls)
pub(crate) fn pem_key(data: &[u8]) -> Option<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::{
        PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    pem_blocks(data)
        .into_iter()
        .find_map(|(label, d)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(d))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(d))),
            _ => None,
        })
}

pub(crate) fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0;
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Where a cipher suite stands in a Chrome ClientHello (lower = earlier).
fn browser_rank(c: rustls::CipherSuite) -> usize {
    use rustls::CipherSuite as C;
    match c {
        C::TLS13_AES_128_GCM_SHA256 => 0,
        C::TLS13_AES_256_GCM_SHA384 => 1,
        C::TLS13_CHACHA20_POLY1305_SHA256 => 2,
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 3,
        C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 4,
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 5,
        C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 6,
        C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 7,
        C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 8,
        _ => 9,
    }
}

/// A TLS client that does not check the certificate, offering the given ALPN protocols. With
/// `browser` the cipher suites are listed in the order Chrome lists them (AES-128 first), which
/// makes the ClientHello a little less different from a browser's. (rustls cannot copy a
/// browser's whole fingerprint: extension order and some extensions differ.)
pub(super) fn tls_connector_with(
    alpn: &[&[u8]],
    browser: bool,
) -> std::io::Result<tokio_rustls::TlsConnector> {
    let mut prov = rustls::crypto::ring::default_provider();
    if browser {
        prov.cipher_suites.sort_by_key(|s| browser_rank(s.suite()));
    }
    let p = Arc::new(prov);
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("tls client: {}", e)))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// The certificate is not checked: the token handshake inside the TLS proves the other side.
#[derive(Debug)]
pub(crate) struct NoVerify(pub(crate) Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 3.85: a peer that sends a low-order key (all zeros) is refused before any key is made from it
    #[tokio::test]
    async fn a_weak_key_from_the_other_side_is_refused() {
        let (a, mut b) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let mut hello = [0u8; 48];
            b.read_exact(&mut hello).await.expect("hello");
            b.write_all(&[0u8; 48]).await.expect("answer");
            b
        });
        let r = handshake(Raw::Stream(Box::new(a)), "token", true, false).await;
        let e = r.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(e.contains("weak key"), "{}", e);
        peer.await.expect("peer");
    }

    /// 3.85: a server that takes the connection and never answers the upgrade does not hold the dial
    #[tokio::test]
    async fn a_silent_server_does_not_hold_a_websocket_dial() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let hold = tokio::spawn(async move {
            let (s, _) = l.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(s);
        });
        let t = std::time::Instant::now();
        let r = dial(
            "ws",
            &addr.to_string(),
            "",
            "",
            "/",
            "t",
            false,
            Default::default(),
            0,
        )
        .await;
        assert!(r.is_err());
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        hold.abort();
    }

    /// 4.3: a record is built and sealed in one buffer: on the wire it is what it always was, the sealed length and
    /// the sealed record, and the other end reads any number of them out of one read
    #[tokio::test]
    async fn records_on_a_stream_keep_their_form() {
        let key = [7u8; 32];
        let sizes = [0usize, 1, 18, 1400, 16 * 1024, MAX_RECORD - 2];
        let record = |n: usize| (0..n).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
        for pad in [false, true] {
            let (a, b) = tokio::io::duplex(1 << 20);
            let a: BoxIo = Box::new(a);
            let (mut tx, _) =
                Raw::Stream(a).split(Cipher::new(&key, pad), Cipher::new(&[1; 32], pad));
            for n in sizes {
                tx.send(&record(n)).await.expect("send");
            }
            if !pad {
                // read with the plain primitives, as every release before did
                let aead = ChaCha20Poly1305::new(Key::from_slice(&key));
                let mut b = b;
                for (i, n) in sizes.iter().enumerate() {
                    let nonce = |k: usize| {
                        let mut x = [0u8; 12];
                        x[..8].copy_from_slice(&(k as u64).to_le_bytes());
                        x
                    };
                    let mut len = [0u8; 18];
                    b.read_exact(&mut len).await.expect("length");
                    let len = aead
                        .decrypt(Nonce::from_slice(&nonce(2 * i)), &len[..])
                        .expect("open");
                    assert_eq!(len, (*n as u16).to_be_bytes());
                    let mut body = vec![0u8; n + 16];
                    b.read_exact(&mut body).await.expect("record");
                    let body = aead
                        .decrypt(Nonce::from_slice(&nonce(2 * i + 1)), &body[..])
                        .expect("open");
                    assert!(body == record(*n), "size {n}");
                }
                continue;
            }
            let b: BoxIo = Box::new(b);
            let (_, mut rx) =
                Raw::Stream(b).split(Cipher::new(&[1; 32], pad), Cipher::new(&key, pad));
            for n in sizes {
                assert!(rx.recv().await.expect("recv") == record(n), "size {n}");
            }
        }
    }

    /// 4.3: the kernel does not pile up what it cannot send yet (megabytes of a download in front of every ping)
    #[tokio::test]
    async fn a_link_keeps_little_unsent_in_the_kernel() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let tcp = tcp_connect(&addr).await.expect("connect");
        let set = socket2::SockRef::from(&tcp).tcp_notsent_lowat();
        assert_eq!(set.expect("option"), NOT_SENT);
    }

    /// 4.3: a route that drops packets over 1420 bytes without a word does not stop a link, whichever end is new:
    /// neither sends bigger ones (over loopback, whose own segments are 64 KB)
    #[tokio::test]
    async fn no_segment_of_a_link_is_too_big_for_a_narrow_route() {
        let mss = |s: &TcpStream| socket2::SockRef::from(s).tcp_mss().expect("option");
        // we dial, the other end knows nothing of it
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let (ours, theirs) = tokio::join!(tcp_connect(&addr), l.accept());
        let (ours, (theirs, _)) = (ours.expect("connect"), theirs.expect("accept"));
        assert!(mss(&ours) <= SEGMENT && mss(&theirs) <= SEGMENT);
        // the other end dials our listener
        let port = 24890;
        let _listener = Listener::bind("tcp", port, "", "", "tok", Default::default())
            .await
            .expect("listen");
        let theirs = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        assert!(mss(&theirs) <= SEGMENT);
    }

    #[test]
    fn an_ipv6_host_is_bracketed() {
        let (_, h, sni) = request_parts("[2001:db8::1]:443", "", "", "");
        assert_eq!((h.as_str(), sni.as_str()), ("[2001:db8::1]", "2001:db8::1"));
        let (_, h, _) = request_parts("1.2.3.4:443", "", "cdn.example.com, x", "");
        assert_eq!(h, "cdn.example.com");
    }

    /// 3.85: the key kind follows the PEM label (an EC or RSA key was read as PKCS#8 and refused)
    #[test]
    fn the_key_kind_follows_the_label() {
        let pem =
            |label: &str| format!("-----BEGIN {l}-----\nAQID\n-----END {l}-----\n", l = label);
        assert!(matches!(
            pem_key(pem("PRIVATE KEY").as_bytes()),
            Some(rustls::pki_types::PrivateKeyDer::Pkcs8(_))
        ));
        assert!(matches!(
            pem_key(pem("EC PRIVATE KEY").as_bytes()),
            Some(rustls::pki_types::PrivateKeyDer::Sec1(_))
        ));
        assert!(matches!(
            pem_key(pem("RSA PRIVATE KEY").as_bytes()),
            Some(rustls::pki_types::PrivateKeyDer::Pkcs1(_))
        ));
        assert!(pem_key(pem("ENCRYPTED PRIVATE KEY").as_bytes()).is_none());
        assert!(pem_key(pem("CERTIFICATE").as_bytes()).is_none());
        // a real key and certificate make an acceptor
        let ck = rcgen::generate_simple_self_signed(vec!["kanki.test".into()]).expect("cert");
        let dir = std::env::temp_dir().join(format!("kanki-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::write(&c, ck.cert.pem()).expect("cert file");
        std::fs::write(&k, ck.key_pair.serialize_pem()).expect("key file");
        assert!(tls_acceptor_with(&c.to_string_lossy(), &k.to_string_lossy(), &[], false).is_ok());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
