//! Kanki Tunnel engine: runs the tunnels this server is part of.
//!
//! entry = the server users connect to (for example in Iran); exit = the server that reaches the
//! targets (for example the VPN server abroad). In `reverse` mode the exit dials the entry, in
//! `direct` mode the entry dials the exit. Links reconnect by themselves; one that went silent is
//! dropped after 20 s (UDP) or 30 s (TCP) and a new one is made.

use super::link::{self, Res};
use super::links::{self, Link};
use super::mux::{now_ms, Session, Shared, QUIET_MS};
use super::users;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Spec {
    pub id: String,
    pub name: String,
    /// "entry" | "exit"
    pub role: String,
    /// "reverse" (exit dials entry) | "direct" (entry dials exit)
    pub mode: String,
    /// one of `TRANSPORTS`:
    /// `tcp`: plain TCP, `conns` parallel links. `wss`: WebSocket over TLS (SNI spoof, fragmented hello).
    /// `kcp`: KCP under a UDP mask. `hq`: QUIC under a masking layer, nothing on the wire looks like QUIC.
    /// `h2`: WebSocket over HTTP/2 over TLS 1.3 with browser-like ALPN and settings. `hq` and `h2` also
    /// pad every record to hide its real size. `game`: KCP at its fastest setting under the UDP mask,
    /// with Reed-Solomon FEC and optional packet duplication. `faketcp`: KCP over fake TCP packets, for
    /// networks that throttle or cut UDP.
    pub transport: String,
    /// tunnel port on the listening side
    pub port: u16,
    /// dialing side: "host:port" of the listening side
    pub remote: String,
    pub token: String,
    /// parallel links (1..=MAX_LINKS; 0 = 1)
    pub conns: u32,
    /// SNI spoof: the server name written in the TLS hello (wss / hq / h2). It may list several names,
    /// comma separated: every link starts on a different one and a failed link moves on.
    pub sni: String,
    /// HTTP Host header of the WebSocket request (wss / h2); empty = same as the SNI
    pub host: String,
    pub path: String,
    /// wss / h2: send the TLS ClientHello in tiny TCP segments (defeats SNI filters that do not reassemble)
    pub frag: bool,
    /// forwarded ports: "443" or "8443:443" (port on the entry : port on the exit)
    pub tcp: Vec<String>,
    pub udp: Vec<String>,
    /// exit: the host the forwarded ports are reached on
    pub target: String,
    /// wss listener: certificate files (empty = self-signed)
    pub cert: String,
    pub key: String,
    /// smart-tunnel test: no user ports; the entry measures this transport once and reports it
    pub probe: bool,
    /// entry: address the forwarded ports listen on (empty = every address)
    pub bind: String,
    /// an AmneziaWG interface instead of a Kanki link (handled by `awg`, not by the engine)
    pub awg: Option<super::awg::AwgSpec>,
    /// a direct tunnel in the kernel (iptables / GRE) instead of a Kanki link (handled by `kfwd`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwd: Option<super::kfwd::FwdSpec>,
    /// `game`: FEC "data:parity" ("8:3", "" = 8:3, "off" = no FEC, "auto" = Game-FEC Pro) and packet
    /// duplication
    pub fec: String,
    pub dup: bool,
}

/// Most parallel links one tunnel keeps
pub const MAX_LINKS: u32 = 16;

/// The link transports a tunnel can use (anything else is refused, never run as plain TCP)
pub const TRANSPORTS: &[&str] = &["tcp", "wss", "kcp", "hq", "h2", "game", "faketcp"];

impl Spec {
    pub fn game_opts(&self) -> super::game::GameOpts {
        super::game::GameOpts::parse(&self.fec, self.dup)
    }
}

impl Spec {
    /// Whether a tunnel that runs as this one is already what `other` asks for: only the name shown may differ
    fn runs_as(&self, other: &Spec) -> bool {
        let named = Spec {
            name: other.name.clone(),
            ..self.clone()
        };
        named == *other
    }
    pub fn listens(&self) -> bool {
        (self.role == "entry" && self.mode != "direct")
            || (self.role == "exit" && self.mode == "direct")
    }
    /// records carry random padding (both ends decide this from the transport name)
    fn padded(&self) -> bool {
        matches!(self.transport.as_str(), "hq" | "h2")
    }
    fn links(&self) -> u32 {
        self.conns.clamp(1, MAX_LINKS)
    }
    fn bind_host(&self) -> String {
        let b = self.bind.trim();
        if b.is_empty() {
            "0.0.0.0".into()
        } else {
            b.to_string()
        }
    }
    fn target_host(&self) -> String {
        let t = self.target.trim();
        if t.is_empty() {
            "127.0.0.1".into()
        } else {
            t.to_string()
        }
    }
}

/// "host:port", with an IPv6 address in brackets ("[::1]:443")
pub fn host_port(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{}]:{}", h, port)
    } else {
        format!("{}:{}", h, port)
    }
}

/// "443" -> (443, 443); "8443:443" -> (8443, 443); "1000-1005" -> six pairs. 3.85: one pair per entry port, the
/// first one written ("8443:443, 8443:22" listened twice on 8443)
pub fn parse_ports(list: &[String]) -> Vec<(u16, u16)> {
    let mut out = vec![];
    for item in list {
        for part in item.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((a, b)) = p.split_once(':') {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    if a > 0 && b > 0 {
                        out.push((a, b));
                    }
                }
            } else if let Some((a, b)) = p.split_once('-') {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    if a > 0 && a <= b && b - a < 512 {
                        for x in a..=b {
                            out.push((x, x));
                        }
                    }
                }
            } else if let Ok(a) = p.parse::<u16>() {
                if a > 0 {
                    out.push((a, a));
                }
            }
        }
    }
    let mut seen = HashSet::new();
    out.retain(|(a, _)| seen.insert(*a));
    out.sort();
    out
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Status {
    pub id: String,
    pub role: String,
    pub links: usize,
    pub want: usize,
    pub rtt_ms: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub streams: u64,
    pub udp_flows: usize,
    pub error: String,
    pub since: u64,
    pub transport: String,
    pub listening: bool,
    /// smart-tunnel test result (entry side of a probe)
    pub probe: Option<serde_json::Value>,
    /// live quality of the tunnel (entry side, once a minute): {at, n, loss, ping, jit, max}
    pub quality: Option<serde_json::Value>,
    /// links whose UDP takes the datagram lane (`game` transport, both ends updated)
    pub lanes: usize,
    /// 4.3: the MTU of the interface the packets cross whole (AmneziaWG, GRE; 0 = no interface, so no limit of its own)
    pub mtu: u16,
}

pub(super) struct State {
    sessions: Mutex<Vec<Arc<Session>>>,
    /// 3.85: the tunnel was stopped: a link that finishes its handshake afterwards is closed at once, not kept
    /// (it lived on with nobody to use or close it)
    stopped: AtomicBool,
    /// what the listening side's listener runs on (4.2: `stop` waits until its port is free)
    door: Mutex<Option<link::Bag>>,
    pub(super) shared: Arc<Shared>,
    error: Mutex<String>,
    /// counts the user TCP connections, so they take turns on the links
    pub(super) rr: AtomicUsize,
    /// numbers the user UDP flows
    pub(super) next_udp: AtomicU32,
    probe: Mutex<Option<serde_json::Value>>,
    quality: Mutex<Option<serde_json::Value>>,
    /// when the last user TCP connection / UDP packet came in (ms): `split`
    pub(super) last_tcp: AtomicU64,
    pub(super) last_udp: AtomicU64,
}

/// How long UDP and TCP keep links of their own (`links.rs`) after the last TCP connection or UDP packet. Long, so it
/// does not flap: every change moves UDP flows to another link.
const LANE_HOLD_MS: u64 = 10 * 60_000;

impl State {
    pub(super) fn new(shared: Arc<Shared>) -> State {
        State {
            sessions: Mutex::new(vec![]),
            stopped: AtomicBool::new(false),
            door: Mutex::new(None),
            shared,
            error: Mutex::new(String::new()),
            rr: AtomicUsize::new(0),
            next_udp: AtomicU32::new(1),
            probe: Mutex::new(None),
            quality: Mutex::new(None),
            last_tcp: AtomicU64::new(0),
            last_udp: AtomicU64::new(0),
        }
    }
    pub(super) fn set_err(&self, e: impl ToString) {
        *self.error.lock().unwrap_or_else(|e| e.into_inner()) = e.to_string();
    }
    /// What is wrong now ("" = nothing)
    pub(super) fn err(&self) -> String {
        self.error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    /// What `set_err` was given is over, when it began with `about`
    pub(super) fn clear_err(&self, about: &str) {
        let mut e = self.error.lock().unwrap_or_else(|e| e.into_inner());
        if e.starts_with(about) {
            e.clear();
        }
    }
    pub(super) fn add(&self, s: Arc<Session>) {
        let mut v = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // checked under the same lock `stop` drains under: either it is drained, or it is never kept; the other
        // end counts it as up already, so it hears that this one is going
        if self.stopped.load(Ordering::Acquire) {
            drop(v);
            tokio::spawn(async move { s.bye().await });
            return;
        }
        v.retain(|s| s.is_alive());
        let taken: Vec<u32> = v.iter().map(|s| s.number()).collect();
        s.set_place(links::free_number(&taken));
        v.push(s);
        drop(v);
        self.error.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    /// Stops the listener, if there is one, and waits until its port is free
    async fn close_door(&self) {
        let bag = self.door.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(b) = bag {
            if let Err(e) = b.close().await {
                self.set_err(format!("closing the listener: {}", e));
                eprintln!("tunnel: closing the listener: {}", e);
            }
        }
    }
    fn drop_dead(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|s| s.is_alive());
    }
    /// The link for `key` (`links::choose`), among the ones that live
    fn choose(&self, key: usize, udp: bool, split: bool) -> Option<Arc<Session>> {
        let now = now_ms();
        let mut v = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        v.retain(|s| s.is_alive());
        let links: Vec<Link> = v
            .iter()
            .map(|s| Link {
                number: s.number(),
                fresh: s.quiet_at(now) < QUIET_MS,
            })
            .collect();
        links::choose(&links, key as u64, udp, split).map(|i| v[i].clone())
    }
    fn pick(&self, key: usize) -> Option<Arc<Session>> {
        self.choose(key, false, false)
    }
    /// `pick` for a user's UDP flow or TCP connection
    pub(super) fn pick_lane(&self, key: usize, udp: bool) -> Option<Arc<Session>> {
        let now = now_ms();
        let recent = |t: &AtomicU64| now.saturating_sub(t.load(Ordering::Relaxed)) < LANE_HOLD_MS;
        let split = if udp {
            self.shared.streams.load(Ordering::Relaxed) > 0 || recent(&self.last_tcp)
        } else {
            recent(&self.last_udp)
        };
        self.choose(key, udp, split)
    }
    pub(super) async fn wait_pick(&self, key: usize) -> Option<Arc<Session>> {
        for _ in 0..40 {
            if let Some(s) = self.pick_lane(key, false) {
                return Some(s);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        None
    }
}

pub struct Running {
    pub spec: Spec,
    state: Arc<State>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    pub fn start(spec: Spec) -> Running {
        let shared = Arc::new(Shared::default());
        if spec.role == "exit" {
            // the exit only dials what this tunnel forwards
            let host = spec.target_host();
            let mut allow = HashSet::new();
            for (_, b) in parse_ports(&spec.tcp)
                .into_iter()
                .chain(parse_ports(&spec.udp))
            {
                allow.insert(host_port(&host, b));
            }
            *shared.allowed.lock().unwrap_or_else(|e| e.into_inner()) = allow;
        }
        let state = Arc::new(State::new(shared));
        let mut tasks = vec![];
        if spec.transport == "baseline" {
            // raw network ping, no tunnel: the entry pings the exit directly (ICMP). Fully isolated
            // from the link/mux engine; the exit side does nothing. Never carries user traffic.
            if spec.role == "entry" {
                tasks.push(tokio::spawn(baseline_task(
                    spec.remote.clone(),
                    state.clone(),
                )));
            }
            return Running { spec, state, tasks };
        }
        if spec.listens() {
            tasks.push(tokio::spawn(listen_loop(spec.clone(), state.clone())));
        } else {
            for i in 0..spec.links() {
                tasks.push(tokio::spawn(dial_loop(spec.clone(), state.clone(), i)));
            }
        }
        if spec.role == "entry" {
            let host = spec.target_host();
            for (a, b) in parse_ports(&spec.tcp) {
                tasks.push(tokio::spawn(users::tcp(
                    spec.bind_host(),
                    a,
                    host_port(&host, b),
                    state.clone(),
                )));
            }
            for (a, b) in parse_ports(&spec.udp) {
                tasks.push(tokio::spawn(users::udp(
                    spec.bind_host(),
                    a,
                    host_port(&host, b),
                    state.clone(),
                )));
            }
        }
        if spec.probe && spec.role == "entry" {
            tasks.push(tokio::spawn(probe_task(state.clone())));
        } else if spec.role == "entry" {
            tasks.push(tokio::spawn(quality_task(state.clone())));
        }
        Running { spec, state, tasks }
    }

    /// Tells the other end on every link that this one goes away (`Session::bye`)
    async fn bye(&self) {
        let links: Vec<Arc<Session>> = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|s| s.is_alive())
            .cloned()
            .collect();
        let mut all = tokio::task::JoinSet::new();
        for s in links {
            all.spawn(async move { s.bye().await });
        }
        while let Some(r) = all.join_next().await {
            if let Err(e) = r {
                eprintln!("tunnel {}: saying goodbye: {}", self.spec.id, e);
            }
        }
    }

    /// Stops the tunnel and waits until its tasks are gone (3.85: so a restart finds its ports free)
    pub async fn stop(self) {
        // no new link from here on; then the goodbyes, while the listener is still there: the links of a KCP or
        // fake TCP listener leave through its relay, and one that went first took their goodbyes with it
        self.state.stopped.store(true, Ordering::Release);
        self.bye().await;
        for t in &self.tasks {
            t.abort();
        }
        {
            let mut v = self
                .state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for s in v.drain(..) {
                s.kill();
            }
        }
        self.state.shared.end();
        for t in self.tasks {
            if let Err(e) = t.await {
                if !e.is_cancelled() {
                    eprintln!("tunnel {}: a task ended badly: {}", self.spec.id, e);
                }
            }
        }
        // (the task that would make a new one is gone)
        self.state.close_door().await;
    }

    /// One live quality measurement right now (the tests; the panel waits for `quality_task`)
    #[cfg(test)]
    pub async fn quality_now(&self) -> Option<serde_json::Value> {
        let s = self.state.pick(0)?;
        super::probe::udp_quality(&s, &self.state.shared, QUALITY_FLOW)
            .await
            .ok()
    }

    pub fn status(&self) -> Status {
        let v = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let alive: Vec<&Arc<Session>> = v.iter().filter(|s| s.is_alive()).collect();
        let rtts: Vec<u64> = alive
            .iter()
            .map(|s| s.rtt_ms.load(Ordering::Relaxed))
            .filter(|r| *r > 0)
            .collect();
        let sh = &self.state.shared;
        Status {
            id: self.spec.id.clone(),
            role: self.spec.role.clone(),
            links: alive.len(),
            want: self.spec.links() as usize,
            rtt_ms: if rtts.is_empty() {
                0
            } else {
                rtts.iter().sum::<u64>() / rtts.len() as u64
            },
            rx_bytes: sh.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: sh.tx_bytes.load(Ordering::Relaxed),
            streams: sh.streams.load(Ordering::Relaxed),
            udp_flows: sh.udp_back.read().unwrap_or_else(|e| e.into_inner()).len(),
            error: self.state.err(),
            since: alive.iter().map(|s| s.since).min().unwrap_or(0) / 1000,
            transport: self.spec.transport.clone(),
            listening: self.spec.listens(),
            probe: self
                .state
                .probe
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            quality: self
                .state
                .quality
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            lanes: alive.iter().filter(|s| s.lane_on()).count(),
            mtu: 0,
        }
    }
}

/// `slot`: on the dialing side, the number of the link. `hs_permit`: on the listening side, one of the limited places for handshakes in progress; it is
/// given back as soon as the handshake is over (a link that lives on does not hold it).
async fn run_link(
    spec: &Spec,
    state: &Arc<State>,
    raw: link::Raw,
    slot: Option<u32>,
    hs_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Res<()> {
    let port = raw.port();
    let hs = link::handshake(raw, &spec.token, slot.is_some(), spec.padded()).await;
    drop(hs_permit);
    let (tx, rx, keys) = hs?;
    // a UDP transport's datagram lane: UDP that never waits behind the ordered stream
    let lane = port.map(|p| super::dgram::Lane::new(p, &keys));
    let entry = spec.role == "entry";
    let s = Session::start_with(tx, rx, entry, state.shared.clone(), lane, slot);
    state.add(s.clone());
    s.closed().await;
    state.drop_dead();
    Ok(())
}

async fn listen_loop(spec: Spec, state: Arc<State>) {
    let spec = Arc::new(spec);
    // at most this many token handshakes at the same time: a connection that got through TLS or
    // QUIC but then says nothing must not be able to pile up without limit
    let hs_slots = Arc::new(tokio::sync::Semaphore::new(256));
    // 3.85: a listener that fails is bound again (it was polled forever, every 200 ms)
    loop {
        accept_loop(&spec, &state, &hs_slots).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Binds the tunnel's port and takes links until accepting fails
async fn accept_loop(spec: &Arc<Spec>, state: &Arc<State>, hs_slots: &Arc<tokio::sync::Semaphore>) {
    let (mut l, bag) = loop {
        match link::Listener::bind(
            &spec.transport,
            spec.port,
            &spec.cert,
            &spec.key,
            &spec.token,
            spec.game_opts(),
        )
        .await
        {
            Ok(x) => break x,
            Err(e) => {
                state.set_err(format!("cannot listen on port {}: {}", spec.port, e));
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };
    *state.door.lock().unwrap_or_else(|e| e.into_inner()) = Some(bag);
    state.clear_err("cannot listen");
    loop {
        let (raw, peer) = match l.accept().await {
            Ok(x) => x,
            Err(e) => {
                state.set_err(format!("port {}: {} (listening again)", spec.port, e));
                state.close_door().await;
                return;
            }
        };
        let Ok(permit) = hs_slots.clone().try_acquire_owned() else {
            drop(raw);
            continue;
        };
        let (spec, state) = (spec.clone(), state.clone());
        tokio::spawn(async move {
            if let Err(e) = run_link(&spec, &state, raw, None, Some(permit)).await {
                // wrong tokens from scanners are not worth showing; real failures are
                let m = e.to_string();
                if !m.contains("bad record")
                    && !m.contains("bad hello")
                    && !m.contains("handshake timeout")
                {
                    state.set_err(format!("{}: {}", peer, m));
                }
            }
        });
    }
}

/// "a, b;c d" -> ["a", "b", "c", "d"]
fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect()
}

async fn dial_loop(spec: Spec, state: Arc<State>, n: u32) {
    // links start a little apart so they do not all hit the other side at once
    tokio::time::sleep(Duration::from_millis(150 * n as u64)).await;
    // several TLS names (wss / hq / h2) and Host headers (wss / h2): every link starts on a different
    // one, and a link that fails moves to the next combination. A link that worked keeps its name.
    let snis = if matches!(spec.transport.as_str(), "wss" | "hq" | "h2") {
        split_list(&spec.sni)
    } else {
        vec![]
    };
    let hosts = if matches!(spec.transport.as_str(), "wss" | "h2") {
        split_list(&spec.host)
    } else {
        vec![]
    };
    let mut attempt = n as usize;
    let mut wait = 1u64;
    loop {
        let t0 = now_ms();
        let remote = spec.remote.clone();
        let sni = if snis.is_empty() {
            spec.sni.clone()
        } else {
            snis[attempt % snis.len()].clone()
        };
        let host = if hosts.is_empty() {
            spec.host.clone()
        } else {
            hosts[(attempt / snis.len().max(1)) % hosts.len()].clone()
        };
        match link::dial(
            &spec.transport,
            &remote,
            &sni,
            &host,
            &spec.path,
            &spec.token,
            spec.frag,
            spec.game_opts(),
            n,
        )
        .await
        {
            Ok(raw) => match run_link(&spec, &state, raw, Some(n), None).await {
                Ok(()) => {}
                Err(e) => state.set_err(e),
            },
            Err(e) => state.set_err(format!("{}: {}", remote, e)),
        }
        // a link that lived for a while resets the back-off and keeps its address
        if now_ms().saturating_sub(t0) > 20_000 {
            wait = 1;
        } else {
            attempt += 1;
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(10);
    }
}

/// One measurement per probe tunnel; probes on one server run one after another so they do not
/// share the bandwidth and spoil each other's numbers.
static PROBE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Raw base ping between the two servers: no tunnel at all, the entry ICMP-pings the exit host.
/// Shows the network's own latency so one can see how much each tunnel adds on top.
async fn baseline_task(remote: String, state: Arc<State>) {
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(serde_json::json!({"done": false, "stage": "testing"}));
    let host = remote
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let r = match tokio::task::spawn_blocking(move || baseline_ping(&host)).await {
        Ok(v) => v,
        Err(e) => {
            serde_json::json!({"done": true, "failed": true, "baseline": true, "error": format!("baseline test failed: {}", e)})
        }
    };
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
}

fn baseline_ping(host: &str) -> serde_json::Value {
    use serde_json::json;
    // host is an IP or domain; ping runs without a shell, but keep it to safe characters anyway (3.85: and never
    // an option: no leading '-', and `--` before it)
    if host.is_empty()
        || host.starts_with('-')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".:-_".contains(c))
    {
        return json!({"done": true, "failed": true, "baseline": true, "error": "the exit server has no address set"});
    }
    let out = match std::process::Command::new("ping")
        .args(["-n", "-c", "6", "-w", "10", "--", host])
        .output()
    {
        Ok(o) => o,
        Err(_) => {
            return json!({"done": true, "failed": true, "baseline": true, "error": "ping is not installed on the entry server (apt install -y iputils-ping)"})
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    match parse_ping(&text) {
        Some((ms, loss)) => {
            let mtu = route_mtu(host);
            json!({"done": true, "baseline": true, "ping_ms": (ms * 10.0).round() / 10.0, "loss": loss, "path_mtu": mtu})
        }
        None => json!({"done": true, "failed": true, "baseline": true,
            "error": "the exit did not answer ICMP (ping may be blocked between the two servers)"}),
    }
}

/// The largest packet that passes the route to `host` whole (`path_mtu`, asked with ping): a tunnel that sends bigger
/// ones is cut where nothing tells it so, and then only small packets (ping, the handshake) get through. `host` is an
/// address or a name already checked (`baseline_ping`). None: ICMP does not pass
pub(super) fn route_mtu(host: &str) -> Option<u16> {
    path_mtu(host.contains(':'), |payload| {
        let n = payload.to_string();
        let args = ["-n", "-M", "do", "-s", &n, "-c", "2", "-w", "3", "--", host];
        parse_ping(&super::sys::run("ping", &args, 5).1).is_some_and(|(_, l)| l < 100.0)
    })
}

/// The route's MTU (IP packet bytes) from ICMP payloads that pass with "don't fragment": 1500 when a full
/// packet passes, else the largest found between 576 and 1500 (8-byte steps), None when even 576 does not
/// pass. `fits(payload)` sends one probe; IP + ICMP headers are 28 bytes (48 on IPv6).
pub fn path_mtu(v6: bool, fits: impl Fn(u16) -> bool) -> Option<u16> {
    let hdr: u16 = if v6 { 48 } else { 28 };
    if fits(1500 - hdr) {
        return Some(1500);
    }
    let (mut lo, mut hi) = (576 - hdr, 1500 - hdr);
    if !fits(lo) {
        return None;
    }
    // lo passes, hi does not
    while hi - lo > 8 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid
        } else {
            hi = mid
        }
    }
    Some(lo + hdr)
}

/// (avg RTT ms, packet-loss %) from `ping` output, or None when nothing came back.
fn parse_ping(text: &str) -> Option<(f64, f64)> {
    // "rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms" -> the avg (second number)
    let avg = text
        .lines()
        .find(|l| l.contains("min/avg/max"))
        .and_then(|l| l.split('=').nth(1))
        .and_then(|s| s.trim().split('/').nth(1))
        .and_then(|s| s.trim().parse::<f64>().ok())?;
    // "6 packets transmitted, 6 received, 0% packet loss"
    let loss = text
        .lines()
        .find(|l| l.contains("packet loss"))
        .and_then(|l| l.split(',').find(|p| p.contains("packet loss")))
        .and_then(|p| p.trim().split('%').next())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .unwrap_or(0.0);
    Some((avg, loss))
}

/// UDP flow id of the live quality check (the user flows stay under `users::USER_FLOWS`, the smart test uses
/// 0x7FFF_FF00)
const QUALITY_FLOW: u32 = 0x7FFF_FE00;
const _: () = assert!(super::users::USER_FLOWS <= QUALITY_FLOW);
/// how often the entry measures its tunnel
pub const QUALITY_EVERY: Duration = Duration::from_secs(60);

/// entry: once a minute, 20 small UDP packets through the tunnel to the exit's echo and back
/// (`probe::udp_quality`), so the panel sees loss, ping and jitter as a game would. A minute with no
/// link leaves no result (the tunnel's own up/down alert covers that).
async fn quality_task(state: Arc<State>) {
    // spread the tunnels of a server over the minute
    let first = 15 + rand::random::<u64>() % 45;
    tokio::time::sleep(Duration::from_secs(first)).await;
    loop {
        // measured on the UDP lane: the link the games use
        let r = match state.pick_lane(0, true) {
            Some(s) => tokio::time::timeout(
                Duration::from_secs(5),
                super::probe::udp_quality(&s, &state.shared, QUALITY_FLOW),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|mut v| {
                v["at"] = serde_json::json!(crate::util::now());
                v
            }),
            None => None,
        };
        *state.quality.lock().unwrap_or_else(|e| e.into_inner()) = r;
        tokio::time::sleep(QUALITY_EVERY).await;
    }
}

async fn probe_task(state: Arc<State>) {
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(serde_json::json!({"done": false, "stage": "connecting"}));
    // wait up to 20 s for the first link (the agents fetch their list every 5 s)
    let mut sess = None;
    for _ in 0..100 {
        if let Some(s) = state.pick(0) {
            sess = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let Some(s) = sess else {
        let e = state.err();
        *state.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(
            serde_json::json!({"done": true, "failed": true,
            "error": if e.is_empty() { "no connection (is the test port open in the firewall?)".to_string() } else { e }}),
        );
        return;
    };
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(serde_json::json!({"done": false, "stage": "waiting"}));
    let _g = PROBE_LOCK.lock().await;
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(serde_json::json!({"done": false, "stage": "testing"}));
    let r = super::probe::measure(s, state.shared.clone()).await;
    *state.probe.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
}

/// Keeps the running tunnels equal to the wanted list.
pub struct Manager {
    running: tokio::sync::Mutex<HashMap<String, Running>>,
}

impl Default for Manager {
    fn default() -> Self {
        Manager {
            running: tokio::sync::Mutex::new(HashMap::new()),
        }
    }
}

impl Manager {
    /// Makes the running tunnels those of `specs`: a new one starts, one that is gone stops, one that changed starts
    /// again. A new name alone changes nothing for the users on it.
    pub async fn apply(&self, specs: Vec<Spec>) {
        // AmneziaWG interfaces are not engine links: they are handed to the awg worker
        let (aw, specs): (Vec<Spec>, Vec<Spec>) = specs.into_iter().partition(|s| s.awg.is_some());
        super::awg::set_desired(aw.into_iter().filter_map(|s| s.awg).collect());
        let (fw, specs): (Vec<Spec>, Vec<Spec>) = specs.into_iter().partition(|s| s.fwd.is_some());
        super::kfwd::set_desired(fw.into_iter().filter_map(|s| s.fwd).collect());
        let mut run = self.running.lock().await;
        let keys: Vec<String> = run.keys().cloned().collect();
        for k in keys {
            let wanted = specs.iter().find(|s| s.id == k);
            match (run.get_mut(&k), wanted) {
                (Some(r), Some(s)) if r.spec.runs_as(s) => r.spec.name.clone_from(&s.name),
                _ => {
                    if let Some(r) = run.remove(&k) {
                        eprintln!("tunnel {}: stopped", k);
                        r.stop().await;
                    }
                }
            }
        }
        for s in specs {
            if s.id.is_empty() || run.contains_key(&s.id) {
                continue;
            }
            eprintln!(
                "tunnel {} ({}): starting as {} over {}",
                s.name, s.id, s.role, s.transport
            );
            run.insert(s.id.clone(), Running::start(s));
        }
    }

    /// The program ends (a restart, an update): every link says so to its other end, which then makes a new one
    /// at once instead of waiting out the silence. The kernel tunnels stay as they are.
    pub async fn leave(&self) {
        let gone: Vec<Running> = self.running.lock().await.drain().map(|(_, r)| r).collect();
        let mut all = tokio::task::JoinSet::new();
        for r in gone {
            all.spawn(r.stop());
        }
        while let Some(r) = all.join_next().await {
            if let Err(e) = r {
                eprintln!("tunnels: stopping: {}", e);
            }
        }
    }

    /// Looks at the kernel tunnels again: an interface or a rule another program removed is put back, a failed
    /// install or a name that did not resolve is tried again. Returns at once; the workers decide how often
    /// they really look (every 15 to 20 s). The engine's own links need none of this: they reconnect themselves.
    pub fn tend(&self) {
        super::awg::tend();
        super::kfwd::tend();
    }

    pub async fn statuses(&self) -> Vec<Status> {
        let mut v: Vec<Status> = self
            .running
            .lock()
            .await
            .values()
            .map(|r| r.status())
            .collect();
        v.extend(
            tokio::task::spawn_blocking(super::awg::statuses)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("tunnel: awg statuses: {}", e);
                    vec![]
                }),
        );
        // 3.85: kfwd reads iptables counters: off the async workers like the others
        v.extend(
            tokio::task::spawn_blocking(super::kfwd::statuses)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("tunnel: kfwd statuses: {}", e);
                    vec![]
                }),
        );
        v
    }
}

#[cfg(test)]
mod baseline_tests {
    use super::parse_ping;

    #[test]
    fn reads_avg_and_loss() {
        let ok = "PING 1.2.3.4 (1.2.3.4) 56(84) bytes of data.\n\
            64 bytes from 1.2.3.4: icmp_seq=1 ttl=52 time=41.2 ms\n\
            \n--- 1.2.3.4 ping statistics ---\n\
            6 packets transmitted, 6 received, 0% packet loss, time 5007ms\n\
            rtt min/avg/max/mdev = 40.1/42.3/45.0/1.2 ms\n";
        assert_eq!(parse_ping(ok), Some((42.3, 0.0)));

        let lossy = "--- h ping statistics ---\n\
            6 packets transmitted, 3 received, 50% packet loss, time 5010ms\n\
            rtt min/avg/max/mdev = 90.0/95.5/101.0/4.0 ms\n";
        assert_eq!(parse_ping(lossy), Some((95.5, 50.0)));

        let dead = "6 packets transmitted, 0 received, 100% packet loss, time 5100ms\n";
        assert_eq!(parse_ping(dead), None);
    }
}

#[cfg(test)]
mod path_mtu_tests {
    #[test]
    fn the_route_mtu_is_found() {
        assert_eq!(super::path_mtu(false, |_| true), Some(1500));
        assert_eq!(super::path_mtu(false, |_| false), None);
        // a route that passes 1420-byte packets: found within 8 bytes, never above
        let m = super::path_mtu(false, |p| p + 28 <= 1420).unwrap();
        assert!(m <= 1420 && m > 1420 - 8, "{}", m);
        let m = super::path_mtu(false, |p| p + 28 <= 1280).unwrap();
        assert!(m <= 1280 && m > 1272, "{}", m);
        // IPv6 headers are 48 bytes: the same route gives the same MTU, not 20 bytes too many
        let m = super::path_mtu(true, |p| p + 48 <= 1420).unwrap();
        assert!(m <= 1420 && m > 1420 - 8, "{}", m);
    }
}
