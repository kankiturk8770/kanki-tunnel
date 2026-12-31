//! The wire contract of API v1, shared by the controller, the agent and (as JSON) the panel:
//! request signing for agents, the sync payloads and the tunnel model with its validation.
use crate::tunnel::awg::AwgCfg;
use crate::tunnel::engine::{parse_ports, Spec, Status, MAX_LINKS, TRANSPORTS};
use crate::tunnel::kfwd::FwdCfg;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The version every part reports (controller, agent)
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Agent request headers
pub const H_AGENT: &str = "x-kanki-agent";
pub const H_TS: &str = "x-kanki-ts";
pub const H_NONCE: &str = "x-kanki-nonce";
pub const H_SIG: &str = "x-kanki-sig";

/// A signed request is accepted this many seconds around the controller's clock
pub const SIG_WINDOW_SECS: i64 = 60;
/// What the controller tells an agent whose request is outside that window (the agent knows its clock is wrong by it)
pub const CLOCK_ERROR: &str = "the request's time is too far from the controller's clock";
/// Largest request body the controller reads (a sync with every status of a busy agent fits easily)
pub const MAX_BODY: usize = 1 << 20;
/// Longest name of an agent or a tunnel
pub const MAX_NAME: usize = 64;
/// Most forwarded port entries in one list of a tunnel
pub const MAX_PORTS: usize = 64;
/// How long a join token stays valid by default
pub const JOIN_TTL_SECS: i64 = 24 * 3600;

type HmacSha256 = Hmac<Sha256>;

fn hmac_of(key: &[u8]) -> HmacSha256 {
    // HMAC pads a key shorter than its 64-byte block and hashes a longer one: a 32-byte digest key
    // is always taken whole
    let k: [u8; 32] = Sha256::digest(key).into();
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&k);
    <HmacSha256 as hmac::digest::KeyInit>::new(&block.into())
}

/// HMAC-SHA256 of `msg` under `key`, hex
pub fn mac_hex(key: &[u8], msg: &[u8]) -> String {
    let mut m = hmac_of(key);
    m.update(msg);
    hex::encode(m.finalize().into_bytes())
}

/// Compares a hex MAC in constant time
pub fn mac_ok(key: &[u8], msg: &[u8], given_hex: &str) -> bool {
    let Ok(given) = hex::decode(given_hex) else {
        return false;
    };
    let mut m = hmac_of(key);
    m.update(msg);
    m.verify_slice(&given).is_ok()
}

/// What an agent signs: method, path, time, nonce and the body's hash
pub fn sig_message(method: &str, path: &str, ts: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "kanki-tunnel-v1\n{}\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        nonce,
        hex::encode(Sha256::digest(body))
    )
    .into_bytes()
}

/// Ids of agents and tunnels: 1..=32 of [a-z0-9-], not starting with '-'
pub fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A display name: 1..=MAX_NAME characters, no control characters
pub fn name_ok(s: &str) -> bool {
    let n = s.chars().count();
    n > 0 && n <= MAX_NAME && !s.chars().any(|c| c.is_control())
}

/// A host name or an IP address (what is dialed or written in a TLS hello)
pub fn host_ok(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

/// A list of host names, comma separated (SNI / Host may name several)
fn hosts_ok(s: &str) -> bool {
    s.split(',').map(|x| x.trim()).all(host_ok)
}

/// Every entry is "443", "8443:443" or a range "4000-4010" (at most 512 ports), and none is 0
fn ports_ok(list: &[String]) -> bool {
    list.len() <= MAX_PORTS
        && list.iter().all(|e| {
            let one = e.matches(':').count() + e.matches('-').count() <= 1;
            one && !e.is_empty()
                && e.bytes()
                    .all(|c| c.is_ascii_digit() || c == b':' || c == b'-')
                && !parse_ports(std::slice::from_ref(e)).is_empty()
        })
}

/// FEC of the game transport: "" | "off" | "auto" | "D:P" with 1..=16 data and 0..=8 parity
pub fn fec_ok(f: &str) -> bool {
    match f {
        "" | "off" | "auto" => true,
        _ => f
            .split_once(':')
            .and_then(|(d, p)| Some((d.parse::<u8>().ok()?, p.parse::<u8>().ok()?)))
            .is_some_and(|(d, p)| (1..=16).contains(&d) && p <= 8),
    }
}

/// The kinds of tunnel
pub const KINDS: &[&str] = &["link", "awg", "fwd"];

/// A tunnel as the controller keeps it. `token` and the AmneziaWG private keys are made by the
/// controller and never leave it except to the two agents of the tunnel.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Tunnel {
    pub id: String,
    pub name: String,
    /// agent ids of the two ends
    pub entry: String,
    pub exit: String,
    /// "link" (a Kanki link carrying forwarded ports) | "awg" (an AmneziaWG interface) | "fwd" (kernel NAT / GRE)
    pub kind: String,
    /// "reverse" (the exit dials the entry) | "direct" (the entry dials the exit)
    pub mode: String,
    /// one of `TRANSPORTS` (link; awg with `wrap`)
    pub transport: String,
    /// the tunnel's own port on the listening side (link)
    pub port: u16,
    pub conns: u32,
    pub token: String,
    /// forwarded ports "443" or "8443:443" (entry port : exit port)
    pub tcp: Vec<String>,
    pub udp: Vec<String>,
    /// exit: where the forwarded ports go (empty = 127.0.0.1)
    pub target: String,
    pub sni: String,
    pub host: String,
    pub path: String,
    /// the address the dialer uses for the listening side (empty = the listening agent's address)
    pub dial: String,
    /// entry: the IP the forwarded ports listen on (empty = every address; 127.0.0.1 = this machine only)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind: String,
    pub frag: bool,
    pub fec: String,
    pub dup: bool,
    pub enabled: bool,
    pub created: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgCfg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwd: Option<FwdCfg>,
}

/// What the admin API takes to create or change a tunnel (unknown fields are refused)
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelInput {
    pub name: String,
    pub entry: String,
    pub exit: String,
    pub kind: String,
    pub mode: String,
    pub transport: String,
    pub port: u16,
    pub conns: u32,
    pub tcp: Vec<String>,
    pub udp: Vec<String>,
    pub target: String,
    pub sni: String,
    pub host: String,
    pub path: String,
    pub dial: String,
    pub bind: String,
    pub frag: bool,
    pub fec: String,
    pub dup: bool,
    pub enabled: Option<bool>,
    pub awg: Option<AwgInput>,
    pub fwd: Option<FwdCfg>,
}

/// The AmneziaWG settings an admin chooses (keys and numbers are made by the controller)
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AwgInput {
    pub port: u16,
    pub profile: String,
    pub mtu: u16,
    pub keepalive: u16,
    pub wrap: bool,
    pub wrap_port: u16,
    pub lockdown: bool,
    pub nat_exit: bool,
    pub routes: Vec<String>,
    pub src_routes: Vec<String>,
    pub fwd_tcp: Vec<String>,
    pub fwd_udp: Vec<String>,
    pub fwd_target: String,
    pub regen_keys: bool,
}

impl Tunnel {
    /// The side that listens: the entry in reverse mode, the exit in direct mode
    pub fn listener(&self) -> &str {
        if self.mode == "direct" {
            &self.exit
        } else {
            &self.entry
        }
    }

    /// Checks what a tunnel can be on its own (the agents and port clashes are checked by the controller)
    pub fn check(&self) -> Result<(), String> {
        if !id_ok(&self.id) {
            return Err("bad tunnel id".into());
        }
        if !name_ok(&self.name) {
            return Err(format!("the name must be 1..={} characters", MAX_NAME));
        }
        if !id_ok(&self.entry) || !id_ok(&self.exit) {
            return Err("entry and exit must be agent ids".into());
        }
        if self.entry == self.exit {
            return Err("entry and exit must be two different agents".into());
        }
        if !KINDS.contains(&self.kind.as_str()) {
            return Err(format!("kind must be one of {}", KINDS.join(", ")));
        }
        if self.mode != "reverse" && self.mode != "direct" {
            return Err("mode must be reverse or direct".into());
        }
        if !ports_ok(&self.tcp) || !ports_ok(&self.udp) {
            return Err(format!(
                "forwarded ports are \"443\" or \"8443:443\", at most {} each",
                MAX_PORTS
            ));
        }
        if !self.target.is_empty() && !host_ok(&self.target) {
            return Err("target must be a host name or an IP address".into());
        }
        if !self.dial.is_empty() && !host_ok(&self.dial) {
            return Err("dial must be a host name or an IP address".into());
        }
        if !self.bind.is_empty() && self.bind.parse::<std::net::IpAddr>().is_err() {
            return Err(
                "bind must be empty or an IP address (127.0.0.1 = this machine only)".into(),
            );
        }
        match self.kind.as_str() {
            "link" => self.check_link(),
            "awg" => self.check_awg(),
            _ => self.check_fwd(),
        }
    }

    fn check_link(&self) -> Result<(), String> {
        if !TRANSPORTS.contains(&self.transport.as_str()) {
            return Err(format!(
                "transport must be one of {}",
                TRANSPORTS.join(", ")
            ));
        }
        if self.port == 0 {
            return Err("the tunnel port is required".into());
        }
        if self.conns > MAX_LINKS {
            return Err(format!("conns is 0..={}", MAX_LINKS));
        }
        if self.token.len() < 16 {
            return Err("the tunnel token is too short".into());
        }
        if self.tcp.is_empty() && self.udp.is_empty() {
            return Err("a link carries at least one forwarded port".into());
        }
        if !self.sni.is_empty() && !hosts_ok(&self.sni) {
            return Err("sni must be host names, comma separated".into());
        }
        if !self.host.is_empty() && !hosts_ok(&self.host) {
            return Err("host must be host names, comma separated".into());
        }
        if self.path.len() > 128
            || (!self.path.is_empty()
                && !self.path.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'/' | b'-' | b'_' | b'.' | b'~')
                }))
        {
            return Err("path is up to 128 of [A-Za-z0-9/-_.~]".into());
        }
        if !fec_ok(&self.fec) {
            return Err("fec is \"\", off, auto or D:P".into());
        }
        if self.awg.is_some() || self.fwd.is_some() {
            return Err("a link has no awg or fwd part".into());
        }
        Ok(())
    }

    fn check_awg(&self) -> Result<(), String> {
        let Some(a) = &self.awg else {
            return Err("an awg tunnel needs its awg part".into());
        };
        if a.port == 0 {
            return Err("the AmneziaWG port is required".into());
        }
        if a.n == 0 || a.entry_priv.is_empty() || a.exit_priv.is_empty() {
            return Err("the AmneziaWG keys are missing".into());
        }
        if !ports_ok(&a.fwd_tcp) || !ports_ok(&a.fwd_udp) {
            return Err("AmneziaWG forwarded ports are \"443\" or \"8443:443\"".into());
        }
        if a.wrap {
            if !TRANSPORTS.contains(&self.transport.as_str()) {
                return Err(format!(
                    "a wrapped AmneziaWG link takes a transport: {}",
                    TRANSPORTS.join(", ")
                ));
            }
            if self.port == 0 || self.token.len() < 16 {
                return Err("a wrapped AmneziaWG link needs its tunnel port".into());
            }
            if a.wrap_port == 0 || a.wrap_port == a.port {
                return Err(
                    "the wrapper's local port must be set and differ from the AmneziaWG port"
                        .into(),
                );
            }
        }
        if self.fwd.is_some() {
            return Err("an awg tunnel has no fwd part".into());
        }
        Ok(())
    }

    fn check_fwd(&self) -> Result<(), String> {
        let Some(f) = &self.fwd else {
            return Err("a fwd tunnel needs its fwd part".into());
        };
        if f.mode != "nat" && f.mode != "gre" {
            return Err("fwd mode is nat or gre".into());
        }
        if f.gre() && f.n == 0 {
            return Err("a GRE link needs its number".into());
        }
        if self.tcp.is_empty() && self.udp.is_empty() {
            return Err("a kernel forward carries at least one port".into());
        }
        if self.awg.is_some() {
            return Err("a fwd tunnel has no awg part".into());
        }
        Ok(())
    }

    /// (agent, port, udp) this tunnel takes on its agents: the tunnel's own port on the listener and the
    /// forwarded ports on the entry. An AmneziaWG interface binds its port on both ends, whichever dials, and with
    /// `wrap` the link beside it takes a port of its own on the listener and one on the entry. Two enabled tunnels must
    /// never take the same one.
    pub fn needs(&self) -> Vec<(String, u16, bool)> {
        let mut v = vec![];
        let on_entry = |v: &mut Vec<(String, u16, bool)>, tcp: &[String], udp: &[String]| {
            for (a, _) in parse_ports(tcp) {
                v.push((self.entry.clone(), a, false));
            }
            for (a, _) in parse_ports(udp) {
                v.push((self.entry.clone(), a, true));
            }
        };
        match self.kind.as_str() {
            "awg" => {
                if let Some(a) = &self.awg {
                    v.push((self.entry.clone(), a.port, true));
                    v.push((self.exit.clone(), a.port, true));
                    if a.wrap {
                        for p in link_protos(&self.transport) {
                            v.push((self.listener().to_string(), self.port, *p));
                        }
                        v.push((self.entry.clone(), a.wrap_port, true));
                    }
                    on_entry(&mut v, &a.fwd_tcp, &a.fwd_udp);
                }
            }
            "fwd" => on_entry(&mut v, &self.tcp, &self.udp),
            _ => {
                for p in link_protos(&self.transport) {
                    v.push((self.listener().to_string(), self.port, *p));
                }
                on_entry(&mut v, &self.tcp, &self.udp);
            }
        }
        v
    }

    /// The ports this tunnel brings from its entry to its exit: (TCP, UDP), each (entry port, exit port).
    /// An AmneziaWG link carries the ports it forwards into itself (not those sent on to another target); a
    /// layer-3 link without forwarded ports carries none of its own.
    pub fn carries(&self) -> (PortMap, PortMap) {
        match self.kind.as_str() {
            "awg" => match &self.awg {
                Some(a) if a.fwd_target.trim().is_empty() => {
                    (parse_ports(&a.fwd_tcp), parse_ports(&a.fwd_udp))
                }
                _ => (vec![], vec![]),
            },
            _ => (parse_ports(&self.tcp), parse_ports(&self.udp)),
        }
    }

    /// The tunnel as the API shows it: the token and the private keys are left out; `needs` (agent, port,
    /// udp) and `carries` ({tcp, udp}: [entry port, exit port]) are worked out here so readers never parse ports
    pub fn public(&self) -> serde_json::Value {
        let mut t = self.clone();
        t.token = String::new();
        if let Some(a) = t.awg.as_mut() {
            a.entry_priv = String::new();
            a.exit_priv = String::new();
            a.psk = String::new();
        }
        let mut v = serde_json::to_value(&t).unwrap_or(serde_json::Value::Null);
        let (tcp, udp) = self.carries();
        v["needs"] = serde_json::json!(self.needs());
        v["carries"] = serde_json::json!({ "tcp": tcp, "udp": udp });
        v
    }
}

/// (entry port, exit port) pairs
pub type PortMap = Vec<(u16, u16)>;

/// The protocols a link's own port uses (true = UDP): kcp, hq and game run over UDP; faketcp's
/// packets are TCP on the wire
pub fn link_protos(transport: &str) -> &'static [bool] {
    match transport {
        "kcp" | "hq" | "game" => &[true],
        _ => &[false],
    }
}

/// An agent's report and question (POST /v1/agent/sync)
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SyncRequest {
    pub version: String,
    pub statuses: Vec<Status>,
}

/// The controller's answer: the tunnels this agent runs now
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SyncResponse {
    pub specs: Vec<Spec>,
    /// seconds until the next sync
    pub every: u64,
}

/// POST /v1/enroll
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EnrollRequest {
    pub join: String,
    pub version: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct EnrollResponse {
    pub id: String,
    pub secret: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_bind_every_part_of_the_request() {
        let key = b"agent-secret";
        let m = sig_message("POST", "/v1/agent/sync", 100, "n1", b"{}");
        let sig = mac_hex(key, &m);
        assert!(mac_ok(key, &m, &sig));
        assert!(!mac_ok(b"other", &m, &sig));
        for other in [
            sig_message("GET", "/v1/agent/sync", 100, "n1", b"{}"),
            sig_message("POST", "/v1/agents", 100, "n1", b"{}"),
            sig_message("POST", "/v1/agent/sync", 101, "n1", b"{}"),
            sig_message("POST", "/v1/agent/sync", 100, "n2", b"{}"),
            sig_message("POST", "/v1/agent/sync", 100, "n1", b"{ }"),
        ] {
            assert!(!mac_ok(key, &other, &sig));
        }
        assert!(!mac_ok(key, &m, "zz"));
        assert!(!mac_ok(key, &m, ""));
    }

    type Breaker = Box<dyn Fn(&mut Tunnel)>;

    fn link() -> Tunnel {
        Tunnel {
            id: "t1".into(),
            name: "IR1-DE".into(),
            entry: "ir1".into(),
            exit: "de1".into(),
            kind: "link".into(),
            mode: "reverse".into(),
            transport: "hq".into(),
            port: 20000,
            conns: 2,
            token: "0123456789abcdef0123".into(),
            udp: vec!["51820".into()],
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn tunnels_are_checked_at_the_boundary() {
        assert_eq!(link().check(), Ok(()));
        let bad: Vec<Breaker> = vec![
            Box::new(|t| t.transport = "tcpmux".into()),
            Box::new(|t| t.transport = "quic".into()),
            Box::new(|t| t.transport = "cdn".into()),
            Box::new(|t| t.exit = "ir1".into()),
            Box::new(|t| t.entry = "../x".into()),
            Box::new(|t| t.port = 0),
            Box::new(|t| t.conns = 17),
            Box::new(|t| t.token = "short".into()),
            Box::new(|t| t.udp = vec!["0".into()]),
            Box::new(|t| t.udp = vec!["70000".into()]),
            Box::new(|t| t.udp = vec!["1;rm".into()]),
            Box::new(|t| t.udp = vec![]),
            Box::new(|t| t.sni = "a b".into()),
            Box::new(|t| t.target = "$(id)".into()),
            Box::new(|t| t.path = "/a b".into()),
            Box::new(|t| t.fec = "99:1".into()),
            Box::new(|t| t.mode = "both".into()),
            Box::new(|t| t.name = String::new()),
            Box::new(|t| t.name = "x".repeat(65)),
            Box::new(|t| t.kind = "hy2".into()),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut t = link();
            f(&mut t);
            assert!(t.check().is_err(), "case {} passed: {:?}", i, t);
        }
    }

    #[test]
    fn a_tunnel_takes_its_port_on_the_listener_and_its_ports_on_the_entry() {
        let t = link();
        assert_eq!(
            t.needs(),
            vec![
                ("ir1".to_string(), 20000, true),
                ("ir1".to_string(), 51820, true)
            ]
        );
        let mut d = link();
        d.mode = "direct".into();
        d.transport = "faketcp".into();
        assert_eq!(
            d.needs(),
            vec![
                ("de1".to_string(), 20000, false),
                ("ir1".to_string(), 51820, true)
            ]
        );
    }

    #[test]
    fn the_public_view_hides_secrets() {
        let mut t = link();
        t.kind = "awg".into();
        t.awg = Some(AwgCfg {
            entry_priv: "priv-a".into(),
            exit_priv: "priv-b".into(),
            psk: "psk".into(),
            entry_pub: "pub-a".into(),
            ..Default::default()
        });
        let v = t.public().to_string();
        for s in [
            "priv-a",
            "priv-b",
            "\"psk\":\"psk\"",
            "0123456789abcdef0123",
        ] {
            assert!(!v.contains(s), "{} leaked: {}", s, v);
        }
        assert!(v.contains("pub-a"));
    }

    /// readers get the ports a tunnel holds and carries without parsing port lists themselves
    #[test]
    fn the_public_view_says_what_a_tunnel_carries() {
        let mut t = link();
        t.tcp = vec!["8443:443".into()];
        let v = t.public();
        assert_eq!(v["carries"]["tcp"], serde_json::json!([[8443, 443]]));
        assert_eq!(v["carries"]["udp"], serde_json::json!([[51820, 51820]]));
        // reverse over hq: the entry listens on UDP 20000 and opens the forwarded ports
        let needs = v["needs"].as_array().cloned().unwrap_or_default();
        assert!(needs.contains(&serde_json::json!(["ir1", 20000, true])));
        assert!(needs.contains(&serde_json::json!(["ir1", 8443, false])));
        // an AmneziaWG link that sends its ports on to another target carries none to its exit
        t.kind = "awg".into();
        t.awg = Some(AwgCfg {
            fwd_tcp: vec!["443".into()],
            fwd_target: "10.0.0.9".into(),
            ..Default::default()
        });
        assert_eq!(t.carries(), (vec![], vec![]));
    }
}
