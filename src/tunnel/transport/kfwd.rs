//! Direct tunnel: the kernel moves the packets, no program in the way, nothing added to them.
//!
//! Two modes, both made only of `iptables` and `ip` rules on the servers:
//!   - `nat`: the entry forwards its ports straight to the exit's address (DNAT + MASQUERADE). Zero bytes
//!     added, zero copies in user space; needs the entry to reach the exit's address (Iran → abroad).
//!   - `gre`: a GRE link between the two servers (kernel, 24 bytes a packet, no encryption), the entry
//!     forwards its ports into the link. For when the exit's ports are filtered but GRE passes.
//!
//! Every rule lives in chains of its own (`KFWD-*`), rebuilt as a whole when the wanted tunnels change,
//! so a tunnel that goes leaves nothing behind. Commands run without a shell, with values checked here.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const GRE_PREFIX: &str = "kfg";
/// What GRE puts in front of a packet: its own IPv4 header (20) and 4 bytes
const GRE_HEAD: u16 = 24;
/// The link's MTU while the route's is not known (ICMP does not pass, or was not asked yet): fits a route of 1444
const GRE_MTU: u16 = 1420;
/// ... and its limits: a route of 1280 (less is an answer that cannot be right) and one of 1500
const GRE_MTU_MIN: u16 = 1256;
const GRE_MTU_MAX: u16 = 1476;
/// How long a measured route is believed, and one that did not answer is left alone
const ROUTE_FOR: Duration = Duration::from_secs(3600);
const ROUTE_RETRY: Duration = Duration::from_secs(600);
const CHAINS: &[(&str, &str, &str)] = &[
    // (table, our chain, the built-in chain it hangs from)
    ("nat", "KFWD-PRE", "PREROUTING"),
    ("nat", "KFWD-POST", "POSTROUTING"),
    ("filter", "KFWD-FWD", "FORWARD"),
    ("filter", "KFWD-IN", "INPUT"),
    ("mangle", "KFWD-MSS", "FORWARD"),
];

// ------------------------------------------------------------------ what the panel stores

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct FwdCfg {
    /// "nat" (straight to the exit's address) | "gre" (through a GRE link)
    pub mode: String,
    /// gre: the link uses 10.89.N.0/30 (entry .1, exit .2)
    pub n: u8,
}

impl FwdCfg {
    pub fn gre(&self) -> bool {
        self.mode == "gre"
    }
    pub fn entry_ip(&self) -> String {
        format!("10.89.{}.1", self.n)
    }
    pub fn exit_ip(&self) -> String {
        format!("10.89.{}.2", self.n)
    }
}

// ------------------------------------------------------------------ what an agent gets

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct FwdSpec {
    pub tid: String,
    /// "entry" | "exit"
    pub role: String,
    /// "nat" | "gre"
    pub mode: String,
    /// the other server's address (IPv4 or a name; the agent resolves it)
    pub peer: String,
    pub n: u8,
    /// entry: forwarded ports "443" or "8443:443"
    pub tcp: Vec<String>,
    pub udp: Vec<String>,
    /// where the ports go (empty = the exit itself)
    pub target: String,
}

impl FwdSpec {
    pub fn gre(&self) -> bool {
        self.mode == "gre"
    }
    fn iface(&self) -> String {
        format!("{}{}", GRE_PREFIX, self.n)
    }
    fn own_ip(&self) -> String {
        format!(
            "10.89.{}.{}",
            self.n,
            if self.role == "entry" { 1 } else { 2 }
        )
    }
    fn peer_inner(&self) -> String {
        format!(
            "10.89.{}.{}",
            self.n,
            if self.role == "entry" { 2 } else { 1 }
        )
    }
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// the other server's IPv4 (a name is looked up; an IPv6-only name is not usable here)
pub(crate) fn resolve(h: &str) -> Option<Ipv4Addr> {
    let h = h.trim().trim_start_matches('[').trim_end_matches(']');
    let h = h
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
        .map(|(a, _)| a)
        .unwrap_or(h);
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if !host_ok(h) {
        return None;
    }
    (h, 0).to_socket_addrs().ok()?.find_map(|a| match a.ip() {
        std::net::IpAddr::V4(v) => Some(v),
        _ => None,
    })
}

/// A tunnel whose values may go into the commands. 3.85: the exit of a nat tunnel needs no address of the entry
/// (it may have none yet: it was dropped, and its rules with it)
fn usable(w: &FwdSpec) -> bool {
    let shape = matches!(w.mode.as_str(), "nat" | "gre")
        && matches!(w.role.as_str(), "entry" | "exit")
        && (!w.gre() || (1..=250).contains(&w.n));
    let p = w.peer.trim();
    let peer = (w.mode == "nat" && w.role == "exit" && p.is_empty())
        || p.parse::<Ipv4Addr>().is_ok()
        || host_ok(
            p.trim_start_matches('[')
                .trim_end_matches(']')
                .rsplit_once(':')
                .map(|x| x.0)
                .unwrap_or(p),
        );
    shape && peer
}

/// One `iptables` call: (table, arguments)
type Rule = (&'static str, Vec<String>);

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// The rules of one tunnel on this server, given the other server's IPv4. Pure: the tests read it.
pub fn rules(w: &FwdSpec, peer: Ipv4Addr) -> Vec<Rule> {
    let mut out: Vec<Rule> = vec![];
    let peer = peer.to_string();
    if w.gre() {
        // GRE packets of the other server only
        out.push((
            "filter",
            s(&["-A", "KFWD-IN", "-p", "gre", "-s", &peer, "-j", "ACCEPT"]),
        ));
        // 3.85: what comes in through the link reaches this server only on the forwarded ports (the exit, when they
        // end here) and as ping and replies; the rest is dropped (the other end reached SSH, the panel and the agent)
        let i = w.iface();
        out.push((
            "filter",
            s(&[
                "-A",
                "KFWD-IN",
                "-i",
                &i,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]),
        ));
        out.push((
            "filter",
            s(&[
                "-A",
                "KFWD-IN",
                "-i",
                &i,
                "-p",
                "icmp",
                "--icmp-type",
                "echo-request",
                "-j",
                "ACCEPT",
            ]),
        ));
        if w.role == "exit" && w.target.trim().parse::<Ipv4Addr>().is_err() {
            for (proto, list) in [("tcp", &w.tcp), ("udp", &w.udp)] {
                let mut ports: Vec<u16> = crate::tunnel::engine::parse_ports(list)
                    .into_iter()
                    .map(|p| p.1)
                    .collect();
                ports.sort_unstable();
                ports.dedup();
                for p in ports {
                    out.push((
                        "filter",
                        s(&[
                            "-A",
                            "KFWD-IN",
                            "-i",
                            &i,
                            "-p",
                            proto,
                            "--dport",
                            &p.to_string(),
                            "-j",
                            "ACCEPT",
                        ]),
                    ));
                }
            }
        }
        out.push(("filter", s(&["-A", "KFWD-IN", "-i", &i, "-j", "DROP"])));
        // TCP through the link: segments that fit its MTU, never a black hole. Both ways: the end that answers
        // may be the one that sends the big ones
        for way in ["-o", "-i"] {
            out.push((
                "mangle",
                s(&[
                    "-A",
                    "KFWD-MSS",
                    way,
                    &w.iface(),
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,RST",
                    "SYN",
                    "-j",
                    "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ]),
            ));
        }
    }
    let target = w.target.trim().parse::<Ipv4Addr>().ok();
    if w.role == "exit" {
        // gre with a target beyond the exit: what came through the link goes on from here
        if let (true, Some(t)) = (w.gre(), target) {
            let t = t.to_string();
            let net = format!("10.89.{}.0/30", w.n);
            out.push((
                "filter",
                s(&["-A", "KFWD-FWD", "-i", &w.iface(), "-d", &t, "-j", "ACCEPT"]),
            ));
            out.push((
                "filter",
                s(&[
                    "-A",
                    "KFWD-FWD",
                    "-o",
                    &w.iface(),
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ]),
            ));
            out.push((
                "nat",
                s(&["-A", "KFWD-POST", "-s", &net, "-d", &t, "-j", "MASQUERADE"]),
            ));
        }
        return out;
    }
    // the entry: its ports to the exit (its address, or its end of the link), or the target
    let dest = match (target, w.gre()) {
        (Some(t), _) => t.to_string(),
        (None, true) => w.peer_inner(),
        (None, false) => peer.clone(),
    };
    // (3.63) what passes, both ways: counted first (no target), by the port the users came to
    let tag: String = w
        .tid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(24)
        .collect();
    for (proto, list) in [("tcp", &w.tcp), ("udp", &w.udp)] {
        for (a, _) in crate::tunnel::engine::parse_ports(list) {
            for (dir, way) in [("ORIGINAL", "up"), ("REPLY", "down")] {
                out.push((
                    "filter",
                    s(&[
                        "-A",
                        "KFWD-FWD",
                        "-p",
                        proto,
                        "-m",
                        "conntrack",
                        "--ctorigdstport",
                        &a.to_string(),
                        "--ctdir",
                        dir,
                        "-m",
                        "comment",
                        "--comment",
                        &format!("kf:{}:{}", tag, way),
                    ]),
                ));
            }
        }
    }
    for (proto, list) in [("tcp", &w.tcp), ("udp", &w.udp)] {
        for (a, b) in crate::tunnel::engine::parse_ports(list) {
            let (a, b) = (a.to_string(), b.to_string());
            out.push((
                "nat",
                s(&[
                    "-A",
                    "KFWD-PRE",
                    "-p",
                    proto,
                    "--dport",
                    &a,
                    "-m",
                    "addrtype",
                    "--dst-type",
                    "LOCAL",
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &format!("{}:{}", dest, b),
                ]),
            ));
            out.push((
                "filter",
                s(&[
                    "-A", "KFWD-FWD", "-p", proto, "-d", &dest, "--dport", &b, "-j", "ACCEPT",
                ]),
            ));
            // the exit answers this server, which hands the answer back to the user
            if w.gre() && target.is_none() {
                out.push((
                    "nat",
                    s(&[
                        "-A",
                        "KFWD-POST",
                        "-o",
                        &w.iface(),
                        "-p",
                        proto,
                        "-d",
                        &dest,
                        "--dport",
                        &b,
                        "-j",
                        "SNAT",
                        "--to-source",
                        &w.own_ip(),
                    ]),
                ));
            } else {
                out.push((
                    "nat",
                    s(&[
                        "-A",
                        "KFWD-POST",
                        "-p",
                        proto,
                        "-d",
                        &dest,
                        "--dport",
                        &b,
                        "-j",
                        "MASQUERADE",
                    ]),
                ));
            }
        }
    }
    if !w.tcp.is_empty() || !w.udp.is_empty() {
        out.push((
            "filter",
            s(&[
                "-A",
                "KFWD-FWD",
                "-d",
                &dest,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]),
        ));
        out.push((
            "filter",
            s(&[
                "-A",
                "KFWD-FWD",
                "-s",
                &dest,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]),
        ));
    }
    if w.gre() {
        // 4.3.3: only answers come out of the link here; the exit starts nothing towards the networks behind this server
        let i = w.iface();
        let answers = "RELATED,ESTABLISHED";
        out.push((
            "filter",
            s(&[
                "-A",
                "KFWD-FWD",
                "-i",
                &i,
                "-m",
                "conntrack",
                "--ctstate",
                answers,
                "-j",
                "ACCEPT",
            ]),
        ));
        out.push(("filter", s(&["-A", "KFWD-FWD", "-i", &i, "-j", "DROP"])));
    }
    if let (true, Some(t)) = (w.gre(), target) {
        // a target beyond the exit is reached through the link
        out.push(("route", vec![t.to_string()]));
    }
    out
}

// ------------------------------------------------------------------ running it

#[derive(Default)]
struct Shared {
    want: Vec<FwdSpec>,
    applied: Option<Vec<FwdSpec>>,
    stamp: Option<Instant>,
    errors: HashMap<String, String>,
    rtt: HashMap<String, u64>,
    peers: HashMap<String, Ipv4Addr>,
    since: HashMap<String, u64>,
    /// the /32 routes put into GRE links: (target, link). 3.85: the ones no tunnel wants any more are taken out
    /// (a target that changed left its old route behind, pointing into the link)
    routes: Vec<(String, String)>,
    /// the MTU of the route to each other server (None: it did not answer), and when it was measured
    paths: HashMap<Ipv4Addr, (Option<u16>, Instant)>,
}

fn busy() -> &'static AtomicBool {
    static B: AtomicBool = AtomicBool::new(false);
    &B
}

/// Clears `busy` whatever happens to the worker (a panic too)
struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        busy().store(false, Ordering::SeqCst);
    }
}

fn shared() -> &'static Mutex<Shared> {
    static S: OnceLock<Mutex<Shared>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(Shared::default()))
}

fn guard() -> std::sync::MutexGuard<'static, Shared> {
    shared().lock().unwrap_or_else(|e| e.into_inner())
}

fn run(prog: &str, args: &[String]) -> (bool, String) {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    super::sys::run(prog, &a, 30)
}

/// Runs it and logs a failure (the round goes on: the next one tries again)
fn must(prog: &str, args: &[String]) -> bool {
    let (ok, out) = run(prog, args);
    if !ok {
        eprintln!(
            "direct tunnel: {} {} failed: {}",
            prog,
            args.join(" "),
            super::sys::last_line(&out)
        );
    }
    ok
}

fn must_ipt(table: &str, args: &[String]) -> bool {
    let (ok, out) = ipt(table, args);
    if !ok {
        eprintln!(
            "direct tunnel: iptables -t {} {} failed: {}",
            table,
            args.join(" "),
            super::sys::last_line(&out)
        );
    }
    ok
}

fn ipt(table: &str, args: &[String]) -> (bool, String) {
    let mut a = vec!["-w".to_string(), "-t".to_string(), table.to_string()];
    a.extend_from_slice(args);
    run("iptables", &a)
}

/// no tunnel is left: our chains go away, with the jumps into them
fn drop_chains() {
    for (table, ch, from) in CHAINS {
        if !ipt(table, &s(&["-S", ch])).0 {
            continue;
        }
        let jump = s(&[from, "-j", ch]);
        while ipt(table, &[vec!["-D".to_string()], jump.clone()].concat()).0 {}
        must_ipt(table, &s(&["-F", ch]));
        must_ipt(table, &s(&["-X", ch]));
    }
}

/// The `iptables-restore --noflush` text of each table: our chains with exactly `rules` in them. A table is
/// changed in one step, so no packet ever meets a half-made chain (a flush followed by one call per rule
/// left the users of the other tunnels without theirs for that long)
fn restore_text(rules: &[Rule]) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = vec![];
    for (table, _, _) in CHAINS {
        if out.iter().any(|(t, _)| t == table) {
            continue;
        }
        let mut text = format!("*{}\n", table);
        for (_, ch, _) in CHAINS.iter().filter(|(t, _, _)| t == table) {
            text.push_str(&format!(":{} - [0:0]\n", ch));
        }
        for (_, args) in rules.iter().filter(|(t, _)| t == table) {
            text.push_str(&args.join(" "));
            text.push('\n');
        }
        text.push_str("COMMIT\n");
        out.push((table, text));
    }
    out
}

/// Puts `rules` into our chains; the error of the first table that did not take them
fn fill_chains(rules: &[Rule]) -> Result<(), String> {
    for (table, text) in restore_text(rules) {
        let (ok, out) = super::sys::run_in("iptables-restore", &["-w", "--noflush"], &text, 30);
        if !ok {
            return Err(format!(
                "iptables ({}): {}",
                table,
                super::sys::last_line(&out)
            ));
        }
    }
    keep_first();
    Ok(())
}

/// What `iptables -S <chain>` says. None: it could not be asked (said in the log); that is not an answer
/// about the rules. A chain that is not there is an empty list.
fn listed(table: &str, chain: &str) -> Option<String> {
    let (ok, out) = ipt(table, &s(&["-S", chain]));
    listing(ok, out).or_else(|| {
        eprintln!(
            "direct tunnel: iptables -t {} -S {} gave no answer",
            table, chain
        );
        None
    })
}

/// The answer in what an `iptables -S <chain>` came back with
fn listing(ok: bool, out: String) -> Option<String> {
    if ok {
        return Some(out);
    }
    out.contains("No chain/target/match by that name")
        .then(String::new)
}

/// Whether each of our chains still holds its rules (another program may have flushed or removed them), given what
/// `list` says of a chain. One that could not be read counts as whole (4.3: a busy iptables lock was taken for missing
/// rules, and writing them again set every tunnel's traffic count back to zero)
fn chains_whole(rules: &[Rule], list: impl Fn(&str, &str) -> Option<String>) -> bool {
    CHAINS.iter().all(|(table, ch, _)| {
        let want = rules
            .iter()
            .filter(|(t, a)| t == table && a.get(1).is_some_and(|c| c == ch))
            .count();
        list(table, ch).is_none_or(|l| {
            // (an empty chain is listed with its name: without it the chain itself is gone)
            !l.is_empty() && l.lines().filter(|l| l.starts_with("-A ")).count() == want
        })
    })
}

/// Whether the text `ip -d link show` gave of a link has `key value` in it
fn says(d: &str, key: &str, value: &str) -> bool {
    let words: Vec<&str> = d.split_whitespace().collect();
    words.windows(2).any(|w| w == [key, value])
}

/// Whether a GRE link runs between the right two addresses (`from`: this server's, None when it is not known)
fn right_ends(d: &str, from: Option<Ipv4Addr>, peer: Ipv4Addr) -> bool {
    says(d, "remote", &peer.to_string()) && from.is_none_or(|f| says(d, "local", &f.to_string()))
}

/// Whether the GRE links of `ready` are there, up, and run between the right addresses
fn links_whole(ready: &[(FwdSpec, Ipv4Addr)]) -> bool {
    ready.iter().filter(|(w, _)| w.gre()).all(|(w, peer)| {
        let (ok, d) = run("ip", &s(&["-d", "link", "show", &w.iface()]));
        ok && right_ends(&d, address_to(*peer), *peer) && d.contains(",UP")
    })
}

/// The address this server reaches `peer` from. A GRE link without one sent from whichever address its route had, and a
/// server with several answered from another one than the other end was told: its packets were not taken.
fn address_to(peer: Ipv4Addr) -> Option<Ipv4Addr> {
    let ask = || {
        let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        // (no packet leaves: connecting a UDP socket only asks the routing table; the port is any)
        s.connect((peer, 9))?;
        s.local_addr()
    };
    match ask() {
        Ok(std::net::SocketAddr::V4(a)) if !a.ip().is_unspecified() => Some(*a.ip()),
        Ok(_) => None,
        Err(e) => {
            eprintln!("direct tunnel: no route to {}: {}", peer, e);
            None
        }
    }
}

/// The MTU of a GRE link over a route of `route`
fn gre_mtu(route: Option<u16>) -> u16 {
    route.map_or(GRE_MTU, |m| {
        m.saturating_sub(GRE_HEAD).clamp(GRE_MTU_MIN, GRE_MTU_MAX)
    })
}

/// The MTU interface `name` has now (None = there is no such interface; that is said where it is made)
fn link_mtu(name: &str) -> Option<u16> {
    let now = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", name)).ok()?;
    now.trim().parse().ok()
}

/// Gives a GRE link the MTU its route has room for: 1476 on a route of less than 1500 was a link that dropped every
/// full packet. The route is measured once an hour.
fn fit_link(w: &FwdSpec, peer: Ipv4Addr) {
    let known = guard().paths.get(&peer).copied();
    let route = match known {
        Some((m, at)) if at.elapsed() < m.map_or(ROUTE_RETRY, |_| ROUTE_FOR) => m,
        _ => {
            let m = super::engine::route_mtu(&peer.to_string());
            guard().paths.insert(peer, (m, Instant::now()));
            m
        }
    };
    let (name, want) = (w.iface(), gre_mtu(route));
    if link_mtu(&name).is_some_and(|m| m != want) {
        must("ip", &s(&["link", "set", &name, "mtu", &want.to_string()]));
    }
}

/// The `iptables-restore --noflush` text that makes our jump the first rule of a built-in chain, given the chain's
/// list; None when it is first already. In one step: no packet passes between the old jump going and the new one
/// coming (it went without our rules, past the drop of what may not reach this server)
fn first_text(table: &str, ch: &str, from: &str, list: &str) -> Option<String> {
    let jump = format!("{} -j {}", from, ch);
    let rules = || list.lines().map(str::trim).filter(|l| l.starts_with("-A "));
    let ours = |l: &&str| l.strip_prefix("-A ").is_some_and(|r| r == jump);
    let copies = rules().filter(ours).count();
    if copies == 1 && rules().next().is_some_and(|l| ours(&l)) {
        return None;
    }
    let old = format!("-D {}\n", jump).repeat(copies);
    Some(format!("*{}\n{}-I {}\nCOMMIT\n", table, old, jump))
}

/// our jumps stay first in the built-in chains: a firewall turned on later (ufw) puts its own in front,
/// and its default "deny" would then drop the GRE packets or the forwarded ports before our rules see them
fn keep_first() {
    for (table, ch, from) in CHAINS {
        let Some(text) = listed(table, from).and_then(|l| first_text(table, ch, from, &l)) else {
            continue;
        };
        let (ok, out) = super::sys::run_in("iptables-restore", &["-w", "--noflush"], &text, 30);
        if !ok {
            eprintln!(
                "direct tunnel: {} is not first in {}: {}",
                ch,
                from,
                super::sys::last_line(&out)
            );
        }
    }
}

/// The arguments of `ip` that make a GRE link
fn tunnel_add(name: &str, from: Option<Ipv4Addr>, peer: Ipv4Addr) -> Vec<String> {
    let mut a = s(&["tunnel", "add", name, "mode", "gre", "remote"]);
    a.push(peer.to_string());
    if let Some(f) = from {
        a.extend(["local".to_string(), f.to_string()]);
    }
    a.extend(s(&["ttl", "255"]));
    a
}

/// GRE interfaces: the wanted ones exist with the right peer, the others go
fn gre_links(want: &[(FwdSpec, Ipv4Addr)]) -> HashMap<String, String> {
    let mut err = HashMap::new();
    let (_, list) = run("ip", &s(&["-o", "link", "show"]));
    let have: Vec<String> = list
        .lines()
        .filter_map(|l| {
            l.split(':')
                .nth(1)
                .map(|x| x.trim().split('@').next().unwrap_or("").to_string())
        })
        .filter(|n| {
            n.starts_with(GRE_PREFIX) && n[GRE_PREFIX.len()..].chars().all(|c| c.is_ascii_digit())
        })
        .collect();
    for n in &have {
        if !want.iter().any(|(w, _)| w.gre() && &w.iface() == n) {
            must("ip", &s(&["link", "del", n]));
        }
    }
    if want.iter().any(|(w, _)| w.gre()) && !std::path::Path::new("/sys/module/ip_gre").exists() {
        // the GRE module is not always loaded
        must("modprobe", &s(&["ip_gre"]));
    }
    for (w, peer) in want.iter().filter(|(w, _)| w.gre()) {
        let name = w.iface();
        let (there, d) = run("ip", &s(&["-d", "link", "show", &name]));
        let from = address_to(*peer);
        if !(there && right_ends(&d, from, *peer)) {
            if there {
                must("ip", &s(&["link", "del", &name]));
            }
            let (ok, out) = run("ip", &tunnel_add(&name, from, *peer));
            if !ok {
                let why = out.lines().last().unwrap_or("ip tunnel add failed");
                err.insert(w.tid.clone(), if why.contains("No such device") || why.contains("not supported") {
                    "the kernel of this server has no GRE (ip_gre): use the NAT mode, or another server".to_string()
                } else {
                    format!("GRE link: {}", why)
                });
                continue;
            }
            // (one that runs already keeps what `fit_links` gave it)
            let known = guard().paths.get(peer).and_then(|p| p.0);
            must(
                "ip",
                &s(&["link", "set", &name, "mtu", &gre_mtu(known).to_string()]),
            );
        }
        if !must(
            "ip",
            &s(&[
                "addr",
                "replace",
                &format!("{}/30", w.own_ip()),
                "dev",
                &name,
            ]),
        ) || !must("ip", &s(&["link", "set", &name, "up"]))
        {
            err.insert(
                w.tid.clone(),
                "GRE link: its address could not be set".into(),
            );
        }
    }
    err
}

/// Where the other server of each tunnel in `last` was in the last round
fn known_peers(last: Option<&Vec<FwdSpec>>, peers: &HashMap<String, Ipv4Addr>) -> Known {
    last.into_iter()
        .flatten()
        .filter_map(|w| Some((w.peer.clone(), *peers.get(&w.tid)?)))
        .filter(|(_, ip)| !ip.is_unspecified())
        .collect()
}

/// the other server's name -> its address
type Known = HashMap<String, Ipv4Addr>;

/// The address of the other server of `w`, given what its name says `now`: a name server that does not answer for a
/// moment is no reason to take a running tunnel's rules and link away, so the last address stays until there is another
/// (4.3.3). None = it is not known.
fn peer_of(w: &FwdSpec, now: Option<Ipv4Addr>, last: &Known) -> Option<Ipv4Addr> {
    now.or_else(|| last.get(&w.peer).copied())
        // the exit of a nat tunnel never needs the entry's address
        .or_else(|| (!w.gre() && w.role == "exit").then_some(Ipv4Addr::UNSPECIFIED))
}

fn reconcile() {
    let (want, last) = {
        let g = guard();
        (g.want.clone(), known_peers(g.applied.as_ref(), &g.peers))
    };
    let mut errors: HashMap<String, String> = HashMap::new();
    let mut ready: Vec<(FwdSpec, Ipv4Addr)> = vec![];
    for w in &want {
        match peer_of(w, resolve(&w.peer), &last) {
            Some(ip) => ready.push((w.clone(), ip)),
            None => {
                errors.insert(
                    w.tid.clone(),
                    format!("the address of the other server ({}) is not known", w.peer),
                );
            }
        }
    }
    let applied = {
        let g = guard();
        g.applied.clone()
    };
    let peers_now: HashMap<String, Ipv4Addr> =
        ready.iter().map(|(w, ip)| (w.tid.clone(), *ip)).collect();
    // a round that failed somewhere is tried again (a module loaded, an address learned since)
    let mut same = applied.as_ref() == Some(&want)
        && guard().peers == peers_now
        && guard().errors.values().all(|e| e.is_empty())
        && errors.is_empty();
    if same && !want.is_empty() {
        let all: Vec<Rule> = ready.iter().flat_map(|(w, p)| rules(w, *p)).collect();
        if !links_whole(&ready) || !chains_whole(&all, listed) {
            eprintln!(
                "direct tunnel: another program changed its rules or links: they are put back"
            );
            same = false;
        }
    }
    if !same {
        // routes into links of the last round that this one does not make again
        let new_routes: Vec<(String, String)> = ready
            .iter()
            .filter(|(w, _)| w.gre())
            .flat_map(|(w, p)| {
                rules(w, *p)
                    .into_iter()
                    .filter(|(t, _)| *t == "route")
                    .map(|(_, a)| (a[0].clone(), w.iface()))
                    .collect::<Vec<_>>()
            })
            .collect();
        let old_routes = std::mem::take(&mut guard().routes);
        for (t, dev) in old_routes.iter().filter(|r| !new_routes.contains(r)) {
            must(
                "ip",
                &s(&["route", "del", &format!("{}/32", t), "dev", dev]),
            );
        }
        if want.is_empty() {
            drop_chains();
            gre_links(&[]);
        } else {
            must("sysctl", &s(&["-w", "net.ipv4.ip_forward=1"]));
            errors.extend(gre_links(&ready));
            let good: Vec<&(FwdSpec, Ipv4Addr)> = ready
                .iter()
                .filter(|(w, _)| !errors.contains_key(&w.tid))
                .collect();
            let all: Vec<Rule> = good.iter().flat_map(|(w, p)| rules(w, *p)).collect();
            let filled = fill_chains(&all);
            for (w, peer) in good {
                if let Err(e) = &filled {
                    errors.insert(w.tid.clone(), e.clone());
                    continue;
                }
                for (_, args) in rules(w, *peer).iter().filter(|(t, _)| *t == "route") {
                    if !must(
                        "ip",
                        &s(&[
                            "route",
                            "replace",
                            &format!("{}/32", args[0]),
                            "dev",
                            &w.iface(),
                        ]),
                    ) {
                        errors.insert(
                            w.tid.clone(),
                            format!("the route to {} could not be set", args[0]),
                        );
                    }
                }
                guard()
                    .since
                    .entry(w.tid.clone())
                    .or_insert(crate::util::now() as u64);
            }
        }
        let mut g = guard();
        g.applied = Some(want.clone());
        g.peers = peers_now;
        g.errors = errors.clone();
        g.routes = new_routes;
    } else {
        if !want.is_empty() {
            keep_first();
        }
        let mut g = guard();
        for (k, v) in errors {
            g.errors.insert(k, v);
        }
    }
    // (3.63) ping, loss and jitter once a minute from the entry: through the link (gre) or to the exit (nat)
    super::meter::set_targets(
        "fwd",
        ready
            .iter()
            .filter(|(w, p)| w.role == "entry" && !p.is_unspecified())
            .map(|(w, p)| {
                (
                    w.tid.clone(),
                    if w.gre() {
                        w.peer_inner()
                    } else {
                        p.to_string()
                    },
                )
            })
            .collect(),
    );
    // the tunnels run: what is left only measures them, and a server that drops ping costs a second or more each time
    let newer = || guard().want != want;
    let measured = unless_newer(
        ready.iter().filter(|(_, p)| !p.is_unspecified()),
        newer,
        |(w, peer)| ping_peer(w, *peer),
    );
    // last: measuring a route takes even longer
    if measured {
        unless_newer(ready.iter().filter(|(w, _)| w.gre()), newer, |(w, peer)| {
            fit_link(w, *peer)
        });
    }
}

/// Does `work` for each of `items` as long as nothing `newer` is wanted: a changed tunnel waited until every other one
/// was measured (4.3.5). false = it stopped, and the next round, which begins right after, does all of them.
fn unless_newer<T>(
    items: impl Iterator<Item = T>,
    newer: impl Fn() -> bool,
    mut work: impl FnMut(T),
) -> bool {
    for i in items {
        if newer() {
            return false;
        }
        work(i);
    }
    true
}

/// The delay to the other server of `w`: through the link (gre) or straight (nat)
fn ping_peer(w: &FwdSpec, peer: Ipv4Addr) {
    let to = if w.gre() {
        w.peer_inner()
    } else {
        peer.to_string()
    };
    // two tries: a line that loses a packet is not a link that is down
    let (_, out) = run(
        "ping",
        &s(&["-n", "-c", "2", "-i", "0.2", "-W", "1", "--", &to]),
    );
    let rtt = super::sys::ping_ms(&out);
    let mut g = guard();
    match rtt {
        Some(v) => {
            g.rtt.insert(w.tid.clone(), v.max(1));
        }
        None => {
            g.rtt.remove(&w.tid);
        }
    }
}

/// The wanted tunnels are checked again (`set_desired` with the same list: it looks every 15 s at most)
pub fn tend() {
    let want = guard().want.clone();
    if !want.is_empty() {
        set_desired(want);
    }
}

/// Takes the direct tunnels of this server; the work runs on a thread of its own
pub fn set_desired(want: Vec<FwdSpec>) {
    // only values that can go into the commands as they are
    let want: Vec<FwdSpec> = want
        .into_iter()
        .filter(usable)
        .map(|mut w| {
            if !w.target.trim().is_empty() && w.target.trim().parse::<Ipv4Addr>().is_err() {
                w.target.clear();
            }
            w
        })
        .collect();
    let run_now = {
        let mut g = guard();
        let changed = g.want != want;
        // a link that does not answer yet (the other server is still making it, the line was cut) is asked again
        // sooner, so it is not called down longer than it is
        let answers = g.want.iter().all(|w| g.rtt.contains_key(&w.tid));
        let every = Duration::from_secs(if answers { 15 } else { 4 });
        let stale = g.stamp.map(|t| t.elapsed() > every).unwrap_or(true);
        if changed {
            g.want = want;
        }
        changed || stale
    };
    if !run_now {
        return;
    }
    // 3.85: one worker at a time (two at once rebuilt the chains over each other); a change that comes while it
    // runs is taken by its next loop
    if busy().swap(true, Ordering::SeqCst) {
        return;
    }
    guard().stamp = Some(Instant::now());
    std::thread::spawn(|| {
        let _reset = BusyGuard;
        loop {
            let before = guard().want.clone();
            let r = std::panic::catch_unwind(reconcile);
            guard().stamp = Some(Instant::now());
            if r.is_err() {
                eprintln!("direct tunnel: a round failed; the next one starts over");
                break;
            }
            if guard().want == before {
                break;
            }
        }
    });
}

/// tunnel tag -> (bytes the users sent in, bytes back to them), from the counting rules of the entry
fn counters() -> HashMap<String, (u64, u64)> {
    let mut m: HashMap<String, (u64, u64)> = HashMap::new();
    let (ok, out) = ipt("filter", &s(&["-nvxL", "KFWD-FWD"]));
    if !ok {
        return m;
    }
    for l in out.lines() {
        let Some(c) = l.split("/* ").nth(1).and_then(|x| x.split(" */").next()) else {
            continue;
        };
        let f: Vec<&str> = c.split(':').collect();
        if f.len() != 3 || f[0] != "kf" {
            continue;
        }
        let bytes: u64 = l
            .split_whitespace()
            .nth(1)
            .and_then(|b| b.parse().ok())
            .unwrap_or(0);
        let e = m.entry(f[1].to_string()).or_default();
        if f[2] == "up" {
            e.0 += bytes;
        } else {
            e.1 += bytes;
        }
    }
    m
}

/// status of every wanted direct tunnel, shaped like the engine's status
pub fn statuses() -> Vec<super::engine::Status> {
    let bytes = if guard().want.iter().any(|w| w.role == "entry") {
        counters()
    } else {
        HashMap::new()
    };
    let g = guard();
    let now = crate::util::now() as u64;
    g.want
        .iter()
        .map(|w| {
            let err = g.errors.get(&w.tid).cloned().unwrap_or_default();
            let rtt = g.rtt.get(&w.tid).cloned();
            // nat: the rules are the tunnel (the other server needs nothing); gre: the link must answer
            let alive = err.is_empty()
                && g.applied.as_ref().is_some_and(|a| a.contains(w))
                && (!w.gre() || rtt.is_some());
            let error = if !err.is_empty() {
                err
            } else if !alive && w.gre() {
                "GRE link is up, waiting for the other server (GRE may be blocked between them)"
                    .into()
            } else {
                String::new()
            };
            super::engine::Status {
                id: w.tid.clone(),
                role: w.role.clone(),
                links: if alive { 1 } else { 0 },
                want: 1,
                rtt_ms: if alive {
                    rtt.or_else(|| Some(super::meter::rtt(&w.tid)).filter(|r| *r > 0))
                        .unwrap_or(0)
                } else {
                    0
                },
                rx_bytes: bytes
                    .get(
                        &w.tid
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(24)
                            .collect::<String>(),
                    )
                    .map(|b| b.1)
                    .unwrap_or(0),
                tx_bytes: bytes
                    .get(
                        &w.tid
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(24)
                            .collect::<String>(),
                    )
                    .map(|b| b.0)
                    .unwrap_or(0),
                streams: 0,
                udp_flows: 0,
                error,
                since: if alive {
                    g.since.get(&w.tid).cloned().unwrap_or(now)
                } else {
                    0
                },
                transport: if w.gre() { "gre".into() } else { "nat".into() },
                listening: false,
                probe: None,
                quality: if w.role == "entry" {
                    super::meter::get(&w.tid)
                } else {
                    None
                },
                lanes: 0,
                mtu: if w.gre() {
                    link_mtu(&w.iface()).unwrap_or(0)
                } else {
                    0
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name of the other server is not answered for a moment: the running tunnel keeps its address. A tunnel that
    /// was changed to another name never gets the old one's
    #[test]
    fn a_name_that_is_not_answered_keeps_its_last_address() {
        let at = |peer: &str, role: &str, mode: &str| FwdSpec {
            tid: "t1".into(),
            role: role.into(),
            mode: mode.into(),
            peer: peer.into(),
            n: 1,
            ..Default::default()
        };
        let (old, new) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
        let entry = at("de.example.com", "entry", "gre");
        let peers = HashMap::from([("t1".to_string(), old)]);
        let last = known_peers(Some(&vec![entry.clone()]), &peers);
        assert_eq!(peer_of(&entry, None, &last), Some(old));
        assert_eq!(peer_of(&entry, Some(new), &last), Some(new));
        let moved = at("fi.example.com", "entry", "gre");
        assert_eq!(peer_of(&moved, None, &last), None);
        // one that was never known: an error for a tunnel that needs it, nothing to wait for on the exit of a nat one
        let none = known_peers(None, &peers);
        assert_eq!(peer_of(&entry, None, &none), None);
        let exit = at("ir.example.com", "exit", "nat");
        assert_eq!(peer_of(&exit, None, &none), Some(Ipv4Addr::UNSPECIFIED));
        // and that placeholder is no address to remember
        let peers = HashMap::from([("t1".to_string(), Ipv4Addr::UNSPECIFIED)]);
        assert!(known_peers(Some(&vec![exit]), &peers).is_empty());
    }

    fn joined(r: &[Rule]) -> Vec<String> {
        r.iter()
            .map(|(t, a)| format!("{} {}", t, a.join(" ")))
            .collect()
    }

    /// nat: the entry's ports go straight to the exit's address, the answers come back through the entry
    #[test]
    fn nat_forwards_the_ports_to_the_exit() {
        let w = FwdSpec {
            tid: "t1".into(),
            role: "entry".into(),
            mode: "nat".into(),
            peer: "203.0.113.7".into(),
            tcp: vec!["8443:443".into()],
            udp: vec!["4000".into()],
            ..Default::default()
        };
        let r = joined(&rules(&w, "203.0.113.7".parse().unwrap()));
        assert!(r.iter().any(|x| x.contains("KFWD-PRE -p tcp --dport 8443")
            && x.ends_with("--to-destination 203.0.113.7:443")));
        assert!(
            r.iter()
                .any(|x| x.contains("KFWD-PRE -p udp --dport 4000")
                    && x.ends_with("203.0.113.7:4000"))
        );
        assert!(r
            .iter()
            .any(|x| x.contains("KFWD-POST -p udp -d 203.0.113.7 --dport 4000 -j MASQUERADE")));
        // only packets for this server itself: traffic passing through it is never taken
        assert!(r
            .iter()
            .filter(|x| x.contains("DNAT"))
            .all(|x| x.contains("--dst-type LOCAL")));
        // the exit of a nat tunnel has nothing to do
        let e = FwdSpec {
            role: "exit".into(),
            ..w.clone()
        };
        assert!(rules(&e, "198.51.100.1".parse().unwrap()).is_empty());
    }

    /// gre: the ports go into the link to the exit's end of it; GRE only from the other server
    #[test]
    fn gre_goes_through_the_link() {
        let w = FwdSpec {
            tid: "t2".into(),
            role: "entry".into(),
            mode: "gre".into(),
            peer: "203.0.113.7".into(),
            n: 3,
            udp: vec!["4000".into()],
            ..Default::default()
        };
        let r = joined(&rules(&w, "203.0.113.7".parse().unwrap()));
        assert!(r
            .iter()
            .any(|x| x.ends_with("--to-destination 10.89.3.2:4000")));
        assert!(r
            .iter()
            .any(|x| x.contains("-p gre -s 203.0.113.7 -j ACCEPT")));
        assert!(r
            .iter()
            .any(|x| x.contains("-o kfg3") && x.contains("SNAT --to-source 10.89.3.1")));
        assert!(r.iter().any(|x| x.contains("TCPMSS")));
        let e = FwdSpec {
            role: "exit".into(),
            ..w.clone()
        };
        let re = joined(&rules(&e, "198.51.100.1".parse().unwrap()));
        assert!(
            re.iter().any(|x| x.contains("-p gre -s 198.51.100.1"))
                && !re.iter().any(|x| x.contains("DNAT"))
        );
    }

    /// 3.85: the far end reaches this server through a GRE link only on the forwarded ports, by ping and as replies
    #[test]
    fn a_gre_link_lets_in_only_the_forwarded_ports() {
        let e = FwdSpec {
            tid: "t4".into(),
            role: "exit".into(),
            mode: "gre".into(),
            peer: "198.51.100.1".into(),
            n: 4,
            tcp: vec!["8443:443".into()],
            udp: vec!["4000".into()],
            ..Default::default()
        };
        let r = joined(&rules(&e, "198.51.100.1".parse().unwrap()));
        let ins: Vec<&String> = r.iter().filter(|x| x.contains("KFWD-IN -i kfg4")).collect();
        assert_eq!(
            ins.last().map(|x| x.as_str()),
            Some("filter -A KFWD-IN -i kfg4 -j DROP")
        );
        assert!(
            ins.iter()
                .any(|x| x.ends_with("-p tcp --dport 443 -j ACCEPT"))
                && ins
                    .iter()
                    .any(|x| x.ends_with("-p udp --dport 4000 -j ACCEPT"))
        );
        assert!(!ins.iter().any(|x| x.ends_with("-i kfg4 -j ACCEPT")
            || x.contains("--dport 8443")
            || x.contains("--dport 22")));
        // a target beyond the exit: nothing of the exit is opened
        let t = FwdSpec {
            target: "10.0.0.9".into(),
            ..e.clone()
        };
        assert!(!joined(&rules(&t, "198.51.100.1".parse().unwrap()))
            .iter()
            .any(|x| x.contains("KFWD-IN") && x.contains("--dport")));
        // the entry: replies and ping only
        let n = FwdSpec {
            role: "entry".into(),
            ..e
        };
        let ri = joined(&rules(&n, "203.0.113.7".parse().unwrap()));
        assert!(
            !ri.iter()
                .any(|x| x.contains("KFWD-IN") && x.contains("--dport"))
                && ri.iter().any(|x| x == "filter -A KFWD-IN -i kfg4 -j DROP")
        );
        // ... and nothing but answers goes through it to the networks behind it (4.3.3)
        let through: Vec<&String> = ri
            .iter()
            .filter(|x| x.contains("KFWD-FWD -i kfg4"))
            .collect();
        assert_eq!(
            through,
            [
                "filter -A KFWD-FWD -i kfg4 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "filter -A KFWD-FWD -i kfg4 -j DROP"
            ]
        );
    }

    /// 3.85: the exit of a nat tunnel is kept with no address of the entry; a worker that panics frees the flag
    #[test]
    fn a_nat_exit_needs_no_peer_and_the_worker_flag_always_clears() {
        let e = FwdSpec {
            tid: "nx".into(),
            role: "exit".into(),
            mode: "nat".into(),
            ..Default::default()
        };
        assert!(usable(&e));
        assert!(
            !usable(&FwdSpec {
                role: "entry".into(),
                ..e.clone()
            }),
            "an entry needs the exit's address"
        );
        assert!(
            !usable(&FwdSpec {
                mode: "gre".into(),
                n: 3,
                ..e.clone()
            }),
            "a GRE link needs the other end"
        );
        assert!(!usable(&FwdSpec {
            peer: "1.2.3.4; reboot".into(),
            ..e
        }));
        busy().store(true, Ordering::SeqCst);
        assert!(std::panic::catch_unwind(|| {
            let _g = BusyGuard;
            panic!("round failed");
        })
        .is_err());
        assert!(!busy().load(Ordering::SeqCst));
    }

    /// 4.3.5: the measuring ends with the first tunnel after which another list is wanted, so the change is made now
    /// and not once every silent server was waited for
    #[test]
    fn a_newer_list_is_not_kept_waiting_by_the_pings() {
        let wanted = std::cell::Cell::new(1);
        let mut pinged = vec![];
        let all = unless_newer(
            ["a", "b", "c", "d"].iter(),
            || wanted.get() != 1,
            |t| {
                pinged.push(*t);
                // the admin saves a tunnel while the second one is measured
                if *t == "b" {
                    wanted.set(2);
                }
            },
        );
        assert!(!all);
        assert_eq!(pinged, ["a", "b"]);
        assert!(unless_newer([1, 2].iter(), || false, |_| {}));
    }

    /// 4.3: the link gets what its route has room for; TCP is fitted to it both ways
    #[test]
    fn a_gre_link_fits_its_route() {
        assert_eq!(gre_mtu(Some(1500)), 1476);
        assert_eq!(gre_mtu(Some(1450)), 1426);
        assert_eq!(gre_mtu(Some(1280)), 1256);
        assert_eq!(gre_mtu(None), 1420, "no answer: fits most routes");
        // answers that cannot be right
        assert_eq!(gre_mtu(Some(576)), 1256);
        assert_eq!(gre_mtu(Some(0)), 1256);
        assert_eq!(gre_mtu(Some(9000)), 1476);
        let w = FwdSpec {
            tid: "t6".into(),
            role: "exit".into(),
            mode: "gre".into(),
            peer: "203.0.113.7".into(),
            n: 6,
            ..Default::default()
        };
        let r = joined(&rules(&w, "203.0.113.7".parse().unwrap()));
        for way in ["-o", "-i"] {
            assert!(r.contains(&format!("mangle -A KFWD-MSS {way} kfg6 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")));
        }
    }

    /// 4.3: the link is made from the address this server reaches the other one from, and one made from another
    /// (an older release, a server that changed its address) is not taken for the right one
    #[test]
    fn a_gre_link_has_both_addresses() {
        let peer: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let from: Ipv4Addr = "198.51.100.4".parse().unwrap();
        assert_eq!(
            tunnel_add("kfg6", Some(from), peer).join(" "),
            "tunnel add kfg6 mode gre remote 203.0.113.7 local 198.51.100.4 ttl 255"
        );
        assert_eq!(
            tunnel_add("kfg6", None, peer).join(" "),
            "tunnel add kfg6 mode gre remote 203.0.113.7 ttl 255"
        );
        let shown = "9: kfg6@NONE: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1476 qdisc noqueue state UNKNOWN\n    link/gre 198.51.100.4 peer 203.0.113.7 promiscuity 0\n    gre remote 203.0.113.7 local 198.51.100.4 ttl 255 addrgenmode eui64";
        assert!(right_ends(shown, Some(from), peer) && right_ends(shown, None, peer));
        assert!(!right_ends(
            shown,
            Some("198.51.100.40".parse().unwrap()),
            peer
        ));
        assert!(!right_ends(
            shown,
            Some(from),
            "203.0.113.70".parse().unwrap()
        ));
        assert!(!right_ends(
            &shown.replace(" local 198.51.100.4", ""),
            Some(from),
            peer
        ));
        // the machine's own way: a loopback peer is reached from loopback
        assert_eq!(address_to(Ipv4Addr::LOCALHOST), Some(Ipv4Addr::LOCALHOST));
    }

    /// 4.3: an iptables that gave no answer (a lock held too long) is not a missing rule: nothing is written again and
    /// the traffic counts go on. A chain that is really gone, or has fewer rules, is
    #[test]
    fn a_failed_check_is_not_a_missing_rule() {
        let w = FwdSpec {
            tid: "t7".into(),
            role: "entry".into(),
            mode: "nat".into(),
            peer: "203.0.113.7".into(),
            tcp: vec!["8443:443".into()],
            ..Default::default()
        };
        let all = rules(&w, "203.0.113.7".parse().unwrap());
        let full = |table: &str, ch: &str| {
            let mut l = format!("-N {ch}\n");
            for (t, a) in all.iter().filter(|(t, a)| *t == table && a[1] == ch) {
                l += &format!("{} {t}\n", a.join(" "));
            }
            Some(l)
        };
        assert!(chains_whole(&all, full));
        let one = |answer: Option<String>| {
            move |t: &str, c: &str| {
                if c == "KFWD-PRE" {
                    answer.clone()
                } else {
                    full(t, c)
                }
            }
        };
        assert!(chains_whole(&all, one(None)));
        assert!(
            !chains_whole(&all, one(Some(String::new()))),
            "the chain is gone"
        );
        assert!(
            !chains_whole(&all, one(Some("-N KFWD-PRE\n".into()))),
            "it was flushed"
        );
        // what iptables says when a chain is not there, and when it could not look
        assert_eq!(
            listing(
                false,
                "iptables: No chain/target/match by that name.".into()
            ),
            Some(String::new())
        );
        assert_eq!(listing(false, "timed out after 30 s".into()), None);
        assert_eq!(listing(true, "-N X\n".into()), Some("-N X\n".into()));
    }

    /// 4.3: our jump goes to the front in one step, whatever was there; nothing is done when it is there already
    #[test]
    fn the_jump_moves_to_the_front_in_one_step() {
        let text = |list: &str| first_text("filter", "KFWD-IN", "INPUT", list);
        let (ours, ufw) = ("-A INPUT -j KFWD-IN\n", "-A INPUT -j ufw-before-input\n");
        assert_eq!(text(&format!("-P INPUT DROP\n{ours}{ufw}")), None);
        assert_eq!(
            text(&format!("-P INPUT DROP\n{ufw}{ours}")).as_deref(),
            Some("*filter\n-D INPUT -j KFWD-IN\n-I INPUT -j KFWD-IN\nCOMMIT\n")
        );
        assert_eq!(
            text(&format!("-P INPUT DROP\n{ufw}")).as_deref(),
            Some("*filter\n-I INPUT -j KFWD-IN\nCOMMIT\n")
        );
        // a second copy goes too, also with one in front
        assert_eq!(
            text(&format!("{ours}{ufw}{ours}")).as_deref(),
            Some(
                "*filter\n-D INPUT -j KFWD-IN\n-D INPUT -j KFWD-IN\n-I INPUT -j KFWD-IN\nCOMMIT\n"
            )
        );
        // a rule that only looks like ours stays
        assert_eq!(
            text("-A INPUT -s 10.0.0.1/32 -j KFWD-IN\n").as_deref(),
            Some("*filter\n-I INPUT -j KFWD-IN\nCOMMIT\n")
        );
    }

    /// 4.1: every table is written in one step, holds each of our chains (an empty one too) and exactly the
    /// rules of the wanted tunnels
    #[test]
    fn a_table_changes_in_one_step() {
        let w = FwdSpec {
            tid: "t5".into(),
            role: "entry".into(),
            mode: "nat".into(),
            peer: "203.0.113.7".into(),
            tcp: vec!["8443:443".into()],
            ..Default::default()
        };
        let all = rules(&w, "203.0.113.7".parse().unwrap());
        let text = restore_text(&all);
        assert_eq!(
            text.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec!["nat", "filter", "mangle"]
        );
        for (table, ch, _) in CHAINS {
            let (_, t) = text.iter().find(|(x, _)| x == table).expect("table");
            assert!(t.starts_with(&format!("*{}\n", table)) && t.ends_with("COMMIT\n"));
            assert_eq!(t.matches(&format!(":{} - [0:0]\n", ch)).count(), 1);
        }
        let lines: usize = text
            .iter()
            .map(|(_, t)| t.lines().filter(|l| l.starts_with("-A ")).count())
            .sum();
        assert_eq!(lines, all.len());
        assert!(text[0]
            .1
            .contains("-A KFWD-PRE -p tcp --dport 8443 -m addrtype --dst-type LOCAL -j DNAT --to-destination 203.0.113.7:443\n"));
    }

    /// values that are not addresses or ports never reach a command
    #[test]
    fn only_clean_values_reach_the_commands() {
        let bad = FwdSpec {
            tid: "x".into(),
            role: "entry".into(),
            mode: "nat".into(),
            peer: "1.2.3.4; reboot".into(),
            tcp: vec!["443; rm -rf /".into()],
            target: "1.2.3.4 -j ACCEPT".into(),
            ..Default::default()
        };
        set_desired(vec![bad.clone()]);
        assert!(
            guard().want.is_empty(),
            "a peer with a shell in it is refused"
        );
        let w = FwdSpec {
            peer: "203.0.113.7".into(),
            ..bad
        };
        let r = joined(&rules(
            &FwdSpec {
                target: String::new(),
                ..w
            },
            "203.0.113.7".parse().unwrap(),
        ));
        assert!(!r.iter().any(|x| x.contains("rm") || x.contains(';')));
        assert!(
            resolve("1.2.3.4; reboot").is_none()
                && resolve("203.0.113.7:443") == Some("203.0.113.7".parse().unwrap())
        );
    }
}
