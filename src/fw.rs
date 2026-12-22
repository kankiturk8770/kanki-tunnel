//! The firewall ports the agent's tunnels need, opened in ufw when ufw is installed and on, and closed
//! again when no tunnel needs them. Only rules this agent opened are ever deleted, never an SSH port, and
//! never a rule the Kanki node on the same machine still needs (its owners in `/var/lib/kanki/fw.json`).
//!
//! The wanted rules are kept in `STATE` (`{"want": [...], "opened": [...]}`): the Kanki node's firewall
//! guard reads `want` there and keeps these ports open too.
use crate::api::link_protos;
use crate::tunnel::engine::{parse_ports, Spec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const STATE: &str = "/var/lib/kanki-tunnel/fw.json";
/// the Kanki node's own firewall state (read only)
const NODE_STATE: &str = "/var/lib/kanki/fw.json";
const UFW_SECS: u64 = 20;

#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(default)]
struct State {
    want: BTreeSet<String>,
    opened: BTreeSet<String>,
}

/// "443/tcp" (the only form written into ufw commands)
pub fn valid_rule(r: &str) -> bool {
    let Some((p, proto)) = r.split_once('/') else {
        return false;
    };
    (proto == "tcp" || proto == "udp")
        && !p.is_empty()
        && p.bytes().all(|c| c.is_ascii_digit())
        && p.parse::<u16>().map(|x| x > 0).unwrap_or(false)
}

fn rule(port: u16, udp: bool) -> String {
    format!("{}/{}", port, if udp { "udp" } else { "tcp" })
}

/// The rules the specs need here: a listener's own port, and the users' ports an entry takes on every
/// address (one bound to 127.0.0.1 needs nothing)
pub fn wanted(specs: &[Spec]) -> BTreeSet<String> {
    let mut want = BTreeSet::new();
    for s in specs {
        if let Some(a) = &s.awg {
            if a.open_udp > 0 {
                want.insert(rule(a.open_udp, true));
            }
            if a.role == "entry" {
                for (p, _) in parse_ports(&a.fwd_tcp) {
                    want.insert(rule(p, false));
                }
                for (p, _) in parse_ports(&a.fwd_udp) {
                    want.insert(rule(p, true));
                }
            }
            continue;
        }
        if s.fwd.is_none() && s.listens() && s.port > 0 {
            for udp in link_protos(&s.transport) {
                want.insert(rule(s.port, *udp));
            }
        }
        if s.role == "entry" && !s.bind.trim().starts_with("127.") {
            for (p, _) in parse_ports(&s.tcp) {
                want.insert(rule(p, false));
            }
            for (p, _) in parse_ports(&s.udp) {
                want.insert(rule(p, true));
            }
        }
    }
    want
}

/// SSH ports of this machine: 22 and every `Port` in sshd_config
fn ssh_ports() -> BTreeSet<u16> {
    let mut v: BTreeSet<u16> = [22].into_iter().collect();
    match std::fs::read_to_string("/etc/ssh/sshd_config") {
        Ok(t) => {
            for l in t.lines() {
                let mut w = l.split_whitespace();
                if w.next().is_some_and(|k| k.eq_ignore_ascii_case("port")) {
                    if let Some(p) = w.next().and_then(|p| p.parse().ok()) {
                        v.insert(p);
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("firewall: sshd_config: {}", e),
    }
    v
}

fn port_of(r: &str) -> u16 {
    r.split('/')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0)
}

/// Rules the Kanki node still needs (any of its owners)
fn node_rules() -> BTreeSet<String> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Node {
        owners: std::collections::BTreeMap<String, BTreeSet<String>>,
    }
    match std::fs::read_to_string(NODE_STATE) {
        Ok(t) => match serde_json::from_str::<Node>(&t) {
            Ok(n) => n.owners.into_values().flatten().collect(),
            Err(e) => {
                eprintln!("firewall: {}: {}", NODE_STATE, e);
                BTreeSet::new()
            }
        },
        Err(_) => BTreeSet::new(),
    }
}

fn load() -> State {
    match std::fs::read_to_string(STATE) {
        Ok(t) => serde_json::from_str(&t).unwrap_or_else(|e| {
            eprintln!(
                "firewall: {} is damaged ({}): starting from nothing opened",
                STATE, e
            );
            State::default()
        }),
        Err(_) => State::default(),
    }
}

fn save(st: &State) {
    if let Some(d) = std::path::Path::new(STATE).parent() {
        if let Err(e) = crate::util::shared_dir(&d.to_string_lossy()) {
            eprintln!("firewall: {}: {}", d.display(), e);
            return;
        }
    }
    match serde_json::to_string(st) {
        Ok(t) => {
            if let Err(e) = crate::util::write_private(STATE, &t) {
                eprintln!("firewall: {}: {}", STATE, e);
            }
        }
        Err(e) => eprintln!("firewall: state: {}", e),
    }
}

/// When ufw's switch and its rules were last written: a change means the wanted ports are looked at again
/// (turned on after the tunnels were made, or a rule taken out by hand)
pub fn stamp() -> [Option<std::time::SystemTime>; 2] {
    ["/etc/ufw/ufw.conf", "/etc/ufw/user.rules"]
        .map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
}

fn ufw_here() -> bool {
    crate::sys::have("ufw")
}

fn ufw_status() -> Option<String> {
    let (ok, out) = crate::sys::run("ufw", &["status"], UFW_SECS);
    if ok {
        Some(out)
    } else {
        eprintln!("firewall: ufw status: {}", crate::sys::last_line(&out));
        None
    }
}

/// What to open and to close for `want` (pure: the rules decided here are what `sync` runs)
fn plan(
    st: &State,
    want: &BTreeSet<String>,
    ssh: &BTreeSet<u16>,
    node: &BTreeSet<String>,
) -> (BTreeSet<String>, Vec<String>) {
    let want: BTreeSet<String> = want
        .iter()
        .filter(|r| valid_rule(r) && !ssh.contains(&port_of(r)))
        .cloned()
        .collect();
    let close = st
        .opened
        .iter()
        .filter(|r| !want.contains(*r) && !ssh.contains(&port_of(r)) && !node.contains(*r))
        .cloned()
        .collect();
    (want, close)
}

/// Opens what the specs need and closes what this agent opened and nothing needs any more. Blocking.
pub fn sync(specs: &[Spec]) {
    let mut st = load();
    let (want, close) = plan(&st, &wanted(specs), &ssh_ports(), &node_rules());
    if !ufw_here() {
        if st.want != want {
            st.want = want;
            save(&st);
        }
        return;
    }
    let active = ufw_status();
    if let Some(status) = active.as_deref().filter(|s| s.contains("Status: active")) {
        for r in &want {
            let open = status
                .lines()
                .any(|l| l.split_whitespace().next() == Some(r.as_str()) && l.contains("ALLOW"));
            // a rule that is there already is not this agent's (the owner's, the node's): it is never closed here
            if !open && crate::sys::logged("firewall", "ufw", &["allow", r], UFW_SECS) {
                eprintln!("firewall: opened {}", r);
                st.opened.insert(r.clone());
            }
        }
    }
    for r in close {
        if crate::sys::logged("firewall", "ufw", &["delete", "allow", &r], UFW_SECS) {
            eprintln!("firewall: closed {} (no tunnel needs it)", r);
            st.opened.remove(&r);
        }
    }
    st.want = want;
    save(&st);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_own_rules_close_and_ssh_is_never_touched() {
        let st = State {
            want: BTreeSet::new(),
            opened: ["20000/udp", "22/tcp", "443/tcp", "8443/tcp"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        let want: BTreeSet<String> = ["20001/udp", "2222/tcp", "bad", "0/tcp", "1;x/tcp"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let ssh: BTreeSet<u16> = [22, 2222].into_iter().collect();
        let node: BTreeSet<String> = ["443/tcp".to_string()].into_iter().collect();
        let (w, close) = plan(&st, &want, &ssh, &node);
        assert_eq!(
            w.into_iter().collect::<Vec<_>>(),
            vec!["20001/udp".to_string()]
        );
        assert_eq!(close, vec!["20000/udp".to_string(), "8443/tcp".to_string()]);
    }

    #[test]
    fn listeners_and_entries_want_their_ports() {
        let hq = Spec {
            id: "t".into(),
            role: "entry".into(),
            mode: "reverse".into(),
            transport: "hq".into(),
            port: 20000,
            udp: vec!["51820".into()],
            tcp: vec!["443".into()],
            ..Default::default()
        };
        let w = wanted(std::slice::from_ref(&hq));
        assert_eq!(
            w.into_iter().collect::<Vec<_>>(),
            vec![
                "20000/udp".to_string(),
                "443/tcp".to_string(),
                "51820/udp".to_string()
            ]
        );
        // the exit of a reverse tunnel dials out: nothing to open; a loopback entry neither
        let mut x = hq.clone();
        x.role = "exit".into();
        assert!(wanted(&[x]).is_empty());
        let mut lo = hq;
        lo.mode = "direct".into();
        lo.bind = "127.0.0.1".into();
        assert!(wanted(&[lo]).is_empty());
    }
}
