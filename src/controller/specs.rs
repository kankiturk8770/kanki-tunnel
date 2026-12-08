//! What each agent runs: the tunnels it is an end of, turned into engine specs.
use super::db::Agent;
use crate::api::Tunnel;
use crate::tunnel::awg::{self, AwgSpec};
use crate::tunnel::engine::{host_port, Spec};
use crate::tunnel::kfwd::FwdSpec;
use std::collections::HashMap;

/// The address the dialer of `t` uses for its listening side `listener`
fn listener_host(t: &Tunnel, agents: &HashMap<String, Agent>, listener: &str) -> String {
    if !t.dial.trim().is_empty() {
        return t.dial.trim().to_string();
    }
    agents
        .get(listener)
        .map(|a| a.dial_host().to_string())
        .unwrap_or_default()
}

/// A kernel forward's peer: the IPv4 the other agent is seen from (a name may sit behind a CDN), else its
/// written address
fn fwd_peer(agents: &HashMap<String, Agent>, id: &str) -> String {
    match agents.get(id) {
        Some(a) if a.seen_ip.parse::<std::net::Ipv4Addr>().is_ok() => a.seen_ip.clone(),
        Some(a) => a.addr.trim().to_string(),
        None => String::new(),
    }
}

fn link_spec(t: &Tunnel, agents: &HashMap<String, Agent>, me: &str) -> Spec {
    let role = if t.entry == me { "entry" } else { "exit" };
    let listener = t.listener().to_string();
    // only the dialer uses `remote`: a listener given one would restart whenever the peer's address changed
    let remote = if listener == me {
        String::new()
    } else {
        let h = listener_host(t, agents, &listener);
        if h.is_empty() {
            String::new()
        } else {
            host_port(&h, t.port)
        }
    };
    Spec {
        id: t.id.clone(),
        name: t.name.clone(),
        role: role.into(),
        mode: t.mode.clone(),
        transport: t.transport.clone(),
        port: t.port,
        remote,
        token: t.token.clone(),
        conns: t.conns,
        sni: t.sni.clone(),
        host: t.host.clone(),
        path: t.path.clone(),
        frag: t.frag,
        tcp: t.tcp.clone(),
        udp: t.udp.clone(),
        target: t.target.clone(),
        fec: t.fec.clone(),
        dup: t.dup,
        bind: if role == "entry" {
            t.bind.clone()
        } else {
            String::new()
        },
        ..Default::default()
    }
}

fn awg_spec(t: &Tunnel, agents: &HashMap<String, Agent>, me: &str) -> Option<AwgSpec> {
    let c = t.awg.as_ref()?;
    let entry = t.entry == me;
    let listener = t.listener().to_string();
    let (endpoint, open_udp) = if c.wrap {
        // the engine carries the UDP; the interface only talks to this machine
        (
            if entry {
                format!("127.0.0.1:{}", c.wrap_port)
            } else {
                String::new()
            },
            0,
        )
    } else if listener == me {
        (String::new(), c.port)
    } else {
        let h = listener_host(t, agents, &listener);
        (
            if h.is_empty() {
                String::new()
            } else {
                host_port(&h, c.port)
            },
            0,
        )
    };
    Some(AwgSpec {
        tid: t.id.clone(),
        iface: awg::iface_name(&t.id),
        role: if entry { "entry" } else { "exit" }.into(),
        private: if entry {
            c.entry_priv.clone()
        } else {
            c.exit_priv.clone()
        },
        peer_pub: if entry {
            c.exit_pub.clone()
        } else {
            c.entry_pub.clone()
        },
        psk: c.psk.clone(),
        address: format!("{}/30", if entry { c.entry_ip() } else { c.exit_ip() }),
        peer_ip: if entry { c.exit_ip() } else { c.entry_ip() },
        listen: c.port,
        endpoint,
        keepalive: c.keepalive,
        mtu: c.mtu_or_default(),
        params: c.params.clone(),
        lockdown: c.wrap && c.lockdown,
        nat_exit: c.nat_exit,
        routes: c.routes.clone(),
        src_routes: if entry { c.src_routes.clone() } else { vec![] },
        fwd_tcp: c.fwd_tcp.clone(),
        fwd_udp: c.fwd_udp.clone(),
        fwd_target: c.fwd_target.clone(),
        open_udp,
        table: 20000 + c.n as u32,
    })
}

/// The specs agent `me` runs now
pub fn specs_for(tunnels: &[Tunnel], agents: &HashMap<String, Agent>, me: &str) -> Vec<Spec> {
    let mut out = vec![];
    for t in tunnels {
        if !t.enabled || (t.entry != me && t.exit != me) || t.entry == t.exit {
            continue;
        }
        let role = if t.entry == me { "entry" } else { "exit" };
        match t.kind.as_str() {
            "awg" => {
                let Some(a) = awg_spec(t, agents, me) else {
                    continue;
                };
                let wrap = t
                    .awg
                    .as_ref()
                    .filter(|c| c.wrap)
                    .map(|c| (c.wrap_port, c.port));
                out.push(Spec {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    role: role.into(),
                    transport: "awg".into(),
                    awg: Some(a),
                    ..Default::default()
                });
                // a wrapped AmneziaWG link: one engine link carries its UDP, entry 127.0.0.1:wrap_port ->
                // exit 127.0.0.1:port
                if let Some((wp, p)) = wrap {
                    let mut w = t.clone();
                    w.id = format!("{}~w", t.id);
                    w.tcp = vec![];
                    w.udp = vec![format!("{}:{}", wp, p)];
                    w.target = "127.0.0.1".into();
                    let mut s = link_spec(&w, agents, me);
                    s.bind = "127.0.0.1".into();
                    out.push(s);
                }
            }
            "fwd" => {
                let Some(f) = &t.fwd else {
                    continue;
                };
                let peer = fwd_peer(agents, if role == "entry" { &t.exit } else { &t.entry });
                out.push(Spec {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    role: role.into(),
                    transport: "fwd".into(),
                    tcp: t.tcp.clone(),
                    udp: t.udp.clone(),
                    fwd: Some(FwdSpec {
                        tid: t.id.clone(),
                        role: role.into(),
                        mode: f.mode.clone(),
                        peer,
                        n: f.n,
                        tcp: t.tcp.clone(),
                        udp: t.udp.clone(),
                        target: t.target.clone(),
                    }),
                    ..Default::default()
                });
            }
            _ => out.push(link_spec(t, agents, me)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::awg::AwgCfg;

    fn agents() -> HashMap<String, Agent> {
        let mut m = HashMap::new();
        for (id, addr, ip) in [("ir1", "", "5.6.7.8"), ("de1", "de.example.com", "9.9.9.9")] {
            m.insert(
                id.to_string(),
                Agent {
                    id: id.into(),
                    addr: addr.into(),
                    seen_ip: ip.into(),
                    ..Default::default()
                },
            );
        }
        m
    }

    fn link(mode: &str) -> Tunnel {
        Tunnel {
            id: "t1".into(),
            name: "T".into(),
            entry: "ir1".into(),
            exit: "de1".into(),
            kind: "link".into(),
            mode: mode.into(),
            transport: "hq".into(),
            port: 20000,
            token: "0123456789abcdef0123".into(),
            udp: vec!["51820".into()],
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn only_the_dialer_gets_the_address_of_the_listener() {
        let a = agents();
        // reverse: the exit dials the entry, which is seen from 5.6.7.8
        let ts = [link("reverse")];
        let e = specs_for(&ts, &a, "ir1");
        let x = specs_for(&ts, &a, "de1");
        assert_eq!((e[0].role.as_str(), e[0].remote.as_str()), ("entry", ""));
        assert_eq!(
            (x[0].role.as_str(), x[0].remote.as_str()),
            ("exit", "5.6.7.8:20000")
        );
        // direct: the entry dials the exit's written address
        let ts = [link("direct")];
        assert_eq!(specs_for(&ts, &a, "ir1")[0].remote, "de.example.com:20000");
        assert_eq!(specs_for(&ts, &a, "de1")[0].remote, "");
        // a third agent runs nothing; a disabled tunnel runs nowhere
        assert!(specs_for(&ts, &a, "tr1").is_empty());
        let mut off = link("direct");
        off.enabled = false;
        assert!(specs_for(&[off], &a, "ir1").is_empty());
    }

    /// a tunnel bound to 127.0.0.1 opens its forwarded ports on the entry machine only; the exit never binds
    #[test]
    fn the_bind_address_is_the_entrys_only() {
        let a = agents();
        let mut t = link("reverse");
        t.bind = "127.0.0.1".into();
        let e = specs_for(std::slice::from_ref(&t), &a, "ir1");
        let x = specs_for(std::slice::from_ref(&t), &a, "de1");
        assert_eq!((e[0].bind.as_str(), x[0].bind.as_str()), ("127.0.0.1", ""));
        t.bind = "not an ip".into();
        assert!(t.check().is_err());
        t.bind = String::new();
        assert!(t.check().is_ok());
    }

    #[test]
    fn a_wrapped_amneziawg_link_gets_its_carrier() {
        let a = agents();
        let mut t = link("reverse");
        t.kind = "awg".into();
        t.udp = vec![];
        t.awg = Some(AwgCfg {
            n: 3,
            port: 51900,
            wrap: true,
            wrap_port: 41003,
            entry_priv: "a".into(),
            exit_priv: "b".into(),
            entry_pub: "A".into(),
            exit_pub: "B".into(),
            ..Default::default()
        });
        let e = specs_for(std::slice::from_ref(&t), &a, "ir1");
        assert_eq!(e.len(), 2);
        let w = e[0].awg.as_ref().expect("awg");
        assert_eq!((w.private.as_str(), w.peer_pub.as_str()), ("a", "B"));
        assert_eq!(w.endpoint, "127.0.0.1:41003");
        assert_eq!(e[1].id, "t1~w");
        assert_eq!(e[1].udp, vec!["41003:51900".to_string()]);
        assert_eq!(e[1].bind, "127.0.0.1");
        let x = specs_for(&[t], &a, "de1");
        assert_eq!(x[0].awg.as_ref().map(|w| w.private.as_str()), Some("b"));
        assert_eq!(x[1].remote, "5.6.7.8:20000");
    }
}
