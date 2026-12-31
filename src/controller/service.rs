//! Tunnel rules that need the whole list: new ids, tokens and keys, free ports and numbers, and no two
//! enabled tunnels taking the same port on the same agent.
use crate::api::{AwgInput, Tunnel, TunnelInput};
use crate::tunnel::awg::{self, AwgCfg};
use crate::tunnel::kfwd::FwdCfg;
use std::collections::HashSet;

/// where a link without a port of its own starts looking for a free one
pub const AUTO_PORT: u16 = 20000;
/// where a wrapped AmneziaWG link's local port is put (+ its number)
const WRAP_PORT_BASE: u16 = 41000;
/// ports no tunnel may take (SSH)
const RESERVED: &[u16] = &[22];
/// AmneziaWG and GRE links are numbered 1..=MAX_LINK_N (their /30 inside 10.88.N / 10.89.N)
const MAX_LINK_N: u8 = 250;
/// AmneziaWG obfuscation profiles
const AWG_PROFILES: &[&str] = &["classic", "heavy", "mimic"];

/// A new id: 10 lowercase hex digits from the OS CSPRNG
pub fn new_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 5];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// A new join token for agent `id`: (the token "kt1.<id>.<32 random>", its SHA-256 hex (the only form
/// kept), its end)
pub fn join_token(id: &str, now: i64, ttl: i64) -> (String, String, i64) {
    let token = format!("kt1.{}.{}", id, crate::util::rand_token(32));
    let hash = join_hash(&token);
    (token, hash, now + ttl)
}

pub fn join_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A network wider than /8 sent through the link would also catch the server's own SSH / control traffic
fn wide_check(list: Vec<String>) -> Result<Vec<String>, String> {
    for c in &list {
        let bits: u8 = c
            .split_once('/')
            .and_then(|x| x.1.parse().ok())
            .unwrap_or(32);
        if bits < 8 {
            return Err(format!(
                "{} is too wide: it would also catch the server's own connections; use /8 or narrower",
                c
            ));
        }
    }
    Ok(list)
}

fn free_n(used: &HashSet<u8>) -> Result<u8, String> {
    (1..=MAX_LINK_N)
        .find(|n| !used.contains(n))
        .ok_or_else(|| format!("at most {} such links", MAX_LINK_N))
}

/// The AmneziaWG part from what the admin chose; keys, PSK, number and obfuscation are kept from `old`
/// unless new keys are asked for
fn awg_from(input: &AwgInput, old: Option<&AwgCfg>, others: &[Tunnel]) -> Result<AwgCfg, String> {
    let mut c = old.cloned().unwrap_or_default();
    if c.n == 0 {
        let used: HashSet<u8> = others
            .iter()
            .filter_map(|o| o.awg.as_ref())
            .map(|a| a.n)
            .collect();
        c.n = free_n(&used)?;
    }
    if c.entry_priv.is_empty() || c.exit_priv.is_empty() || input.regen_keys {
        let (ep, eb) = awg::gen_keypair();
        let (xp, xb) = awg::gen_keypair();
        c.entry_priv = ep;
        c.entry_pub = eb;
        c.exit_priv = xp;
        c.exit_pub = xb;
        c.psk = awg::gen_psk();
    }
    let profile = if input.profile.is_empty() {
        "classic"
    } else {
        input.profile.as_str()
    };
    if !AWG_PROFILES.contains(&profile) {
        return Err(format!("profile is one of {}", AWG_PROFILES.join(", ")));
    }
    if profile != c.profile || c.params.is_empty() {
        c.profile = profile.into();
        c.params = awg::gen_params(profile);
    }
    if input.port == 0 {
        return Err("the AmneziaWG port is required".into());
    }
    c.port = input.port;
    c.mtu = if input.mtu == 0 {
        0
    } else if (1000..=1500).contains(&input.mtu) {
        input.mtu
    } else {
        return Err("mtu is 0 (default) or 1000..=1500".into());
    };
    if input.keepalive > 600 {
        return Err("keepalive is 0..=600 seconds".into());
    }
    c.keepalive = input.keepalive;
    c.wrap = input.wrap;
    c.wrap_port = if input.wrap && input.wrap_port == 0 {
        WRAP_PORT_BASE + c.n as u16
    } else {
        input.wrap_port
    };
    c.lockdown = input.lockdown;
    c.nat_exit = input.nat_exit;
    c.routes = wide_check(awg::clean_cidrs(&input.routes))?;
    c.src_routes = wide_check(awg::clean_cidrs(&input.src_routes))?;
    if c.routes.len() != input.routes.len() || c.src_routes.len() != input.src_routes.len() {
        return Err("routes are IPv4 networks like 10.8.0.0/24".into());
    }
    c.fwd_tcp = input.fwd_tcp.clone();
    c.fwd_udp = input.fwd_udp.clone();
    let ft = input.fwd_target.trim();
    if !ft.is_empty() && ft.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("the forward target must be an IPv4 address".into());
    }
    c.fwd_target = ft.to_string();
    Ok(c)
}

fn fwd_from(input: &FwdCfg, old: Option<&FwdCfg>, others: &[Tunnel]) -> Result<FwdCfg, String> {
    let mut f = FwdCfg {
        mode: input.mode.clone(),
        n: old.map(|o| o.n).unwrap_or(0),
    };
    if f.gre() && f.n == 0 {
        let used: HashSet<u8> = others
            .iter()
            .filter_map(|o| o.fwd.as_ref())
            .filter(|x| x.gre())
            .map(|x| x.n)
            .collect();
        f.n = free_n(&used)?;
    }
    if !f.gre() {
        f.n = 0;
    }
    Ok(f)
}

/// A tunnel from the admin's input: a new one (`old` None) or a change of `old` (its id, token, creation
/// time and keys stay). `others` = every other tunnel.
pub fn build(
    input: &TunnelInput,
    old: Option<&Tunnel>,
    others: &[Tunnel],
    now: i64,
) -> Result<Tunnel, String> {
    let kind = if input.kind.is_empty() {
        "link"
    } else {
        input.kind.as_str()
    };
    let mut t = Tunnel {
        id: old.map(|o| o.id.clone()).unwrap_or_else(new_id),
        name: input.name.trim().to_string(),
        entry: input.entry.clone(),
        exit: input.exit.clone(),
        kind: kind.into(),
        mode: if input.mode.is_empty() {
            "reverse".into()
        } else {
            input.mode.clone()
        },
        transport: if input.transport.is_empty() && kind != "fwd" {
            "tcp".into()
        } else {
            input.transport.clone()
        },
        port: input.port,
        conns: input.conns,
        token: old
            .map(|o| o.token.clone())
            .filter(|x| !x.is_empty())
            .unwrap_or_else(|| crate::util::rand_token(32)),
        tcp: input.tcp.clone(),
        udp: input.udp.clone(),
        target: input.target.trim().to_string(),
        sni: input.sni.trim().to_string(),
        host: input.host.trim().to_string(),
        path: input.path.trim().to_string(),
        dial: input.dial.trim().to_string(),
        bind: input.bind.trim().to_string(),
        frag: input.frag,
        fec: input.fec.trim().to_string(),
        dup: input.dup,
        enabled: input
            .enabled
            .unwrap_or_else(|| old.map(|o| o.enabled).unwrap_or(true)),
        created: old.map(|o| o.created).unwrap_or(now),
        awg: None,
        fwd: None,
    };
    if t.name.is_empty() {
        t.name = format!("{}-{}", t.entry, t.exit).to_uppercase();
    }
    match kind {
        "awg" => {
            let a = input
                .awg
                .as_ref()
                .ok_or("an awg tunnel needs its awg part")?;
            let c = awg_from(a, old.and_then(|o| o.awg.as_ref()), others)?;
            if !c.wrap {
                t.transport = String::new();
                t.port = 0;
            }
            t.tcp = vec![];
            t.udp = vec![];
            t.awg = Some(c);
        }
        "fwd" => {
            let f = input
                .fwd
                .as_ref()
                .ok_or("a fwd tunnel needs its fwd part")?;
            t.transport = String::new();
            t.port = 0;
            t.fwd = Some(fwd_from(f, old.and_then(|o| o.fwd.as_ref()), others)?);
        }
        _ => {}
    }
    let needs_port = kind == "link" || t.awg.as_ref().is_some_and(|a| a.wrap);
    if needs_port && t.port == 0 {
        t.port = free_port(&t, others)?;
    }
    t.check()?;
    if t.enabled {
        clash(&t, others)?;
    }
    Ok(t)
}

/// The first port from `AUTO_PORT` up that is free on the listening agent (TCP and UDP): neither another tunnel's nor
/// one `t` itself takes there for something else
fn free_port(t: &Tunnel, others: &[Tunnel]) -> Result<u16, String> {
    let l = t.listener();
    let taken: HashSet<u16> = others
        .iter()
        .chain([t])
        .flat_map(|o| o.needs())
        .filter(|(a, _, _)| a == l)
        .map(|(_, p, _)| p)
        .collect();
    (AUTO_PORT..=u16::MAX)
        .find(|p| !taken.contains(p))
        .ok_or_else(|| "no free port on the listening agent".into())
}

/// What `t` takes on its agents; refuses one that takes a reserved port, or the same port twice
fn self_clash(t: &Tunnel) -> Result<HashSet<(String, u16, bool)>, String> {
    let mut own = HashSet::new();
    for n in t.needs() {
        if RESERVED.contains(&n.1) {
            return Err(format!("port {} is reserved (SSH)", n.1));
        }
        if !own.insert(n.clone()) {
            return Err(format!(
                "port {}/{} is used twice on {} by this tunnel",
                n.1,
                if n.2 { "udp" } else { "tcp" },
                n.0
            ));
        }
    }
    Ok(own)
}

/// Refuses a tunnel whose ports clash with each other (`self_clash`) or with those of another enabled tunnel on the
/// same agent
pub fn clash(t: &Tunnel, others: &[Tunnel]) -> Result<(), String> {
    let own = self_clash(t)?;
    for o in others.iter().filter(|o| o.enabled && o.id != t.id) {
        for n in o.needs() {
            if own.contains(&n) {
                return Err(format!(
                    "port {}/{} on {} is taken by tunnel {} ({})",
                    n.1,
                    if n.2 { "udp" } else { "tcp" },
                    n.0,
                    o.name,
                    o.id
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> TunnelInput {
        TunnelInput {
            entry: "ir1".into(),
            exit: "de1".into(),
            transport: "hq".into(),
            udp: vec!["51820".into()],
            ..Default::default()
        }
    }

    #[test]
    fn a_new_link_gets_an_id_a_token_and_a_free_port() {
        let a = build(&input(), None, &[], 5).expect("built");
        assert_eq!(
            (a.kind.as_str(), a.mode.as_str(), a.port),
            ("link", "reverse", AUTO_PORT)
        );
        assert!(crate::api::id_ok(&a.id) && a.token.len() == 32 && a.enabled);
        assert_eq!(a.name, "IR1-DE1");
        // a second one on the same entry takes the next port; the same forwarded port clashes
        let mut i = input();
        i.udp = vec!["51821".into()];
        let b = build(&i, None, std::slice::from_ref(&a), 6).expect("second");
        assert_eq!(b.port, AUTO_PORT + 1);
        let err = build(&input(), None, &[a.clone(), b.clone()], 7).expect_err("clash");
        assert!(err.contains("51820/udp"), "{}", err);
        // a disabled tunnel does not hold its ports
        let mut off = a.clone();
        off.enabled = false;
        assert!(build(&input(), None, &[off], 8).is_ok());
        // SSH is never taken
        let mut s = input();
        s.tcp = vec!["22".into()];
        assert!(build(&s, None, &[], 9)
            .expect_err("ssh")
            .contains("reserved"));
    }

    #[test]
    fn a_change_keeps_identity_and_keys() {
        let mut i = input();
        i.kind = "awg".into();
        i.transport = String::new();
        i.udp = vec![];
        i.awg = Some(AwgInput {
            port: 51900,
            ..Default::default()
        });
        let a = build(&i, None, &[], 5).expect("awg");
        let c = a.awg.clone().expect("cfg");
        assert!(c.n == 1 && !c.entry_priv.is_empty() && c.params.len() > 3);
        assert_eq!((a.port, a.transport.as_str()), (0, ""));
        i.name = "renamed".into();
        let b = build(&i, Some(&a), &[], 99).expect("changed");
        assert_eq!(
            (b.id.as_str(), b.created, b.token.as_str()),
            (a.id.as_str(), 5, a.token.as_str())
        );
        assert_eq!(b.awg.as_ref().map(|x| &x.entry_priv), Some(&c.entry_priv));
        // new keys only when asked
        if let Some(x) = i.awg.as_mut() {
            x.regen_keys = true;
        }
        let k = build(&i, Some(&b), &[], 100).expect("rekeyed");
        assert_ne!(k.awg.as_ref().map(|x| &x.entry_priv), Some(&c.entry_priv));
        // wide routes are refused
        if let Some(x) = i.awg.as_mut() {
            x.routes = vec!["0.0.0.0/0".into()];
        }
        assert!(build(&i, Some(&b), &[], 101).is_err());
    }

    /// A wrapped AmneziaWG link over `transport` (the entry listens): the link's port, the interface's, the wrapper's
    fn wrapped(entry: &str, exit: &str, transport: &str, ports: [u16; 3]) -> TunnelInput {
        TunnelInput {
            kind: "awg".into(),
            entry: entry.into(),
            exit: exit.into(),
            transport: transport.into(),
            port: ports[0],
            awg: Some(AwgInput {
                port: ports[1],
                wrap: true,
                wrap_port: ports[2],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// 4.3.5: both interfaces of an AmneziaWG link bind its port. Only the wrapper's was checked, so a second link on
    /// the same server was saved and then failed there («Address already in use»)
    #[test]
    fn the_port_of_an_amneziawg_link_is_taken_on_both_ends() {
        let one = wrapped("ir1", "de1", "hq", [20000, 51900, 41001]);
        let a = build(&one, None, &[], 1).expect("a valid wrapped link");
        assert!(self_clash(&a).is_ok() && clash(&a, &[]).is_ok());
        // a change of it is not in its own way
        assert!(build(&one, Some(&a), std::slice::from_ref(&a), 2).is_ok());
        let have = std::slice::from_ref(&a);
        for (entry, exit, on) in [("ir1", "de2", "ir1"), ("ir2", "de1", "de1")] {
            let mut two = wrapped(entry, exit, "hq", [20001, 51900, 41002]);
            let e = build(&two, None, have, 3).expect_err("the same port");
            assert!(e.contains(&format!("51900/udp on {on} is taken")), "{e}");
            // the same without a wrapper, whichever side dials
            for mode in ["reverse", "direct"] {
                let mut plain = two.clone();
                plain.mode = mode.into();
                if let Some(x) = plain.awg.as_mut() {
                    x.wrap = false;
                }
                let e = build(&plain, None, have, 3).expect_err("the same port");
                assert!(e.contains("51900/udp"), "{mode}: {e}");
            }
            if let Some(x) = two.awg.as_mut() {
                x.port = 51901;
            }
            assert!(build(&two, None, have, 4).is_ok());
        }
        // other servers: the same port is free there
        let far = wrapped("ir2", "de2", "hq", [20000, 51900, 41001]);
        assert!(build(&far, None, have, 5).is_ok());
    }

    #[test]
    fn a_wrapped_link_does_not_take_one_port_twice() {
        // the link and the interface, both UDP on the entry
        let same = |transport| wrapped("ir1", "de1", transport, [51900, 51900, 41001]);
        let e = build(&same("hq"), None, &[], 1).expect_err("twice");
        assert!(e.contains("51900/udp is used twice on ir1"), "{e}");
        // … or on the exit, when that one listens
        let mut d = same("kcp");
        d.mode = "direct".into();
        let e = build(&d, None, &[], 1).expect_err("twice");
        assert!(e.contains("51900/udp is used twice on de1"), "{e}");
        // over TCP the link's port is another one
        assert!(build(&same("wss"), None, &[], 1).is_ok());
        // the interface and the wrapper
        let mut t = build(&same("wss"), None, &[], 1).expect("built");
        if let Some(a) = t.awg.as_mut() {
            a.wrap_port = a.port;
        }
        assert!(self_clash(&t).is_err() && t.check().is_err());
        // a port the controller chooses is not the interface's
        let auto = wrapped("ir1", "de1", "hq", [0, AUTO_PORT, 0]);
        assert_eq!(
            build(&auto, None, &[], 1).map(|t| t.port),
            Ok(AUTO_PORT + 1)
        );
    }

    #[test]
    fn gre_links_are_numbered() {
        let mut i = input();
        i.kind = "fwd".into();
        i.transport = String::new();
        i.udp = vec!["51820".into()];
        i.fwd = Some(FwdCfg {
            mode: "gre".into(),
            n: 0,
        });
        let a = build(&i, None, &[], 1).expect("gre");
        assert_eq!(a.fwd.as_ref().map(|f| f.n), Some(1));
        i.udp = vec!["51821".into()];
        let b = build(&i, None, &[a], 2).expect("gre 2");
        assert_eq!(b.fwd.as_ref().map(|f| f.n), Some(2));
    }
}
