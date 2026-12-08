//! `kanki-tunnel import <file>`: takes the tunnels of a Kanki panel (written by `kanki-panel tunnel-export`)
//! into the controller's database. Every tunnel server becomes an agent waiting for its join token; every
//! tunnel keeps its id, ends, ports and token. Transports and kinds that no longer exist move to the nearest
//! one that does, and each such move is listed in the report:
//!   tcp -> tcp (1 link) · tcpmux -> tcp (its links) · ws, cdn -> wss · quic, dual -> hq
//!   hy2 (a layer-3 Hysteria2 link) -> awg (new keys, its source routes and ports kept)
//!   kup (udp2raw) -> a faketcp link carrying the same UDP ports
use crate::api::{self, AwgInput, Tunnel, TunnelInput};
use crate::controller::db::{self, Agent};
use crate::tunnel::awg::AwgCfg;
use crate::tunnel::kfwd::FwdCfg;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize, Default)]
#[serde(default)]
struct OldServer {
    id: String,
    name: String,
    addr: String,
    /// the panel's VPN node of the same machine
    node: String,
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
struct OldTunnel {
    id: String,
    name: String,
    entry: String,
    exit: String,
    mode: String,
    transport: String,
    port: u16,
    conns: u32,
    token: String,
    tcp: Vec<String>,
    udp: Vec<String>,
    target: String,
    sni: String,
    host: String,
    path: String,
    dial: String,
    frag: bool,
    enabled: bool,
    created: i64,
    kind: String,
    awg: Option<AwgCfg>,
    fwd: Option<FwdCfg>,
    hy2: Value,
    fec: String,
    dup: bool,
}

/// What `kanki-panel tunnel-export` writes
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Export {
    /// the panel's own server ("local" in its tunnels): its name and address
    local_name: String,
    local_addr: String,
    servers: Vec<OldServer>,
    tunnels: Vec<OldTunnel>,
}

/// An agent id from a panel server id: lowercase, [a-z0-9-], at most 32
fn agent_id(old: &str) -> String {
    if old == "local" {
        return "panel".into();
    }
    let s: String = old
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(32)
        .collect();
    if api::id_ok(&s) {
        s
    } else {
        crate::controller::service::new_id()
    }
}

/// The transport of today for one of before, and a note when it changed
fn transport_now(tr: &str) -> (String, Option<&'static str>) {
    match tr {
        "tcpmux" => ("tcp".into(), None),
        "ws" => ("wss".into(), Some("ws is now wss")),
        "cdn" => (
            "wss".into(),
            Some("cdn is now a direct wss link (no CDN edge)"),
        ),
        "quic" => ("hq".into(), Some("quic is now hq")),
        "dual" => ("hq".into(), Some("dual is now hq")),
        t if crate::tunnel::engine::TRANSPORTS.contains(&t) => (t.into(), None),
        _ => ("tcp".into(), Some("an unknown transport is now tcp")),
    }
}

/// One tunnel of before as one of today (None = it cannot be carried over, with the reason)
fn tunnel_now(
    t: &OldTunnel,
    ids: &std::collections::HashMap<String, String>,
) -> Result<(Tunnel, Vec<String>), String> {
    let entry = ids
        .get(&t.entry)
        .cloned()
        .ok_or_else(|| format!("its entry {} is not a server of the export", t.entry))?;
    let exit = ids
        .get(&t.exit)
        .cloned()
        .ok_or_else(|| format!("its exit {} is not a server of the export", t.exit))?;
    let mut notes = vec![];
    let (transport, note) = transport_now(&t.transport);
    if let Some(n) = note {
        notes.push(n.to_string());
    }
    let id = if api::id_ok(&t.id) {
        t.id.clone()
    } else {
        crate::controller::service::new_id()
    };
    let mut n = Tunnel {
        id,
        name: if api::name_ok(&t.name) {
            t.name.clone()
        } else {
            format!("{}-{}", entry, exit).to_uppercase()
        },
        entry,
        exit,
        kind: "link".into(),
        mode: if t.mode == "direct" {
            "direct".into()
        } else {
            "reverse".into()
        },
        transport,
        port: t.port,
        conns: match t.transport.as_str() {
            "tcp" => 1,
            _ => t.conns.min(crate::tunnel::engine::MAX_LINKS),
        },
        token: if t.token.len() >= 16 {
            t.token.clone()
        } else {
            crate::util::rand_token(32)
        },
        tcp: t.tcp.clone(),
        udp: t.udp.clone(),
        target: t.target.clone(),
        sni: t.sni.clone(),
        host: t.host.clone(),
        path: t.path.clone(),
        dial: if t.transport == "cdn" {
            String::new()
        } else {
            t.dial.clone()
        },
        frag: t.frag,
        fec: t.fec.clone(),
        dup: t.dup,
        enabled: t.enabled,
        created: t.created,
        awg: None,
        fwd: None,
    };
    match t.kind.as_str() {
        "" => {}
        "awg" => {
            let a = t.awg.clone().ok_or("an awg tunnel without its awg part")?;
            n.kind = "awg".into();
            if !a.wrap {
                n.transport = String::new();
                n.port = 0;
            }
            n.tcp = vec![];
            n.udp = vec![];
            n.awg = Some(a);
        }
        "fwd" => {
            n.kind = "fwd".into();
            n.transport = String::new();
            n.port = 0;
            n.fwd = Some(t.fwd.clone().ok_or("a fwd tunnel without its fwd part")?);
        }
        "hy2" => {
            // a layer-3 link: AmneziaWG is the nearest (new keys, the same port, routes and ports)
            let routes: Vec<String> = t.hy2["src_routes"]
                .as_array()
                .map(|v| {
                    v.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let input = AwgInput {
                port: t.hy2["port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(t.port),
                src_routes: routes,
                fwd_tcp: t.tcp.clone(),
                fwd_udp: t.udp.clone(),
                nat_exit: true,
                ..Default::default()
            };
            let ti = TunnelInput {
                name: n.name.clone(),
                entry: n.entry.clone(),
                exit: n.exit.clone(),
                kind: "awg".into(),
                mode: n.mode.clone(),
                enabled: Some(n.enabled),
                awg: Some(input),
                ..Default::default()
            };
            let mut b = crate::controller::service::build(&ti, None, &[], n.created)?;
            b.id = n.id.clone();
            notes.push("hy2 is now awg (new keys)".into());
            return Ok((b, notes));
        }
        "kup" => {
            n.transport = "faketcp".into();
            n.tcp = vec![];
            notes.push("kup is now a faketcp link".into());
        }
        k => return Err(format!("unknown kind {}", k)),
    }
    Ok((n, notes))
}

/// Imports `ex` into the database: (lines of the report, join commands of the new agents)
pub fn import(
    c: &mut rusqlite::Connection,
    ex: &Export,
    url: &str,
    pin: &str,
    now: i64,
) -> db::Res<(Vec<String>, Vec<String>)> {
    let mut report = vec![];
    let mut joins = vec![];
    let tx = c.transaction()?;
    let mut ids = std::collections::HashMap::new();
    let mut servers: Vec<OldServer> = ex
        .servers
        .iter()
        .map(|s| OldServer {
            id: s.id.clone(),
            name: s.name.clone(),
            addr: s.addr.clone(),
            node: s.node.clone(),
        })
        .collect();
    if !servers.iter().any(|s| s.id == "local")
        && ex
            .tunnels
            .iter()
            .any(|t| t.entry == "local" || t.exit == "local")
    {
        servers.push(OldServer {
            id: "local".into(),
            name: if ex.local_name.is_empty() {
                "panel".into()
            } else {
                ex.local_name.clone()
            },
            addr: ex.local_addr.clone(),
            node: "local".into(),
        });
    }
    for s in &servers {
        let id = agent_id(&s.id);
        ids.insert(s.id.clone(), id.clone());
        if db::agent(&tx, &id)?.is_some() {
            report.push(format!("agent {} is already there: kept", id));
            continue;
        }
        let addr = s.addr.trim();
        let a = Agent {
            id: id.clone(),
            name: if api::name_ok(&s.name) {
                s.name.clone()
            } else {
                id.clone()
            },
            reference: if s.node.is_empty() {
                s.id.clone()
            } else {
                s.node.clone()
            },
            addr: if api::host_ok(addr) {
                addr.to_string()
            } else {
                String::new()
            },
            created: now,
            ..Default::default()
        };
        db::agent_insert(&tx, &a)?;
        let (token, hash, exp) =
            crate::controller::service::join_token(&id, now, api::JOIN_TTL_SECS * 7);
        db::set_join(&tx, &id, &hash, exp)?;
        joins.push(format!(
            "{} ({}): kanki-tunnel enroll --url {} --pin {} --join {}",
            a.name, id, url, pin, token
        ));
    }
    let mut done: Vec<Tunnel> = db::tunnels(&tx)?;
    for t in &ex.tunnels {
        match tunnel_now(t, &ids) {
            Ok((mut n, notes)) => {
                if done.iter().any(|d| d.id == n.id) {
                    report.push(format!("tunnel {} is already there: kept", n.id));
                    continue;
                }
                if let Err(e) = n.check() {
                    report.push(format!("tunnel {} ({}) skipped: {}", t.id, t.name, e));
                    continue;
                }
                if n.enabled {
                    if let Err(e) = crate::controller::service::clash(&n, &done) {
                        n.enabled = false;
                        report.push(format!("tunnel {} ({}) imported OFF: {}", n.id, n.name, e));
                    }
                }
                db::tunnel_put(&tx, &n)?;
                for x in notes {
                    report.push(format!("tunnel {} ({}): {}", n.id, n.name, x));
                }
                done.push(n);
            }
            Err(e) => report.push(format!("tunnel {} ({}) skipped: {}", t.id, t.name, e)),
        }
    }
    tx.commit()?;
    report.push(format!(
        "{} agent(s), {} tunnel(s) in the controller",
        ids.len(),
        done.len()
    ));
    Ok((report, joins))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panel_export_comes_over_with_its_old_transports_mapped() {
        let ex: Export = serde_json::from_value(serde_json::json!({
            "local_name": "Panel", "local_addr": "panel.example.com",
            "servers": [
                {"id": "IR_1", "name": "Iran 1", "addr": "5.6.7.8", "node": "n3"},
                {"id": "de1", "name": "Germany", "addr": ""}
            ],
            "tunnels": [
                {"id": "a1", "name": "mux", "entry": "IR_1", "exit": "de1", "transport": "tcpmux", "conns": 4,
                 "port": 20000, "token": "0123456789abcdef0123", "udp": ["51820"], "enabled": true},
                {"id": "a2", "name": "cdn", "entry": "IR_1", "exit": "de1", "transport": "cdn", "dial": "1.1.1.1",
                 "port": 20001, "token": "0123456789abcdef0123", "tcp": ["443"], "enabled": true},
                {"id": "a3", "name": "same port", "entry": "IR_1", "exit": "de1", "transport": "kcp",
                 "port": 20002, "token": "0123456789abcdef0123", "udp": ["51820"], "enabled": true},
                {"id": "a4", "name": "to panel", "entry": "IR_1", "exit": "local", "transport": "quic",
                 "port": 20003, "token": "0123456789abcdef0123", "tcp": ["8443"], "enabled": true},
                {"id": "a5", "name": "ghost", "entry": "IR_1", "exit": "zz", "transport": "tcp",
                 "port": 20004, "token": "0123456789abcdef0123", "tcp": ["1"], "enabled": true},
                {"id": "a6", "name": "kup", "kind": "kup", "entry": "IR_1", "exit": "de1", "port": 20005,
                 "token": "0123456789abcdef0123", "udp": ["9000"], "enabled": true}
            ]
        }))
        .expect("export");
        let db = db::Db::memory().expect("db");
        let (report, joins) = db
            .with(|c| import(c, &ex, "https://c.example:7443", &"ab".repeat(32), 100))
            .expect("import");
        assert_eq!(joins.len(), 3, "{:?}", joins);
        let all = db.with(|c| db::tunnels(c)).expect("tunnels");
        let t = |id: &str| all.iter().find(|x| x.id == id).cloned().expect(id);
        assert_eq!(
            (
                t("a1").transport.as_str(),
                t("a1").conns,
                t("a1").entry.as_str()
            ),
            ("tcp", 4, "ir-1")
        );
        assert_eq!(
            (t("a2").transport.as_str(), t("a2").dial.as_str()),
            ("wss", "")
        );
        assert!(!t("a3").enabled, "a clash is imported off");
        assert_eq!(
            (t("a4").transport.as_str(), t("a4").exit.as_str()),
            ("hq", "panel")
        );
        assert_eq!(t("a6").transport, "faketcp");
        assert!(all.iter().all(|x| x.id != "a5"));
        let text = report.join("\n");
        assert!(
            text.contains("a5") && text.contains("imported OFF") && text.contains("cdn is now"),
            "{}",
            text
        );
        let a = db
            .with(|c| db::agent_by_key(c, "n3"))
            .expect("agent")
            .expect("by ref");
        assert_eq!((a.id.as_str(), a.addr.as_str()), ("ir-1", "5.6.7.8"));
        // a second import keeps what is there
        let (again, _) = db
            .with(|c| import(c, &ex, "https://c.example:7443", &"ab".repeat(32), 200))
            .expect("again");
        assert!(again.iter().any(|l| l.contains("already there")));
    }
}
