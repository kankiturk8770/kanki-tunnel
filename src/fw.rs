//! The firewall ports the agent's tunnels need, opened in ufw when ufw is installed and on, and closed
//! again when no tunnel needs them. Only rules this agent opened are ever deleted, never an SSH port, and
//! never a rule the Kanki node on the same machine still needs (its owners in `/var/lib/kanki/fw.json`).
//!
//! The wanted rules are kept in `STATE` (`{"want": [...], "opened": [...]}`): the Kanki node's firewall
//! guard reads `want` there and keeps these ports open too. Each program reads the other's state only, under the lock of
//! whoever writes it (`<state>.lock`), and a state that does not read (`<state>.bak`, the last good copy, neither) is not
//! «nobody needs a port»: nothing is closed until it does.
use crate::api::link_protos;
use crate::tunnel::engine::{parse_ports, Spec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub const STATE: &str = "/var/lib/kanki-tunnel/fw.json";
/// the Kanki node's own firewall state (read only)
const NODE_STATE: &str = "/var/lib/kanki/fw.json";
const UFW_SECS: u64 = 20;

/// The two states `sync` works with
struct Files<'a> {
    own: &'a str,
    node: &'a str,
}
const HERE: Files = Files {
    own: STATE,
    node: NODE_STATE,
};
/// One run of ufw: (exit status 0, what it said)
type Ufw<'a> = &'a dyn Fn(&[&str]) -> (bool, String);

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

fn backup(path: &str) -> String {
    format!("{}.bak", path)
}

/// The state at `path`, or its last good copy. A missing file is an empty state; None = it is there, and neither reads
fn read<T: serde::de::DeserializeOwned + Default>(path: &str) -> Option<T> {
    let one = |path: &str| match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    };
    let e = match one(path) {
        Ok(v) => return Some(v.unwrap_or_default()),
        Err(e) => e,
    };
    match one(&backup(path)) {
        Ok(Some(v)) => {
            eprintln!(
                "firewall: {} is damaged ({}): using its last good copy",
                path, e
            );
            Some(v)
        }
        _ => {
            eprintln!(
                "firewall: {} is damaged ({}) and has no good copy: no port is closed on its account",
                path, e
            );
            None
        }
    }
}

/// Rules the Kanki node still needs (any of its owners), and its lock while they are looked at. None = not known now: its
/// state is damaged, or being changed
fn node_rules(path: &str) -> Option<(BTreeSet<String>, Option<crate::util::FileLock>)> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Node {
        owners: std::collections::BTreeMap<String, BTreeSet<String>>,
    }
    let lock = match crate::util::FileLock::shared(&format!("{}.lock", path)) {
        Ok(l) => l,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::WouldBlock {
                eprintln!("firewall: {}.lock: {}", path, e);
            }
            return None;
        }
    };
    let n: Node = read(path)?;
    Some((n.owners.into_values().flatten().collect(), lock))
}

/// The state and its good copy (written second: one of the two is always whole)
fn save(path: &str, st: &State) {
    let r = serde_json::to_string(st)
        .map_err(std::io::Error::from)
        .and_then(|t| {
            crate::util::write_private(path, &t)?;
            crate::util::write_private(&backup(path), &t)
        });
    if let Err(e) = r {
        eprintln!("firewall: {}: {}", path, e);
    }
}

/// When ufw's switch and its rules were last written: a change means the wanted ports are looked at again
/// (turned on after the tunnels were made, or a rule taken out by hand)
pub fn stamp() -> [Option<std::time::SystemTime>; 2] {
    ["/etc/ufw/ufw.conf", "/etc/ufw/user.rules"]
        .map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
}

/// `ufw args...`: what it said, None (logged) when it failed
fn asked(ufw: Ufw, args: &[&str]) -> Option<String> {
    let (ok, out) = ufw(args);
    if !ok {
        eprintln!(
            "firewall: ufw {}: {}",
            args.join(" "),
            crate::sys::last_line(&out)
        );
    }
    ok.then_some(out)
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

/// Opens what the specs need and closes what this agent opened and nothing needs any more. true = something is left (ufw
/// did not answer or did not take a rule, or the node's state is being changed or damaged): to be called again. Blocking.
fn sync(specs: &[Spec]) -> bool {
    let run = |args: &[&str]| crate::sys::run("ufw", args, UFW_SECS);
    let ufw: Option<Ufw> = if crate::sys::have("ufw") {
        Some(&run)
    } else {
        None
    };
    sync_in(&HERE, &wanted(specs), &ssh_ports(), ufw)
}

/// `sync`, off the async workers
pub async fn keep(specs: Vec<Spec>) -> bool {
    match tokio::task::spawn_blocking(move || sync(&specs)).await {
        Ok(left) => left,
        Err(e) => {
            eprintln!("firewall: the task stopped: {}", e);
            false
        }
    }
}

/// When the firewall is to be asked again after a round that left something: soon at first, then less and less often, so
/// one that never takes a rule does not fill the log
#[derive(Default)]
pub struct Again {
    fails: u32,
    at: Option<Instant>,
}

/// The first wait, and the longest
const AGAIN_FIRST: Duration = Duration::from_secs(5);
const AGAIN_LAST: Duration = Duration::from_secs(600);

impl Again {
    /// What a round at `now` said (`keep`)
    pub fn note(&mut self, left: bool, now: Instant) {
        if !left {
            *self = Again::default();
            return;
        }
        let wait = AGAIN_FIRST.saturating_mul(1 << self.fails.min(16));
        self.at = Some(now + wait.min(AGAIN_LAST));
        self.fails = self.fails.saturating_add(1);
    }

    pub fn due(&self, now: Instant) -> bool {
        self.at.is_some_and(|t| now >= t)
    }
}

fn sync_in(f: &Files, want: &BTreeSet<String>, ssh: &BTreeSet<u16>, ufw: Option<Ufw>) -> bool {
    // the state is read, changed and written by one process at a time
    let lock = std::path::Path::new(f.own)
        .parent()
        .map_or(Ok(()), |d| crate::util::shared_dir(&d.to_string_lossy()))
        .and_then(|()| crate::util::FileLock::alone(&format!("{}.lock", f.own)));
    if let Err(e) = &lock {
        eprintln!("firewall: the state lock failed: {}", e);
    }
    // damaged beyond its copy: what was opened before stays open, and the state is written anew
    let known = read(f.own);
    let whole = known.is_some() && lock.is_ok();
    let mut st: State = known.unwrap_or_default();
    let node = node_rules(f.node);
    let nobody = BTreeSet::new();
    let (want, mut close) = plan(&st, want, ssh, node.as_ref().map_or(&nobody, |n| &n.0));
    let mut left = !close.is_empty() && node.is_none();
    if !whole || node.is_none() {
        close.clear();
    }
    let Some(ufw) = ufw else {
        if st.want != want || !whole {
            st.want = want;
            save(f.own, &st);
        }
        return false;
    };
    // (4.3.3: one that was busy for a moment was taken for one that is off: a new tunnel's port stayed closed)
    let active = asked(ufw, &["status"]);
    left |= active.is_none();
    if let Some(status) = active.as_deref().filter(|s| s.contains("Status: active")) {
        for r in &want {
            let open = status
                .lines()
                .any(|l| l.split_whitespace().next() == Some(r.as_str()) && l.contains("ALLOW"));
            // a rule that is there already is not this agent's (the owner's, the node's): it is never closed here
            if open {
                continue;
            }
            if asked(ufw, &["allow", r]).is_some() {
                eprintln!("firewall: opened {}", r);
                st.opened.insert(r.clone());
            } else {
                left = true;
            }
        }
    }
    for r in close {
        if asked(ufw, &["delete", "allow", &r]).is_some() {
            eprintln!("firewall: closed {} (no tunnel needs it)", r);
            st.opened.remove(&r);
        } else {
            left = true;
        }
    }
    st.want = want;
    save(f.own, &st);
    left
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

    /// A folder with both states, and a ufw that notes what it was told
    struct Bench {
        dir: std::path::PathBuf,
        own: String,
        node: String,
        told: std::cell::RefCell<Vec<String>>,
        /// the first word of what this ufw fails at
        fails: std::cell::Cell<&'static str>,
    }

    impl Bench {
        fn new() -> Bench {
            let dir = std::env::temp_dir().join(format!("kt-fw-{}", crate::util::rand_token(8)));
            std::fs::create_dir_all(dir.join("node")).unwrap();
            let at = |f: &str| dir.join(f).to_string_lossy().to_string();
            Bench {
                own: at("fw.json"),
                node: at("node/fw.json"),
                told: Default::default(),
                fails: Default::default(),
                dir,
            }
        }

        fn sync(&self, want: &[&str]) -> (bool, Vec<String>) {
            let ufw = |a: &[&str]| {
                if a != ["status"] {
                    self.told.borrow_mut().push(a.join(" "));
                }
                (a[0] != self.fails.get(), "Status: active\n".to_string())
            };
            let f = Files {
                own: &self.own,
                node: &self.node,
            };
            let left = sync_in(&f, &set(want), &BTreeSet::from([22]), Some(&ufw));
            (left, self.told.take())
        }

        fn opened(&self) -> BTreeSet<String> {
            let t = std::fs::read_to_string(&self.own).unwrap();
            assert_eq!(std::fs::read_to_string(backup(&self.own)).unwrap(), t);
            serde_json::from_str::<State>(&t).unwrap().opened
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_node_state_that_does_not_read_closes_no_port_until_it_does() {
        let b = Bench::new();
        let (left, told) = b.sync(&["443/tcp", "8443/tcp"]);
        assert_eq!(
            (left, told),
            (false, vec!["allow 443/tcp".into(), "allow 8443/tcp".into()])
        );
        // the node's state is cut off: 443 may be its panel's
        std::fs::write(&b.node, r#"{"owners":{"panel":["443/t"#).unwrap();
        assert_eq!(b.sync(&["9000/udp"]), (true, vec!["allow 9000/udp".into()]));
        assert_eq!(b.opened(), set(&["443/tcp", "8443/tcp", "9000/udp"]));
        // so is its copy
        std::fs::write(backup(&b.node), "").unwrap();
        assert!(b.sync(&["9000/udp"]).0);
        // the copy is good: closed now, except what the node needs
        std::fs::write(backup(&b.node), r#"{"owners":{"panel":["443/tcp"]}}"#).unwrap();
        let (left, told) = b.sync(&["9000/udp"]);
        assert!(!left && told.contains(&"delete allow 8443/tcp".to_string()));
        assert!(!told
            .iter()
            .any(|t| t.contains("443/tcp") && !t.contains("8443")));
        assert_eq!(b.opened(), set(&["443/tcp", "9000/udp"]));
    }

    /// ufw is busy for a moment (another program holds its lock): the round says that something is left, and the next
    /// one does it
    #[test]
    fn what_ufw_did_not_take_is_asked_again() {
        let b = Bench::new();
        for fails in ["status", "allow"] {
            b.fails.set(fails);
            assert!(b.sync(&["443/tcp"]).0, "{} failed", fails);
            assert_eq!(b.opened(), set(&[]));
        }
        b.fails.set("");
        assert_eq!(b.sync(&["443/tcp"]), (false, vec!["allow 443/tcp".into()]));
        b.fails.set("delete");
        assert!(b.sync(&[]).0);
        assert_eq!(b.opened(), set(&["443/tcp"]), "it is still open");
        b.fails.set("");
        assert_eq!(b.sync(&[]), (false, vec!["delete allow 443/tcp".into()]));
        assert_eq!(b.opened(), set(&[]));
    }

    #[test]
    fn a_firewall_that_never_takes_a_rule_is_asked_less_and_less() {
        let t0 = Instant::now();
        let after = |s: u64| t0 + Duration::from_secs(s);
        let mut a = Again::default();
        assert!(!a.due(after(9999)), "nothing is left");
        a.note(true, t0);
        assert!(!a.due(after(4)) && a.due(after(5)));
        a.note(true, t0);
        assert!(!a.due(after(9)) && a.due(after(10)));
        (0..100).for_each(|_| a.note(true, t0));
        assert!(!a.due(after(599)) && a.due(after(600)));
        // it took them: the next fault is looked at soon again
        a.note(false, t0);
        assert!(!a.due(after(9999)));
        a.note(true, t0);
        assert!(a.due(after(5)));
    }

    #[test]
    fn ports_are_not_judged_while_the_node_changes_its_own() {
        let b = Bench::new();
        assert!(!b.sync(&["443/tcp"]).0);
        std::fs::write(&b.node, r#"{"owners":{}}"#).unwrap();
        let held = crate::util::FileLock::alone(&format!("{}.lock", b.node)).unwrap();
        // it does not wait for the node either: what is wanted opens at once
        assert_eq!(b.sync(&["80/tcp"]), (true, vec!["allow 80/tcp".into()]));
        drop(held);
        let (left, told) = b.sync(&["80/tcp"]);
        assert!(!left && told.contains(&"delete allow 443/tcp".to_string()));
    }

    #[test]
    fn a_damaged_state_of_its_own_comes_from_its_copy_or_closes_nothing() {
        let b = Bench::new();
        b.sync(&["443/tcp"]);
        std::fs::write(&b.own, "{").unwrap();
        let (_, told) = b.sync(&["80/tcp"]);
        assert!(
            told.contains(&"delete allow 443/tcp".to_string()),
            "the copy knew it"
        );
        for f in [b.own.clone(), backup(&b.own)] {
            std::fs::write(f, "").unwrap();
        }
        assert_eq!(b.sync(&["81/tcp"]), (false, vec!["allow 81/tcp".into()]));
        // whole again, and the node's guard reads what the tunnels need
        assert_eq!(b.opened(), set(&["81/tcp"]));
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
