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
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const STATE: &str = "/var/lib/kanki-tunnel/fw.json";
/// the Kanki node's own firewall state (read only)
const NODE_STATE: &str = "/var/lib/kanki/fw.json";
const UFW_SECS: u64 = 20;
/// How long sshd or systemctl may take to say where SSH listens
const SSH_SECS: u64 = 10;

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

/// The port of an address with one: `1.2.3.4:2222`, `[::]:2222` (`::`, `fe80::1` or `0.0.0.0` name none)
fn addr_port(a: &str) -> Option<u16> {
    let p = match a.strip_prefix('[') {
        Some(rest) => rest.split_once("]:")?.1,
        None => {
            let (host, p) = a.rsplit_once(':')?;
            if host.contains(':') {
                return None;
            }
            p
        }
    };
    p.parse().ok().filter(|p| *p > 0)
}

/// The SSH port of one line of sshd_config or of `sshd -T`: `Port 2222`, `port=2222`, `  PORT  2222  # moved`,
/// `ListenAddress 1.2.3.4:2222` (sshd reads keywords in any case, with whitespace or `=` before the value)
fn sshd_port(line: &str) -> Option<u16> {
    let l = line.split('#').next()?.trim();
    let gap = |c: char| c.is_whitespace() || c == '=';
    let (k, v) = l.split_once(gap)?;
    let v = v.trim_start_matches(gap).split_whitespace().next()?;
    if k.eq_ignore_ascii_case("port") {
        v.parse().ok().filter(|p| *p > 0)
    } else if k.eq_ignore_ascii_case("listenaddress") {
        addr_port(v)
    } else {
        None
    }
}

/// The port of one `Listen=` value of a systemd socket unit: `[::]:2222 (Stream)`, `0.0.0.0:22`, `2222`
fn socket_port(line: &str) -> Option<u16> {
    let a = line.split_whitespace().next()?;
    a.parse()
        .ok()
        .filter(|p: &u16| *p > 0)
        .or_else(|| addr_port(a))
}

/// The ports sshd's config names in the folder `etc`: `sshd_config` and every file of `sshd_config.d`
fn ssh_config_ports(etc: &Path) -> BTreeSet<u16> {
    let mut files = vec![etc.join("sshd_config")];
    let listed = std::fs::read_dir(etc.join("sshd_config.d")).and_then(|d| {
        d.map(|e| e.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()
    });
    match listed {
        Ok(more) => files.extend(more),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => eprintln!("firewall: sshd_config.d: {}", e),
    }
    let mut v = BTreeSet::new();
    for f in files {
        match std::fs::read_to_string(&f) {
            Ok(t) => v.extend(t.lines().filter_map(sshd_port)),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => eprintln!("firewall: {}: {}", f.display(), e),
        }
    }
    v
}

/// What `prog args...` says about SSH; None when it is not here or fails. The same failure is logged once: a socket
/// activated sshd that nobody has used since the start says no every time, and the other ways find its port
fn ssh_says(prog: &str, args: &[&str]) -> Option<String> {
    static SAID: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    if !crate::sys::have(prog) {
        return None;
    }
    let (ok, out) = crate::sys::run(prog, args, SSH_SECS);
    let why = if ok {
        String::new()
    } else {
        crate::sys::last_line(&out)
    };
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if said.insert(prog.into(), why.clone()).unwrap_or_default() != why && !ok {
        eprintln!("firewall: {} {}: {}", prog, args.join(" "), why);
    }
    ok.then_some(out)
}

/// The SSH ports of this machine, never opened or closed here: 22, what sshd's config files name, what sshd really uses
/// (`sshd -T`: every Include and Match), and the socket units of a socket activated sshd (Ubuntu 22.10 and later: the
/// port is the one of ssh.socket)
fn ssh_ports() -> BTreeSet<u16> {
    let mut v = ssh_config_ports(Path::new("/etc/ssh"));
    v.insert(22);
    let sshd = ssh_says("sshd", &["-T"]).unwrap_or_default();
    v.extend(sshd.lines().filter_map(sshd_port));
    let units = [
        "show",
        "--property=Listen",
        "--value",
        "ssh.socket",
        "sshd.socket",
    ];
    let sockets = ssh_says("systemctl", &units).unwrap_or_default();
    v.extend(sockets.lines().filter_map(socket_port));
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
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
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
            if e.kind() != ErrorKind::WouldBlock {
                eprintln!("firewall: {}.lock: {}", path, e);
            }
            return None;
        }
    };
    let n: Node = read(path)?;
    Some((n.owners.into_values().flatten().collect(), lock))
}

/// The state and its good copy (written second: one of the two is always whole). false (logged) = not written
fn save(path: &str, st: &State) -> bool {
    let r = serde_json::to_string(st)
        .map_err(std::io::Error::from)
        .and_then(|t| {
            crate::util::write_private(path, &t)?;
            crate::util::write_private(&backup(path), &t)
        });
    if let Err(e) = &r {
        eprintln!("firewall: {}: {}", path, e);
    }
    r.is_ok()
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
/// did not answer or did not take a rule, the node's state is being changed or damaged, or this agent's own could not be
/// locked or written): to be called again. Blocking.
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
    // the state is read, changed and written by one process at a time, and ufw is told nothing without it
    let lock = Path::new(f.own)
        .parent()
        .map_or(Ok(()), |d| crate::util::shared_dir(&d.to_string_lossy()))
        .and_then(|()| crate::util::FileLock::alone(&format!("{}.lock", f.own)));
    let _lock = match lock {
        Ok(l) => l,
        Err(e) => {
            eprintln!("firewall: {}.lock: {}: nothing is changed", f.own, e);
            return true;
        }
    };
    // damaged beyond its copy: what was opened before stays open, and the state is written anew
    let known = read(f.own);
    let whole = known.is_some();
    let mut st: State = known.unwrap_or_default();
    let node = node_rules(f.node);
    let nobody = BTreeSet::new();
    let (want, mut close) = plan(&st, want, ssh, node.as_ref().map_or(&nobody, |n| &n.0));
    let mut left = !close.is_empty() && node.is_none();
    if !whole || node.is_none() {
        close.clear();
    }
    // written before ufw is told anything: whoever stops this program half way, the node's guard knows the ports
    let mut saved = true;
    if st.want != want || !whole {
        st.want = want;
        saved = save(f.own, &st);
    }
    let Some(ufw) = ufw else {
        return !saved;
    };
    // (4.3.3: one that was busy for a moment was taken for one that is off: a new tunnel's port stayed closed)
    let active = asked(ufw, &["status"]);
    left |= active.is_none();
    if let Some(status) = active.as_deref().filter(|s| s.contains("Status: active")) {
        for r in &st.want {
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
                // noted at once: after a restart a rule that is not would be taken for the owner's, and stay for good
                saved = save(f.own, &st);
            } else {
                left = true;
            }
        }
    }
    for r in close {
        if asked(ufw, &["delete", "allow", &r]).is_some() {
            eprintln!("firewall: closed {} (no tunnel needs it)", r);
            st.opened.remove(&r);
            saved = false;
        } else {
            left = true;
        }
    }
    if !saved {
        saved = save(f.own, &st);
    }
    left || !saved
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
    fn the_ssh_port_of_every_form_of_a_line_is_found() {
        for l in [
            "Port 2222",
            "port=2222",
            "Port 2222 # moved",
            "  PORT\t= 2222",
            "ListenAddress 1.2.3.4:2222",
            "ListenAddress [::]:2222",
            "listenaddress=[fe80::1]:2222",
            "listenaddress ssh.example:2222 rdomain x",
        ] {
            assert_eq!(sshd_port(l), Some(2222), "{}", l);
        }
        for l in [
            "",
            "# Port 2222",
            "Port",
            "Port 0",
            "Port 70000",
            "Port 22x",
            "GatewayPorts 2222",
            "ListenAddress 0.0.0.0",
            "ListenAddress ::",
            "ListenAddress fe80::2222",
            "ListenAddress [::]",
            "ListenAddress 1.2.3.4:0",
        ] {
            assert_eq!(sshd_port(l), None, "{}", l);
        }
        for l in [
            "[::]:2222 (Stream)",
            "0.0.0.0:2222",
            "2222",
            "2222 (Stream)",
        ] {
            assert_eq!(socket_port(l), Some(2222), "{}", l);
        }
        for l in [
            "",
            "/run/ssh.sock (Stream)",
            "0",
            "[::] (Stream)",
            "::1",
            "65536",
        ] {
            assert_eq!(socket_port(l), None, "{}", l);
        }
    }

    #[test]
    fn the_files_beside_sshd_config_name_ssh_ports_too() {
        let b = Bench::new();
        assert_eq!(ssh_config_ports(&b.dir), BTreeSet::new(), "no sshd here");
        std::fs::write(
            b.dir.join("sshd_config"),
            "Include x\n#Port 22\nPort 2201\n",
        )
        .unwrap();
        let more = b.dir.join("sshd_config.d");
        std::fs::create_dir(&more).unwrap();
        std::fs::write(more.join("50-cloud.conf"), "Port=2202\n").unwrap();
        std::fs::write(more.join("60-x.conf"), "ListenAddress [::]:2203\n").unwrap();
        assert_eq!(ssh_config_ports(&b.dir), BTreeSet::from([2201, 2202, 2203]));
    }

    /// A folder with both states, and a ufw that notes what it was told, and what was on disk then
    struct Bench {
        dir: std::path::PathBuf,
        own: String,
        node: String,
        told: std::cell::RefCell<Vec<String>>,
        disk: std::cell::RefCell<Vec<State>>,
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
                disk: Default::default(),
                fails: Default::default(),
                dir,
            }
        }

        fn sync(&self, want: &[&str]) -> (bool, Vec<String>) {
            let ufw = |a: &[&str]| {
                if a != ["status"] {
                    self.told.borrow_mut().push(a.join(" "));
                    self.disk.borrow_mut().push(self.state());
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

        fn state(&self) -> State {
            let t = std::fs::read_to_string(&self.own).unwrap();
            assert_eq!(std::fs::read_to_string(backup(&self.own)).unwrap(), t);
            serde_json::from_str(&t).unwrap()
        }

        fn opened(&self) -> BTreeSet<String> {
            self.state().opened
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

    /// Stopped in the middle of its ufw commands, the agent leaves a state that names every port it wants (the node's guard
    /// keeps them open) and every port it opened (it closes them itself later)
    #[test]
    fn the_state_is_on_disk_before_ufw_opens_a_port() {
        let b = Bench::new();
        b.sync(&["9000/udp"]);
        assert_eq!(b.disk.take()[0].want, set(&["9000/udp"]), "the first round");
        let want = ["443/tcp", "80/tcp", "9000/udp"];
        b.sync(&want);
        let disk = b.disk.take();
        assert!(disk.iter().all(|st| st.want == set(&want)), "{:?}", disk);
        assert_eq!(disk[0].opened, set(&["9000/udp"]));
        // it was killed at the second port: the first one is open
        assert_eq!(disk[1].opened, set(&["443/tcp", "9000/udp"]));
        assert!(save(&b.own, &disk[1]));
        let (left, told) = b.sync(&["9000/udp"]);
        assert!(!left && told.contains(&"delete allow 443/tcp".to_string()));
        // a damaged state is whole again before the first command too
        for f in [b.own.clone(), backup(&b.own)] {
            std::fs::write(f, "").unwrap();
        }
        b.disk.take();
        b.sync(&["81/tcp"]);
        assert_eq!(b.disk.take()[0].want, set(&["81/tcp"]));
    }

    #[test]
    fn without_its_lock_nothing_is_changed_and_the_round_is_left() {
        let b = Bench::new();
        assert!(!b.sync(&["443/tcp"]).0);
        let before = b.state();
        let lock = format!("{}.lock", b.own);
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let f = Files {
            own: &b.own,
            node: &b.node,
        };
        let never = |a: &[&str]| -> (bool, String) { panic!("ufw {:?} without the lock", a) };
        for want in [&["443/tcp"][..], &["80/tcp"], &[]] {
            for ufw in [Some(&never as Ufw), None] {
                assert!(sync_in(&f, &set(want), &BTreeSet::from([22]), ufw));
                assert_eq!(b.state(), before);
            }
        }
        std::fs::remove_dir(&lock).unwrap();
        assert!(!b.sync(&["80/tcp"]).0, "it goes on by itself");
        assert_eq!(b.opened(), set(&["80/tcp"]));
    }

    #[test]
    fn a_state_that_cannot_be_written_is_left_for_the_next_round() {
        let b = Bench::new();
        std::fs::create_dir(&b.own).unwrap();
        let f = Files {
            own: &b.own,
            node: &b.node,
        };
        let ufw = |_: &[&str]| (true, "Status: active\n".to_string());
        for ufw in [Some(&ufw as Ufw), None] {
            assert!(sync_in(&f, &set(&["80/tcp"]), &BTreeSet::from([22]), ufw));
        }
        std::fs::remove_dir(&b.own).unwrap();
        assert!(!b.sync(&["80/tcp"]).0);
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
