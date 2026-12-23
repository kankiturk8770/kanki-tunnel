//! The iptables rules of one end of `faketcp` (`faketcp.rs`), added with it and taken away with it.
//!
//! * The kernel knows nothing of our connections and answers their segments with RSTs: those are dropped on the way
//!   out, because the network between the servers would see them.
//! * Connection tracking is told to leave our segments alone (`raw` table). It saw every one of those RSTs and closed
//!   the entry again and again, took a lock for each new one (and dropped the loser when two packets raced), and cost
//!   more than the rest of the path. A stateful firewall lets a segment in because it is "established", which one that
//!   is not tracked never is, so with that each end also accepts exactly its own segments.
//!
//! Best effort: without any of it the link still works, it is only easier to see and slower. Every rule carries the
//! comment `kanki-faketcp-<pid>`, so the rules a killed or crashed process left behind are found and removed later.

use super::link::Res;
use std::net::SocketAddrV4;
use std::sync::Once;

const RULE_TAG: &str = "kanki-faketcp";
/// Every chain a rule of ours may be in
const CHAINS: [(&str, &str); 4] = [
    ("filter", "OUTPUT"),
    ("filter", "INPUT"),
    ("raw", "PREROUTING"),
    ("raw", "OUTPUT"),
];
/// The longest an iptables call may take
const SECS: u64 = 20;

/// One rule: its table, and chain and match without -I/-D
#[derive(Clone, Debug, PartialEq)]
struct Rule {
    table: &'static str,
    words: Vec<String>,
}

impl Rule {
    fn new(table: &'static str, text: String) -> Rule {
        let words = text.split_whitespace().map(str::to_string).collect();
        Rule { table, words }
    }

    /// Runs `iptables -w -t <table> <cmd> <rule>`; the error says why it did not work. `-w` waits for the xtables
    /// lock instead of failing when another program holds it.
    fn run(&self, cmd: &str) -> Result<(), String> {
        let mut args: Vec<&str> = vec!["-w", "-t", self.table, cmd];
        args.extend(self.words.iter().map(String::as_str));
        match super::sys::run("iptables", &args, SECS) {
            (true, _) => Ok(()),
            (false, out) => Err(super::sys::last_line(&out).to_string()),
        }
    }

    /// Takes the rule away, a failure logged (a rule already gone is no failure worth more than a line)
    fn delete(&self) {
        if let Err(e) = self.run("-D") {
            eprintln!("faketcp: removing an iptables rule: {}", e);
        }
    }
}

/// The rule that drops the RSTs our kernel sends from `port`
fn rst_rule(port: u16, pid: u32) -> Rule {
    Rule::new(
        "filter",
        format!("OUTPUT -p tcp --sport {port} --tcp-flags RST RST -m comment --comment {RULE_TAG}-{pid} -j DROP"),
    )
}

/// The rules that keep the segments of `port` out of connection tracking, and let them through a firewall that asks
/// for it. `peer`: only those from and to it (a link); None: from and to anyone (a listener).
fn untracked_rules(port: u16, peer: Option<SocketAddrV4>, pid: u32) -> [Rule; 4] {
    let (from, to) = match peer {
        Some(p) => (
            format!("-s {} --sport {}", p.ip(), p.port()),
            format!("-d {} --dport {}", p.ip(), p.port()),
        ),
        None => (String::new(), String::new()),
    };
    let tag = format!("-m comment --comment {RULE_TAG}-{pid}");
    let (coming, going) = (
        format!("-p tcp {from} --dport {port}"),
        format!("-p tcp {to} --sport {port}"),
    );
    [
        // (what may pass comes first: a segment that is not tracked and not let in is a dead link)
        Rule::new("filter", format!("INPUT {coming} {tag} -j ACCEPT")),
        Rule::new(
            "filter",
            format!("OUTPUT {going} ! --tcp-flags RST RST {tag} -j ACCEPT"),
        ),
        Rule::new("raw", format!("PREROUTING {coming} {tag} -j CT --notrack")),
        Rule::new("raw", format!("OUTPUT {going} {tag} -j CT --notrack")),
    ]
}

/// From an `iptables -S <chain>` listing: our tagged rules whose process is gone. Rules of other programs and of
/// running processes are left alone.
fn stale_rules(table: &'static str, listing: &str, alive: impl Fn(u32) -> bool) -> Vec<Rule> {
    let mut out = vec![];
    for line in listing.lines() {
        let words: Vec<String> = line
            .split_whitespace()
            .map(|w| w.trim_matches('"').to_string())
            .collect();
        if words.first().map(|w| w.as_str()) != Some("-A") {
            continue;
        }
        let pid = words
            .windows(2)
            .find(|w| w[0] == "--comment")
            .and_then(|w| w[1].strip_prefix(RULE_TAG))
            .and_then(|r| r.strip_prefix('-'))
            .and_then(|p| p.parse::<u32>().ok());
        match pid {
            Some(pid) if !alive(pid) => out.push(Rule {
                table,
                words: words[1..].to_vec(),
            }),
            _ => {}
        }
    }
    out
}

/// Whether process `pid` still runs (a process we may not signal still runs).
fn pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    // kill(0) is the process group and a negative pid a whole group or every process: never a process id
    // of ours (a tag with such a number is not ours to keep)
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: signal 0 only checks that the process exists
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Removes the rules of earlier processes: a crash skips `Drop`, and the random client ports would pile up over
/// restarts and updates. Runs once per process, before our first rule.
fn purge_stale() {
    for (table, chain) in CHAINS {
        match super::sys::run("iptables", &["-w", "-t", table, "-S", chain], SECS) {
            (true, listing) => {
                for rule in stale_rules(table, &listing, pid_alive) {
                    rule.delete();
                }
            }
            (false, out) => eprintln!(
                "faketcp: iptables -t {} -S {}: {}",
                table,
                chain,
                super::sys::last_line(&out)
            ),
        }
    }
}

/// The rules of one end, in place until this is dropped
#[derive(Default)]
pub struct Guard {
    rst: Option<Rule>,
    /// all of `untracked_rules`, or none
    untracked: Vec<Rule>,
}

impl Guard {
    /// Adds the rules of `port` (on a blocking thread: iptables waits for its lock). `track`: connection tracking
    /// keeps following the segments
    pub async fn add(port: u16, peer: Option<SocketAddrV4>, track: bool) -> Res<Guard> {
        Ok(tokio::task::spawn_blocking(move || {
            static PURGE: Once = Once::new();
            PURGE.call_once(purge_stale);
            let pid = std::process::id();
            let mut g = Guard::default();
            // always our own copy, even when an equal rule is there (the same tunnel being restarted): each guard
            // deletes exactly one, so an old guard can never take the new one's rule
            let rst = rst_rule(port, pid);
            match rst.run("-I") {
                Ok(()) => g.rst = Some(rst),
                Err(e) => eprintln!("faketcp: cannot add the iptables rule that hides our RSTs on port {} ({}); the link still works, but the RSTs are visible. It needs root, or CAP_NET_ADMIN and CAP_NET_RAW", port, e),
            }
            if !track {
                g.untrack(untracked_rules(port, peer, pid));
            }
            g
        })
        .await?)
    }

    /// All of them, or none: one direction tracked and the other not is worse than both
    fn untrack(&mut self, rules: [Rule; 4]) {
        for r in rules {
            if let Err(e) = r.run("-I") {
                static SAID: Once = Once::new();
                SAID.call_once(|| {
                    eprintln!("faketcp: connection tracking keeps following our segments ({}): the link works, at more CPU", e)
                });
                for r in self.untracked.drain(..) {
                    r.delete();
                }
                return;
            }
            self.untracked.push(r);
        }
    }

    /// Whether connection tracking leaves the segments alone
    pub fn untracked(&self) -> bool {
        !self.untracked.is_empty()
    }

    /// Lets connection tracking follow the segments again
    pub async fn track(&mut self) -> Res<()> {
        let rules = std::mem::take(&mut self.untracked);
        Ok(tokio::task::spawn_blocking(move || rules.iter().rev().for_each(Rule::delete)).await?)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut rules = std::mem::take(&mut self.untracked);
        rules.reverse();
        rules.extend(self.rst.take());
        if rules.is_empty() {
            return;
        }
        // a link that ends inside the runtime must not wait for iptables on an async worker
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(move || rules.iter().for_each(Rule::delete));
            }
            Err(_) => rules.iter().for_each(Rule::delete),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_tagged_and_match_only_our_segments() {
        let text = |r: &Rule| format!("{} {}", r.table, r.words.join(" "));
        assert_eq!(
            text(&rst_rule(20001, 42)),
            "filter OUTPUT -p tcp --sport 20001 --tcp-flags RST RST -m comment --comment kanki-faketcp-42 -j DROP"
        );
        // a listener: from and to anyone, on its port
        assert_eq!(
            untracked_rules(443, None, 42).each_ref().map(text),
            [
                "filter INPUT -p tcp --dport 443 -m comment --comment kanki-faketcp-42 -j ACCEPT",
                "filter OUTPUT -p tcp --sport 443 ! --tcp-flags RST RST -m comment --comment kanki-faketcp-42 -j ACCEPT",
                "raw PREROUTING -p tcp --dport 443 -m comment --comment kanki-faketcp-42 -j CT --notrack",
                "raw OUTPUT -p tcp --sport 443 -m comment --comment kanki-faketcp-42 -j CT --notrack",
            ]
        );
        // a link: only between its own port and its server
        let server = "192.0.2.7:443".parse().expect("addr");
        assert_eq!(
            untracked_rules(20001, Some(server), 42).each_ref().map(text),
            [
                "filter INPUT -p tcp -s 192.0.2.7 --sport 443 --dport 20001 -m comment --comment kanki-faketcp-42 -j ACCEPT",
                "filter OUTPUT -p tcp -d 192.0.2.7 --dport 443 --sport 20001 ! --tcp-flags RST RST -m comment --comment kanki-faketcp-42 -j ACCEPT",
                "raw PREROUTING -p tcp -s 192.0.2.7 --sport 443 --dport 20001 -m comment --comment kanki-faketcp-42 -j CT --notrack",
                "raw OUTPUT -p tcp -d 192.0.2.7 --dport 443 --sport 20001 -m comment --comment kanki-faketcp-42 -j CT --notrack",
            ]
        );
        // every chain a rule goes to is looked through for left-over ones
        for r in untracked_rules(443, None, 42)
            .iter()
            .chain([&rst_rule(443, 42)])
        {
            assert!(CHAINS.contains(&(r.table, r.words[0].as_str())), "{r:?}");
        }
    }

    #[test]
    fn purge_takes_only_our_rules_of_dead_processes() {
        let listing = "-P OUTPUT ACCEPT\n\
            -A OUTPUT -p tcp -m tcp --sport 20001 --tcp-flags RST RST -m comment --comment kanki-faketcp-100 -j DROP\n\
            -A OUTPUT -p tcp -m tcp --sport 20002 --tcp-flags RST RST -m comment --comment kanki-faketcp-200 -j DROP\n\
            -A OUTPUT -p tcp -m tcp --sport 20003 --tcp-flags RST RST -m comment --comment \"kanki-faketcp-300\" -j DROP\n\
            -A OUTPUT -p tcp -m tcp --sport 22 -m comment --comment ssh -j ACCEPT\n\
            -A OUTPUT -p tcp -m comment --comment kanki-faketcp-x -j DROP\n\
            -A OUTPUT -p tcp -m tcp --sport 9 --tcp-flags RST RST -j DROP\n";
        let stale = stale_rules("filter", listing, |pid| pid == 200);
        assert_eq!(stale.len(), 2);
        assert_eq!(stale[0].words.join(" "), "OUTPUT -p tcp -m tcp --sport 20001 --tcp-flags RST RST -m comment --comment kanki-faketcp-100 -j DROP");
        assert_eq!(
            stale[1].words[stale[1].words.len() - 3],
            "kanki-faketcp-300"
        );
        // 4.3: those of the raw table go the same way, back to that table
        let raw = "-P PREROUTING ACCEPT\n\
            -A PREROUTING -p tcp -m tcp --dport 443 -m comment --comment kanki-faketcp-100 -j CT --notrack\n\
            -A PREROUTING -p udp -m udp --dport 53 -j CT --notrack\n";
        let stale = stale_rules("raw", raw, |_| false);
        assert_eq!(
            stale,
            [Rule::new(
                "raw",
                "PREROUTING -p tcp -m tcp --dport 443 -m comment --comment kanki-faketcp-100 -j CT --notrack".into()
            )]
        );
    }

    #[test]
    fn our_own_process_is_alive() {
        assert!(pid_alive(std::process::id()));
        // 3.85: 0 and numbers past i32 are process groups for kill(), never one of our processes
        assert!(!pid_alive(0));
        assert!(!pid_alive(u32::MAX));
        assert!(!pid_alive(i32::MAX as u32 + 1));
    }

    /// 4.3: the real thing: every rule goes in, and none is left when the end is gone
    #[tokio::test]
    #[ignore = "changes the machine's iptables rules for a moment (root): CI runs it with sudo"]
    async fn the_rules_go_in_and_out() {
        let tag = format!("{RULE_TAG}-{}", std::process::id());
        let ours = || {
            CHAINS.map(|(table, chain)| {
                let (ok, out) =
                    crate::sys::run("iptables", &["-w", "-t", table, "-S", chain], SECS);
                assert!(ok, "{out}");
                out.lines().filter(|l| l.contains(&tag)).count()
            })
        };
        let server = "192.0.2.7:443".parse().expect("addr");
        let mut link = Guard::add(20001, Some(server), false).await.expect("add");
        assert!(link.untracked(), "this machine can do it");
        assert_eq!(ours(), [2, 1, 1, 1]);
        link.track().await.expect("track");
        assert!(!link.untracked());
        assert_eq!(ours(), [1, 0, 0, 0], "the RSTs stay hidden");
        let listener = Guard::add(443, None, false).await.expect("add");
        assert_eq!(ours(), [3, 1, 1, 1]);
        tokio::task::spawn_blocking(move || {
            // (outside the runtime's workers the drop itself waits for iptables)
            std::thread::spawn(move || drop((link, listener))).join()
        })
        .await
        .expect("join")
        .expect("drop");
        assert_eq!(ours(), [0, 0, 0, 0]);
    }
}
