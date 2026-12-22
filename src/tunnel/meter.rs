//! The live ping, loss and jitter of the tunnels that are not Kanki's own engine: AmneziaWG links and the direct NAT / GRE
//! forwards. The engine measures inside its own links (`engine::quality_task`); these run in the kernel, so they are
//! measured from outside: 10 ICMP pings, 0.2 s apart, through the link's inner address (AmneziaWG, GRE) or to the other
//! server (NAT), the same line the packets take.
//!
//! Once a minute per tunnel, one tunnel after the other on a thread of its own. The result has the shape of
//! `probe::summarize` ({n, loss, ping, jit, max, at}), so the panel reads it as it reads the engine's.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// how often each tunnel is measured
const EVERY: Duration = Duration::from_secs(60);
#[derive(Default)]
struct State {
    /// owner ("awg", "fwd") -> tunnel id -> the host to ping (only letters, digits, dots, colons and hyphens)
    targets: HashMap<String, HashMap<String, String>>,
    /// tunnel id -> last result
    results: HashMap<String, Value>,
    /// tunnel id -> when it was measured last
    last: HashMap<String, Instant>,
}

fn state() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(State::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The tunnels one owner wants measured now (the list replaces the owner's last one)
pub fn set_targets(owner: &str, list: Vec<(String, String)>) {
    let list: HashMap<String, String> = list.into_iter().filter(|(_, h)| host_ok(h)).collect();
    {
        let mut s = state();
        let gone: Vec<String> = s
            .targets
            .get(owner)
            .map(|m| {
                m.keys()
                    .filter(|k| !list.contains_key(*k))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for k in gone {
            s.results.remove(&k);
            s.last.remove(&k);
        }
        s.targets.insert(owner.to_string(), list);
    }
    start();
}

/// The last measurement of a tunnel, if it is fresh (3 minutes)
pub fn get(tid: &str) -> Option<Value> {
    let now = crate::util::now();
    state()
        .results
        .get(tid)
        .filter(|v| v["at"].as_i64().map(|a| now - a < 180).unwrap_or(false))
        .cloned()
}

/// The ping of a tunnel from its last measurement (0 = unknown or nothing came back)
pub fn rtt(tid: &str) -> u64 {
    get(tid)
        .and_then(|v| {
            if v["loss"].as_f64().unwrap_or(100.0) < 100.0 {
                v["ping"].as_u64()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

/// 3.85: a hyphen inside a name is fine (de.kanki-ping.store), never first (it would read as an option)
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && !h.starts_with('-')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '-')
}

fn start() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    std::thread::spawn(|| {
        // spread the first runs a little after the agent starts
        std::thread::sleep(Duration::from_secs(10));
        loop {
            let due: Vec<(String, String)> = {
                let s = state();
                s.targets
                    .values()
                    .flat_map(|m| m.iter())
                    .filter(|(k, _)| s.last.get(*k).is_none_or(|t| t.elapsed() >= EVERY))
                    .map(|(k, h)| (k.clone(), h.clone()))
                    .collect()
            };
            for (tid, host) in due {
                let r = ping_series(&host);
                let mut s = state();
                // still wanted? (removed while it was being measured: dropped)
                if !s.targets.values().any(|m| m.get(&tid) == Some(&host)) {
                    continue;
                }
                s.last.insert(tid.clone(), Instant::now());
                match r {
                    Some(mut v) => {
                        v["at"] = json!(crate::util::now());
                        s.results.insert(tid, v);
                    }
                    None => {
                        s.results.remove(&tid);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    });
}

/// 10 ICMP pings 0.2 s apart
pub fn ping_series(host: &str) -> Option<Value> {
    // 3.85: the whole run ends within 4 s, and the host is never read as an option
    let o = Command::new("ping")
        .args([
            "-n", "-q", "-c", "10", "-i", "0.2", "-W", "1", "-w", "4", "--", host,
        ])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    parse_ping(&String::from_utf8_lossy(&o.stdout))
}

/// `ping -q` summary → {n, loss, ping, jit, max} (jit = mdev)
pub fn parse_ping(out: &str) -> Option<Value> {
    let line = out.lines().find(|l| l.contains("packets transmitted"))?;
    let sent: u64 = line.split_whitespace().next()?.parse().ok()?;
    let loss: f64 = line
        .split(',')
        .find(|p| p.contains("packet loss"))?
        .trim()
        .split('%')
        .next()?
        .trim()
        .parse()
        .ok()?;
    let (avg, max, mdev) = match out.lines().find(|l| l.contains("min/avg/max")) {
        Some(l) => {
            let v: Vec<f64> = l
                .split('=')
                .nth(1)?
                .trim()
                .split(' ')
                .next()?
                .split('/')
                .filter_map(|x| x.parse().ok())
                .collect();
            (
                v.get(1).copied().unwrap_or(0.0),
                v.get(2).copied().unwrap_or(0.0),
                v.get(3).copied().unwrap_or(0.0),
            )
        }
        None => (0.0, 0.0, 0.0),
    };
    Some(
        json!({ "n": sent, "loss": (loss * 10.0).round() / 10.0, "ping": avg.round() as u64, "jit": (mdev * 10.0).round() / 10.0, "max": max.round() as u64 }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ping_summary_is_read() {
        let ok = "--- 1.2.3.4 ping statistics ---\n10 packets transmitted, 9 received, 10% packet loss, time 1810ms\nrtt min/avg/max/mdev = 40.1/42.3/48.0/1.25 ms\n";
        let v = parse_ping(ok).unwrap();
        assert_eq!(
            (
                v["n"].as_u64(),
                v["loss"].as_f64(),
                v["ping"].as_u64(),
                v["jit"].as_f64(),
                v["max"].as_u64()
            ),
            (Some(10), Some(10.0), Some(42), Some(1.3), Some(48))
        );
        let dead = "10 packets transmitted, 0 received, 100% packet loss, time 9000ms\n";
        assert_eq!(parse_ping(dead).unwrap()["loss"].as_f64(), Some(100.0));
        assert!(parse_ping("ping: unknown host").is_none());
    }

    #[test]
    fn only_plain_hosts_are_measured() {
        for h in ["10.89.1.2", "de.kanki-ping.store", "2001:db8::1"] {
            assert!(host_ok(h), "{}", h);
        }
        for h in ["", "1.2.3.4; reboot", "-f", "-c1.example.com"] {
            assert!(!host_ok(h), "{}", h);
        }
    }
}
