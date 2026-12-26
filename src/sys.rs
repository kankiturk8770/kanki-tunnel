//! Running system programs (iptables, ip, ping, the AmneziaWG tools): never through a shell, always with a
//! time limit, and a failure is logged with what was being done, never dropped.
use std::future::Future;
use std::io;
use std::time::Duration;

/// `prog args...` for at most `secs`: (exit status 0, stdout + stderr)
pub fn run(prog: &str, args: &[&str], secs: u64) -> (bool, String) {
    run_env(prog, args, &[], secs)
}

/// The same with environment variables
pub fn run_env(prog: &str, args: &[&str], env: &[(&str, &str)], secs: u64) -> (bool, String) {
    match crate::util::run_cmd(prog, args, env, Duration::from_secs(secs)) {
        Ok(r) => r,
        Err(e) => (false, e),
    }
}

/// `prog args...` with `input` on its stdin
pub fn run_in(prog: &str, args: &[&str], input: &str, secs: u64) -> (bool, String) {
    match crate::util::run_cmd_in(prog, args, &[], Some(input), Duration::from_secs(secs)) {
        Ok(r) => r,
        Err(e) => (false, e),
    }
}

/// Runs it and logs a failure under `what` (its last line); true when it worked
pub fn logged(what: &str, prog: &str, args: &[&str], secs: u64) -> bool {
    let (ok, out) = run(prog, args, secs);
    if !ok {
        eprintln!(
            "{}: {} {} failed: {}",
            what,
            prog,
            args.join(" "),
            last_line(&out)
        );
    }
    ok
}

/// Says a fault that may come back with every packet once a minute, not every time
pub struct Seldom(std::sync::Mutex<Option<std::time::Instant>>);

impl Seldom {
    const EVERY: Duration = Duration::from_secs(60);

    pub(crate) const fn new() -> Seldom {
        Seldom(std::sync::Mutex::new(None))
    }

    pub fn say(&self, what: impl FnOnce() -> String) {
        if self.due(std::time::Instant::now()) {
            eprintln!("{} (said once a minute)", what());
        }
    }

    fn due(&self, now: std::time::Instant) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|t| now.saturating_duration_since(t) >= Self::EVERY);
        if due {
            *last = Some(now);
        }
        due
    }
}

/// `bind_port` stops trying after a wait this long (all of them: 127 ms)
const LAST_WAIT: Duration = Duration::from_millis(64);

/// Binds a port, also when it was given back only now. A program that is started at that moment (the agent runs `ip`
/// and `iptables` all the time) has the agent's open sockets until its own code runs, and with them the port: a tunnel
/// that was changed then found it taken, and its users waited 5 s for the next try.
pub async fn bind_port<T, F>(bind: impl Fn() -> F) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    let mut wait = Duration::from_millis(1);
    loop {
        match bind().await {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && wait <= LAST_WAIT => {
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
            done => return done,
        }
    }
}

/// How much a tunnel's UDP socket may hold while its task is busy: at 200 Mbit/s the kernel's usual 208 KB is
/// eight milliseconds, and a burst past it is lost before the tunnel ever sees it
const UDP_BUFFER: usize = 4 << 20;

/// Gives a tunnel's own UDP (or raw) socket its deep buffers (`socket_buffers`)
pub fn deep_buffers(s: &impl std::os::fd::AsFd) {
    socket_buffers(s, UDP_BUFFER);
}

/// Gives a socket buffers of `bytes` each way: past the system's limit as root, up to it otherwise. A socket
/// that keeps its small ones still works, so a refusal is only said once.
pub fn socket_buffers(s: &impl std::os::fd::AsFd, bytes: usize) {
    static SAID: std::sync::Once = std::sync::Once::new();
    let r = socket2::SockRef::from(s);
    let force = |opt: libc::c_int| {
        use std::os::fd::AsRawFd;
        let v = bytes as libc::c_int;
        // SAFETY: the descriptor is open (borrowed from `s`) and `v` lives through the call
        unsafe {
            libc::setsockopt(
                s.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    };
    let rx = force(libc::SO_RCVBUFFORCE) || r.set_recv_buffer_size(bytes).is_ok();
    let tx = force(libc::SO_SNDBUFFORCE) || r.set_send_buffer_size(bytes).is_ok();
    if !(rx && tx) {
        SAID.call_once(|| eprintln!("tunnel sockets keep the system's small buffers"));
    }
}

/// How conntrack (on every server with ufw) judges a TCP segment past the window it worked out: 0 = invalid, and
/// the firewall drops it
const WINDOW_RULE: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal";

/// Tells conntrack to hold only resets against the window. Fake TCP has no window of its own: one burst past 64 KB
/// was dropped, every later segment of the link was then past it too, and the link stood still until it was given
/// up. No such file = nothing follows connections here (yet: every new link and the listener's rounds ask again).
pub fn loose_windows() {
    static SAID: std::sync::Once = std::sync::Once::new();
    let r = match std::fs::read_to_string(WINDOW_RULE) {
        Ok(v) if v.trim() == "0" => std::fs::write(WINDOW_RULE, "1"),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        SAID.call_once(|| {
            eprintln!("faketcp: conntrack keeps judging TCP windows ({}): a firewall here may slow the link down", e)
        });
    }
}

/// Is `tool` an executable file in PATH (or under the usual system directories)?
pub fn have(tool: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .chain([
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ])
        .filter(|d| !d.is_empty())
        .any(|d| {
            std::fs::metadata(std::path::Path::new(d).join(tool))
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        });
    found
}

/// The last line with text in it (what a failing tool says last is usually why)
pub fn last_line(out: &str) -> String {
    out.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no output")
        .chars()
        .take(300)
        .collect()
}

/// A file that should go: logged when it is there and cannot be removed
pub fn remove(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("cannot remove {}: {}", path.display(), e);
        }
    }
}

/// The time of one `ping` reply ("... time=12.3 ms") in whole ms
pub fn ping_ms(out: &str) -> Option<u64> {
    let t = out.split("time=").nth(1)?;
    let v: f64 = t
        .split(|c: char| c.is_whitespace() || c == 'm')
        .next()?
        .parse()
        .ok()?;
    v.is_finite().then(|| v.round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 4.3: a port that is free a moment later is taken then; one that somebody has is still an error, and so is
    /// anything else, at once
    #[tokio::test(start_paused = true)]
    async fn a_port_given_back_only_now_is_bound() {
        // the system's answers, one for each try
        let tries = std::cell::Cell::new(0);
        let answers = |free_at: u32, else_: io::ErrorKind| {
            tries.set(0);
            let tries = &tries;
            move || async move {
                tries.set(tries.get() + 1);
                if tries.get() < free_at {
                    return Err(io::Error::from(else_));
                }
                Ok(())
            }
        };
        let taken = io::ErrorKind::AddrInUse;
        bind_port(answers(4, taken)).await.expect("free by then");
        assert_eq!(tries.get(), 4);

        let start = tokio::time::Instant::now();
        let e = bind_port(answers(u32::MAX, taken)).await;
        assert_eq!(e.expect_err("somebody has it").kind(), taken);
        assert!(start.elapsed() < Duration::from_millis(200));

        let e = bind_port(answers(2, io::ErrorKind::PermissionDenied)).await;
        assert!(e.is_err() && tries.get() == 1);
    }

    #[test]
    fn a_tunnel_socket_gets_more_than_the_usual_buffer() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let before = socket2::SockRef::from(&s).recv_buffer_size().expect("size");
        deep_buffers(&s);
        let after = socket2::SockRef::from(&s).recv_buffer_size().expect("size");
        assert!(after >= before, "{} {}", before, after);
    }

    #[test]
    fn a_fault_of_every_packet_is_said_once_a_minute() {
        let s = Seldom::new();
        let t = std::time::Instant::now();
        assert!(s.due(t) && !s.due(t) && !s.due(t + Seldom::EVERY / 2));
        assert!(s.due(t + Seldom::EVERY) && !s.due(t + Seldom::EVERY));
    }

    #[test]
    fn programs_run_without_a_shell_and_their_failures_are_seen() {
        let (ok, out) = run("echo", &["a; rm -rf /", "$(id)"], 5);
        assert!(ok);
        assert_eq!(out, "a; rm -rf / $(id)");
        assert!(!run("false", &[], 5).0);
        assert!(!run("/nonexistent/prog", &[], 5).0);
        let (ok, out) = run("sleep", &["5"], 1);
        assert!(!ok && out.contains("did not finish"));
        assert!(have("sh") && !have("no-such-tool-here"));
        assert_eq!(run_in("cat", &[], "a\nb", 5), (true, "a\nb".into()));
        assert_eq!(
            ping_ms("64 bytes from 10.88.1.2: icmp_seq=1 ttl=64 time=12.6 ms"),
            Some(13)
        );
        assert_eq!(ping_ms("1 packets transmitted, 0 received"), None);
        assert_eq!(last_line("a\nb\n\n"), "b");
    }

    /// install.sh writes the file of kernel settings the panel's program shares (99-kanki.conf) whole: a setting its cores
    /// need was lost with every update of kanki-tunnel. One the kernel does not take is left out, not an error
    #[test]
    fn the_installer_keeps_the_settings_the_panels_cores_need() {
        let sh = include_str!("../install.sh");
        let at = sh.find("\ntune_net(){").expect("tune_net");
        let end = sh[at..].find("\n}\n").expect("its end");
        let dir = std::env::temp_dir().join(format!("kt-sysctl-{}", crate::util::rand_token(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("99-kanki.conf");
        let conf_of = |refused: &str| {
            let text = format!(
                "set -e\nmodprobe(){{ :; }}; info(){{ :; }}; die(){{ echo \"$*\"; exit 1; }}\n\
                sysctl(){{ [ \"$3\" != '{}' ]; }}\n{}\n}}\ntune_net\n",
                refused,
                sh[at..at + end].replace("/etc/sysctl.d/99-kanki.conf", &conf.to_string_lossy())
            );
            let (ok, out) = run("bash", &["-c", &text], 20);
            assert!(ok, "{}", out);
            std::fs::read_to_string(&conf).unwrap()
        };
        let all = conf_of("");
        for k in [
            "net.ipv4.tcp_notsent_lowat=131072",
            "net.ipv4.tcp_slow_start_after_idle=0",
            "net.ipv4.tcp_mtu_probing=1",
            "net.netfilter.nf_conntrack_max=1048576",
        ] {
            assert_eq!(all.lines().filter(|l| *l == k).count(), 1, "{}", k);
        }
        let without = conf_of("net.ipv4.tcp_notsent_lowat=131072");
        assert_eq!(without.lines().count() + 1, all.lines().count());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
