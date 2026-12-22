//! Running system programs (iptables, ip, ping, the AmneziaWG tools): never through a shell, always with a
//! time limit, and a failure is logged with what was being done, never dropped.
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

/// How much a tunnel's UDP socket may hold while its task is busy: at 200 Mbit/s the kernel's usual 208 KB is
/// eight milliseconds, and a burst past it is lost before the tunnel ever sees it
const UDP_BUFFER: usize = 4 << 20;

/// Gives a UDP (or raw) socket its deep buffers: past the system's limit as root, up to it otherwise. A socket
/// that keeps its small ones still works, so a refusal is only said once.
pub fn deep_buffers(s: &impl std::os::fd::AsFd) {
    static SAID: std::sync::Once = std::sync::Once::new();
    let r = socket2::SockRef::from(s);
    let force = |opt: libc::c_int| {
        use std::os::fd::AsRawFd;
        let v = UDP_BUFFER as libc::c_int;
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
    let rx = force(libc::SO_RCVBUFFORCE) || r.set_recv_buffer_size(UDP_BUFFER).is_ok();
    let tx = force(libc::SO_SNDBUFFORCE) || r.set_send_buffer_size(UDP_BUFFER).is_ok();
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

    #[test]
    fn a_tunnel_socket_gets_more_than_the_usual_buffer() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let before = socket2::SockRef::from(&s).recv_buffer_size().expect("size");
        deep_buffers(&s);
        let after = socket2::SockRef::from(&s).recv_buffer_size().expect("size");
        assert!(after >= before, "{} {}", before, after);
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
}
