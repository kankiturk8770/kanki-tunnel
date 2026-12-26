//! Small shared helpers: time, random tokens, private files written atomically, bounded child processes.
use rand::Rng;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix time in seconds (UTC)
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A random token of `len` letters and digits from the OS CSPRNG
pub fn rand_token(len: usize) -> String {
    const C: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut r = rand::rngs::OsRng;
    (0..len)
        .map(|_| C[r.gen_range(0..C.len())] as char)
        .collect()
}

/// Writes `text` to `path` with mode 0600: temp file, fsync, rename, fsync of the directory
pub fn write_private(path: &str, text: &str) -> std::io::Result<()> {
    write_private_bytes(path, text.as_bytes())
}

/// `write_private` for bytes
pub fn write_private_bytes(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let p = std::path::Path::new(path);
    let owner = std::fs::metadata(p).ok().map(|m| (m.uid(), m.gid()));
    let dir = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        name,
        std::process::id(),
        rand_token(6)
    ));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Some((u, g)) = owner {
            std::os::unix::fs::fchown(&f, Some(u), Some(g))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        if let Err(e) = std::fs::remove_file(&tmp) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("could not remove {}: {}", tmp.display(), e);
            }
        }
    }
    res
}

/// An `flock` on a file, held while the guard lives
pub struct FileLock(std::fs::File);

impl FileLock {
    fn on(f: std::fs::File, how: libc::c_int) -> std::io::Result<FileLock> {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the descriptor belongs to `f`, which the guard keeps open until it unlocks it
        if unsafe { libc::flock(f.as_raw_fd(), how) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FileLock(f))
    }

    /// Waits until this process alone has `path` (made when missing)
    pub fn alone(path: &str) -> std::io::Result<FileLock> {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
        Self::on(f, libc::LOCK_EX)
    }

    /// Keeps whoever changes what `path` guards out, without waiting: `WouldBlock` = it is being changed right now.
    /// None = there is no such file
    pub fn shared(path: &str) -> std::io::Result<Option<FileLock>> {
        match std::fs::File::open(path) {
            Ok(f) => Self::on(f, libc::LOCK_SH | libc::LOCK_NB).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the file is open; a child that is just being started may still hold a copy, so it is unlocked by name
        if unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
            eprintln!(
                "a file lock could not be released: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// A directory only its owner can enter (0700), made when missing
pub fn private_dir(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// A directory shared by the agent (root) and the controller (the `kanki-tunnel` user): /etc/kanki-tunnel and
/// /var/lib/kanki-tunnel. Made when missing (0755 less the umask; install.sh sets 0755); an existing one keeps
/// its mode, so the agent never locks the controller out of its settings and database on a server that runs
/// both. The secrets inside are 0600 files.
pub fn shared_dir(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

/// Runs `prog args` (no shell) for at most `limit`: (exit status 0, stdout + stderr). At most 4 MiB of
/// each stream is kept; a program that does not finish in time is killed.
pub fn run_cmd(
    prog: &str,
    args: &[&str],
    env: &[(&str, &str)],
    limit: std::time::Duration,
) -> Result<(bool, String), String> {
    run_cmd_in(prog, args, env, None, limit)
}

/// `run_cmd` with `input` written to the program's stdin
pub fn run_cmd_in(
    prog: &str,
    args: &[&str],
    env: &[(&str, &str)],
    input: Option<&str>,
    limit: std::time::Duration,
) -> Result<(bool, String), String> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    let mut child = std::process::Command::new(prog)
        .args(args)
        .envs(env.iter().copied())
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {}", prog, e))?;
    // on a thread of its own: a program that stops reading must not hold this one past the time limit
    if let (Some(text), Some(mut w)) = (input.map(str::to_string), child.stdin.take()) {
        let name = prog.to_string();
        std::thread::spawn(move || {
            if let Err(e) = w.write_all(text.as_bytes()) {
                eprintln!("{}: writing its input: {}", name, e);
            }
        });
    }
    let pipe = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                if let Err(e) = r.by_ref().take(4 << 20).read_to_end(&mut buf) {
                    buf.extend_from_slice(format!("\n(output cut: {})", e).as_bytes());
                }
            }
            buf
        })
    };
    let out = pipe(
        child
            .stdout
            .take()
            .map(|o| Box::new(o) as Box<dyn Read + Send>),
    );
    let err = pipe(
        child
            .stderr
            .take()
            .map(|o| Box::new(o) as Box<dyn Read + Send>),
    );
    let end = std::time::Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if std::time::Instant::now() < end => {
                // polling a child process: there is no portable blocking wait with a time limit
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            Ok(None) => {
                if let Err(e) = child.kill() {
                    eprintln!("{}: could not be stopped: {}", prog, e);
                }
                if let Err(e) = child.wait() {
                    eprintln!("{}: {}", prog, e);
                }
                break Err(format!(
                    "{} did not finish within {} s",
                    prog,
                    limit.as_secs()
                ));
            }
            Err(e) => break Err(format!("{}: {}", prog, e)),
        }
    };
    let mut text = String::from_utf8_lossy(&out.join().unwrap_or_default()).to_string();
    text.push_str(&String::from_utf8_lossy(&err.join().unwrap_or_default()));
    status.map(|s| (s.success(), text.trim().to_string()))
}

/// Settings from an env file (KEY=VALUE lines, # comments, optional quotes) with the process environment
/// on top
#[derive(Debug, Default, Clone)]
pub struct Env(std::collections::HashMap<String, String>);

impl Env {
    /// Reads `file` (a missing file is no settings). A file others can read is refused: it holds secrets.
    pub fn load(file: &str) -> Result<Env, String> {
        let mut m = std::collections::HashMap::new();
        match std::fs::read(file) {
            Ok(raw) => {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(file)
                    .map_err(|e| format!("{}: {}", file, e))?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "{} is readable by others (mode {:o}): chmod 600 it",
                        file,
                        mode & 0o777
                    ));
                }
                m = parse_env(&String::from_utf8_lossy(&raw));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {}", file, e)),
        }
        for (k, v) in std::env::vars() {
            if k.starts_with("KT_") {
                m.insert(k, v);
            }
        }
        Ok(Env(m))
    }

    #[cfg(test)]
    pub fn from_pairs(p: &[(&str, &str)]) -> Env {
        Env(p
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect())
    }

    pub fn get_or(&self, k: &str, default: &str) -> String {
        self.0
            .get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
    }
}

/// KEY=VALUE lines; `#` starts a comment line, surrounding quotes are dropped
pub fn parse_env(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            (k.trim().to_string(), v.to_string())
        })
        .collect()
}

/// Resolves on SIGTERM or SIGINT
pub async fn stop_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                r = tokio::signal::ctrl_c() => {
                    if let Err(e) = r {
                        eprintln!("cannot wait for SIGINT: {}", e);
                        term.recv().await;
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("cannot wait for SIGTERM: {}", e);
            if let Err(e) = tokio::signal::ctrl_c().await {
                eprintln!("cannot wait for SIGINT either: {}; stopping now", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_files_are_read_strictly() {
        let m = parse_env("# c\nA=1\nB = \"two\"\n C='3'\nbad line\n");
        assert_eq!(m.get("A").map(String::as_str), Some("1"));
        assert_eq!(m.get("B").map(String::as_str), Some("two"));
        assert_eq!(m.get("C").map(String::as_str), Some("3"));
        assert_eq!(m.len(), 3);
        let dir = std::env::temp_dir().join(format!("kt-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("x.env").to_string_lossy().to_string();
        std::fs::write(&f, "KT_DB=/x\n").expect("write");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(Env::load(&f).is_err());
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(Env::load(&f).expect("load").get_or("KT_DB", ""), "/x");
        assert!(Env::load(&dir.join("none").to_string_lossy()).is_ok());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    // regression: the agent made /etc/kanki-tunnel 0700 root on every enroll/sync, and the controller (another
    // user on the same server) could no longer read controller.env
    #[test]
    fn shared_dirs_are_never_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kt-shared-{}", std::process::id()));
        let d = dir.to_string_lossy().to_string();
        shared_dir(&d).expect("make");
        let mode = |p: &str| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert!(std::path::Path::new(&d).is_dir());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        shared_dir(&d).expect("again");
        assert_eq!(mode(&d), 0o750, "an existing shared dir keeps its mode");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
