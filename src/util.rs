//! Small shared helpers: time, random tokens, private files written atomically, bounded child processes.
use rand::Rng;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix time in seconds (UTC)
/// An error with every cause under it ("error sending request: connection refused"): reqwest's own text hides
/// whether the port was closed, the address unreachable or TLS refused
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let t = c.to_string();
        if !out.contains(&t) {
            out.push_str(": ");
            out.push_str(&t);
        }
        cur = c.source();
    }
    out
}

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

/// A directory only its owner can enter (0700), made when missing
pub fn private_dir(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Runs `prog args` (no shell) for at most `limit`: (exit status 0, stdout + stderr). At most 4 MiB of
/// each stream is kept; a program that does not finish in time is killed.
pub fn run_cmd(
    prog: &str,
    args: &[&str],
    env: &[(&str, &str)],
    limit: std::time::Duration,
) -> Result<(bool, String), String> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = std::process::Command::new(prog)
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {}", prog, e))?;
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
}

#[cfg(test)]
mod chain_tests {
    /// The real failure the agent reported only as "error sending request": the cause underneath is shown
    #[tokio::test]
    async fn a_refused_connection_says_why() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        drop(l);
        let e = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{}/", port))
            .send()
            .await
            .expect_err("nothing listens there");
        let t = super::error_chain(&e);
        assert!(t.starts_with("error sending request"), "{}", t);
        assert!(t.to_lowercase().contains("refused"), "{}", t);
    }
}
