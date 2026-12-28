//! `kanki-tunnel run <file>`: the engine without a controller. The file lists the specs of this machine
//! (a JSON array, or {"specs": [...]}); SIGHUP reads it again, SIGTERM / SIGINT stop.
use crate::tunnel::engine::{Manager, Spec, TRANSPORTS};
use std::time::{Duration, Instant};

/// how often the kernel tunnels are looked at again
const TEND_EVERY: Duration = Duration::from_secs(15);

/// The specs in `path`, checked
pub fn read(path: &str) -> Result<Vec<Spec>, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
    let v: serde_json::Value = serde_json::from_str(&t).map_err(|e| format!("{}: {}", path, e))?;
    let list = if v.is_array() { v } else { v["specs"].clone() };
    let specs: Vec<Spec> = serde_json::from_value(list).map_err(|e| format!("{}: {}", path, e))?;
    let mut ids = std::collections::HashSet::new();
    for s in &specs {
        let id = s.id.trim_end_matches("~w");
        if !crate::api::id_ok(id) || !ids.insert(s.id.clone()) {
            return Err(format!(
                "{}: every spec needs its own id of [a-z0-9-] ({:?})",
                path, s.id
            ));
        }
        if s.role != "entry" && s.role != "exit" {
            return Err(format!("{}: {}: role is entry or exit", path, s.id));
        }
        let kernel = s.awg.is_some() || s.fwd.is_some();
        if !kernel {
            if !TRANSPORTS.contains(&s.transport.as_str()) {
                return Err(format!(
                    "{}: {}: transport is one of {}",
                    path,
                    s.id,
                    TRANSPORTS.join(", ")
                ));
            }
            if s.mode != "reverse" && s.mode != "direct" {
                return Err(format!("{}: {}: mode is reverse or direct", path, s.id));
            }
            if s.port == 0 || s.token.len() < 16 {
                return Err(format!(
                    "{}: {}: a link needs its port and a token of 16 or more",
                    path, s.id
                ));
            }
            if !s.listens() && s.remote.is_empty() {
                return Err(format!(
                    "{}: {}: the dialing side needs remote (host:port)",
                    path, s.id
                ));
            }
        }
    }
    Ok(specs)
}

pub async fn run(path: &str) -> Result<(), String> {
    use tokio::signal::unix::{signal, SignalKind};
    let mgr = Manager::default();
    let specs = read(path)?;
    eprintln!("kanki-tunnel run: {} tunnel(s) from {}", specs.len(), path);
    // what the firewall has not taken yet
    let mut fw_again = crate::fw::Again::default();
    fw_again.note(apply(&mgr, specs.clone()).await, Instant::now());
    let mut specs = specs;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| format!("SIGHUP: {}", e))?;
    let stop = crate::util::stop_signal();
    tokio::pin!(stop);
    let mut tend = tokio::time::interval(TEND_EVERY);
    tend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = tend.tick() => {
                mgr.tend();
                if fw_again.due(Instant::now()) {
                    let left = crate::fw::keep(specs.clone()).await;
                    fw_again.note(left, Instant::now());
                }
            }
            _ = hup.recv() => match read(path) {
                Ok(s) => {
                    eprintln!("kanki-tunnel run: {} read again ({} tunnel(s))", path, s.len());
                    fw_again.note(apply(&mgr, s.clone()).await, Instant::now());
                    specs = s;
                }
                Err(e) => eprintln!("kanki-tunnel run: {} (the running tunnels stay)", e),
            },
        }
    }
    mgr.leave().await;
    Ok(())
}

/// The engine, then the firewall. true = the firewall is to be asked again
async fn apply(mgr: &Manager, specs: Vec<Spec>) -> bool {
    let fw = specs.clone();
    mgr.apply(specs).await;
    crate::fw::keep(fw).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn spec_files_are_checked() {
        let dir = std::env::temp_dir().join(format!("kt-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("s.json").to_string_lossy().to_string();
        let good = r#"[{"id":"t1","role":"exit","mode":"reverse","transport":"hq","port":20000,
            "remote":"1.2.3.4:20000","token":"0123456789abcdef","udp":["51820"]}]"#;
        std::fs::write(&f, good).expect("w");
        assert_eq!(super::read(&f).map(|v| v.len()), Ok(1));
        std::fs::write(&f, format!("{{\"specs\": {}}}", good)).expect("w");
        assert_eq!(super::read(&f).map(|v| v.len()), Ok(1));
        for bad in [
            good.replace("hq", "quic"),
            good.replace("\"t1\"", "\"T 1\""),
            good.replace("exit", "both"),
            good.replace("0123456789abcdef", "short"),
            good.replace("1.2.3.4:20000", ""),
            format!("[{0},{0}]", &good[1..good.len() - 1]),
        ] {
            std::fs::write(&f, &bad).expect("w");
            assert!(super::read(&f).is_err(), "{}", bad);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
