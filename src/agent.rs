//! The agent: enrolls once with a join token, then syncs with the controller every few seconds — it reports
//! the status of its tunnels and runs what the controller answers. The last answer is kept on disk, so after a
//! reboot or while the controller is unreachable the tunnels keep running as they were.
use crate::api::{self, EnrollRequest, EnrollResponse, SyncRequest, SyncResponse};
use crate::tunnel::engine::{Manager, Spec};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const CONFIG: &str = "/etc/kanki-tunnel/agent.json";
const CACHE: &str = "/var/lib/kanki-tunnel/specs.json";
/// one request to the controller may take this long
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// the longest wait between failed syncs
const MAX_BACKOFF_SECS: u64 = 60;
/// the controller cannot make an agent sync faster or slower than this
const EVERY_RANGE: (u64, u64) = (2, 60);
/// a controller that stays away is said twice, then once in this many tries (about every ten minutes)
const QUIET_FAILS: u32 = 10;
/// most specs an agent takes from one answer
const MAX_SPECS: usize = 512;
/// The longest answer that is read: 512 tunnels are a few hundred KiB
const MAX_ANSWER: usize = 8 << 20;
/// … and the longest refusal
const MAX_REFUSAL: usize = 64 << 10;

/// The agent's identity (0600: it holds the secret)
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub url: String,
    pub pin: String,
    pub id: String,
    pub secret: String,
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| {
            format!(
                "{}: {} (enroll first: kanki-tunnel enroll --url … --pin … --join …)",
                path, e
            )
        })?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!("{} is readable by others: chmod 600 it", path));
        }
        let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
        let c: Config = serde_json::from_str(&t).map_err(|e| format!("{}: {}", path, e))?;
        c.check()?;
        Ok(c)
    }

    fn check(&self) -> Result<(), String> {
        url_ok(&self.url)?;
        crate::tls::clean_pin(&self.pin)?;
        if !api::id_ok(&self.id) || self.secret.len() < 32 {
            return Err("the agent's id or secret is missing: enroll again".into());
        }
        Ok(())
    }
}

fn url_ok(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("the controller URL starts with https://")?;
    if rest.is_empty() || rest.contains('/') || rest.contains('@') {
        return Err("the controller URL is https://host:port, nothing after it".into());
    }
    Ok(())
}

/// The body of an answer, at most `max` bytes of it
async fn body(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut got = vec![];
    while let Some(part) = r.chunk().await.map_err(|e| e.to_string())? {
        if got.len() + part.len() > max {
            return Err(format!("it is longer than {} bytes", max));
        }
        got.extend_from_slice(&part);
    }
    Ok(got)
}

/// What the controller answered, read whole
async fn answer<T: serde::de::DeserializeOwned>(r: reqwest::Response) -> Result<T, String> {
    let b = body(r, MAX_ANSWER).await;
    b.and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        .map_err(|e| format!("the controller's answer: {}", e))
}

/// The words of a refusal (what broke off or is no refusal of ours says why itself)
async fn why(r: reqwest::Response) -> String {
    match body(r, MAX_REFUSAL).await {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => format!("(its reason cannot be read: {})", e),
    }
}

/// Takes the join token and writes the agent's identity to `path`
pub async fn enroll(url: &str, pin: &str, join: &str, path: &str) -> Result<String, String> {
    let url = url.trim_end_matches('/').to_string();
    url_ok(&url)?;
    let pin = crate::tls::clean_pin(pin)?;
    let http = crate::tls::http_client(&pin, REQUEST_TIMEOUT)?;
    let r = http
        .post(format!("{}/v1/enroll", url))
        .json(&EnrollRequest {
            join: join.trim().to_string(),
            version: api::VERSION.into(),
        })
        .send()
        .await
        .map_err(|e| format!("cannot reach the controller at {}: {}", url, e))?;
    let status = r.status();
    if !status.is_success() {
        return Err(format!(
            "the controller refused the join token ({}): {}",
            status,
            why(r).await.chars().take(200).collect::<String>()
        ));
    }
    let e: EnrollResponse = answer(r).await?;
    let c = Config {
        url,
        pin,
        id: e.id,
        secret: e.secret,
    };
    c.check()?;
    if let Some(d) = std::path::Path::new(path).parent() {
        crate::util::shared_dir(&d.to_string_lossy())
            .map_err(|e| format!("{}: {}", d.display(), e))?;
    }
    let t = serde_json::to_string_pretty(&c).map_err(|e| e.to_string())?;
    crate::util::write_private(path, &t).map_err(|e| format!("{}: {}", path, e))?;
    Ok(c.id)
}

/// Why the controller refused a sync, in words that say what to do about it
fn refusal(status: reqwest::StatusCode, body: &str) -> String {
    if status != reqwest::StatusCode::UNAUTHORIZED {
        return format!(
            "the controller answered {}: {}",
            status,
            body.chars().take(200).collect::<String>()
        );
    }
    if body.contains(api::CLOCK_ERROR) {
        return format!(
            "this server's clock and the controller's differ by more than {} s: set the time here (timedatectl set-ntp true; timedatectl shows it); the tunnels keep running as they are",
            api::SIG_WINDOW_SECS
        );
    }
    "the controller does not know this agent any more (deleted, or enrolled again elsewhere): the tunnels keep running as they are; enroll again with a new join token".into()
}

/// One signed sync
async fn sync_once(
    http: &reqwest::Client,
    c: &Config,
    req: &SyncRequest,
) -> Result<SyncResponse, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let ts = crate::util::now();
    let nonce = crate::util::rand_token(24);
    let path = "/v1/agent/sync";
    let sig = api::mac_hex(
        c.secret.as_bytes(),
        &api::sig_message("POST", path, ts, &nonce, &body),
    );
    let r = http
        .post(format!("{}{}", c.url, path))
        .header("content-type", "application/json")
        .header(api::H_AGENT, &c.id)
        .header(api::H_TS, ts.to_string())
        .header(api::H_NONCE, &nonce)
        .header(api::H_SIG, sig)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("cannot reach the controller: {}", e))?;
    let status = r.status();
    if !status.is_success() {
        return Err(refusal(status, &why(r).await));
    }
    let s: SyncResponse = answer(r).await?;
    if s.specs.len() > MAX_SPECS {
        return Err(format!(
            "the controller sent {} tunnels (at most {})",
            s.specs.len(),
            MAX_SPECS
        ));
    }
    Ok(s)
}

fn load_cache() -> Option<Vec<Spec>> {
    let t = match std::fs::read_to_string(CACHE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!("agent: {}: {}", CACHE, e);
            return None;
        }
    };
    match serde_json::from_str(&t) {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!(
                "agent: {} is damaged ({}): waiting for the controller",
                CACHE, e
            );
            None
        }
    }
}

fn save_cache(specs: &[Spec]) {
    if let Some(d) = std::path::Path::new(CACHE).parent() {
        if let Err(e) = crate::util::shared_dir(&d.to_string_lossy()) {
            eprintln!("agent: {}: {}", d.display(), e);
            return;
        }
    }
    match serde_json::to_string(specs) {
        Ok(t) => {
            if let Err(e) = crate::util::write_private(CACHE, &t) {
                eprintln!("agent: {}: {}", CACHE, e);
            }
        }
        Err(e) => eprintln!("agent: saving the tunnels: {}", e),
    }
}

/// Applies `specs`: the engine, then the firewall. true = the firewall is to be asked again
async fn apply(mgr: &Manager, specs: Vec<Spec>) -> bool {
    let fw_specs = specs.clone();
    mgr.apply(specs).await;
    crate::fw::keep(fw_specs).await
}

/// Whether the `fails`-th failed sync in a row is worth a line in the log
fn worth_saying(fails: u32) -> bool {
    fails <= 2 || fails.is_multiple_of(QUIET_FAILS)
}

/// The wait after `fails` failed syncs in a row: doubling from 2 s up to a minute, with jitter
fn backoff(fails: u32) -> Duration {
    let base = 2u64.saturating_pow(fails.min(6)).min(MAX_BACKOFF_SECS);
    let jitter = rand::thread_rng().gen_range(0..=base * 250);
    Duration::from_millis(base * 1000 + jitter)
}

/// Runs the agent until SIGTERM / SIGINT
pub async fn run(path: &str) -> Result<(), String> {
    let c = Config::load(path)?;
    let http = crate::tls::http_client(&c.pin, REQUEST_TIMEOUT)?;
    let mgr = Manager::default();
    eprintln!(
        "kanki-tunnel agent {} ({}) for {}",
        api::VERSION,
        c.id,
        c.url
    );
    let mut last: Option<Vec<Spec>> = None;
    // what the firewall has not taken yet
    let mut fw_again = crate::fw::Again::default();
    if let Some(specs) = load_cache() {
        eprintln!("agent: starting {} saved tunnel(s)", specs.len());
        fw_again.note(apply(&mgr, specs.clone()).await, Instant::now());
        last = Some(specs);
    }
    let stop = crate::util::stop_signal();
    tokio::pin!(stop);
    let mut fails = 0u32;
    let mut wait = Duration::ZERO;
    let mut fw_seen = crate::fw::stamp();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = tokio::time::sleep(wait) => {}
        }
        let req = SyncRequest {
            version: api::VERSION.into(),
            statuses: mgr.statuses().await,
        };
        match sync_once(&http, &c, &req).await {
            Ok(s) => {
                if fails > 0 {
                    eprintln!(
                        "agent: the controller answers again (after {} failed syncs)",
                        fails
                    );
                }
                fails = 0;
                if last.as_ref() != Some(&s.specs) {
                    eprintln!("agent: {} tunnel(s) from the controller", s.specs.len());
                    save_cache(&s.specs);
                    fw_again.note(apply(&mgr, s.specs.clone()).await, Instant::now());
                    fw_seen = crate::fw::stamp();
                    last = Some(s.specs);
                }
                wait = Duration::from_secs(s.every.clamp(EVERY_RANGE.0, EVERY_RANGE.1));
            }
            Err(e) => {
                fails = fails.saturating_add(1);
                wait = backoff(fails);
                if worth_saying(fails) {
                    eprintln!(
                        "agent: sync failed ({} in a row, next in {} s): {}",
                        fails,
                        wait.as_secs(),
                        e
                    );
                }
            }
        }
        // what other programs undo is put back, with or without a controller: interfaces and rules of the
        // kernel tunnels, and the ports of a firewall that was turned on or changed since
        mgr.tend();
        let look = fw_again.due(Instant::now()) || fw_seen != crate::fw::stamp();
        if let Some(specs) = last.as_ref().filter(|_| look) {
            let left = crate::fw::keep(specs.clone()).await;
            fw_again.note(left, Instant::now());
            fw_seen = crate::fw::stamp();
        }
    }
    mgr.leave().await;
    eprintln!("kanki-tunnel agent stopped (the kernel tunnels stay until `kanki-tunnel down`)");
    Ok(())
}

/// Takes every tunnel of this machine down: the engine's links, AmneziaWG interfaces, kernel forwards and
/// the firewall ports opened for them (for uninstall)
pub async fn down() {
    let mgr = Manager::default();
    apply(&mgr, vec![]).await;
    crate::sys::remove(std::path::Path::new(CACHE));
    eprintln!("kanki-tunnel: every tunnel of this machine is down");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_is_bounded() {
        assert!(backoff(1) >= Duration::from_secs(2) && backoff(1) <= Duration::from_millis(2500));
        for n in [6, 7, 50, u32::MAX] {
            let b = backoff(n);
            assert!(
                b >= Duration::from_secs(60) && b <= Duration::from_secs(75),
                "{:?}",
                b
            );
        }
    }

    /// a controller that is away for a day is a few lines an hour, not one per try
    #[test]
    fn a_controller_that_stays_away_does_not_fill_the_log() {
        assert!(worth_saying(1) && worth_saying(2));
        let tries_a_day = 24 * 3600 / MAX_BACKOFF_SECS as u32;
        let lines = (1..=tries_a_day).filter(|n| worth_saying(*n)).count();
        assert!(lines <= 150, "{}", lines);
        assert!(lines >= 24, "{}", lines);
    }

    /// A controller whose clock is `now`, on this machine; what one sync of an agent it does not know is told
    async fn refused_by(now: fn() -> i64) -> String {
        use crate::controller::{db::Db, http};
        let db = std::sync::Arc::new(Db::memory().expect("db"));
        let ctl = http::Ctl::new(db, "k".repeat(32), String::new(), String::new());
        let app = http::router(std::sync::Arc::new(ctl.with_clock(now)))
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let c = Config {
            url: format!("http://{}", l.local_addr().expect("addr")),
            pin: String::new(),
            id: "ir1".into(),
            secret: "s".repeat(48),
        };
        let server = tokio::spawn(async move { axum::serve(l, app).await });
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("client");
        let req = SyncRequest {
            version: api::VERSION.into(),
            statuses: vec![],
        };
        let e = sync_once(&http, &c, &req).await.expect_err("refused");
        server.abort();
        e
    }

    /// An answer that does not end is not taken into the memory of a small server
    #[tokio::test]
    async fn an_answer_is_read_only_up_to_its_limit() {
        use axum::routing::get;
        let whole = r#"{"id":"a1","secret":"s"}"#;
        let app = axum::Router::new()
            .route("/whole", get(move || async move { whole }))
            .route(
                "/long",
                get(|| async { format!("\"{}\"", "x".repeat(MAX_ANSWER)) }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let at = l.local_addr().expect("addr");
        let server = tokio::spawn(async move { axum::serve(l, app).await });
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("client");
        let of = |p: &str| http.get(format!("http://{}/{}", at, p)).send();
        let e: EnrollResponse = answer(of("whole").await.expect("sent"))
            .await
            .expect("whole");
        assert_eq!((e.id.as_str(), e.secret.as_str()), ("a1", "s"));
        let long: Result<String, String> = answer(of("long").await.expect("sent")).await;
        assert!(long.expect_err("too long").contains("longer than"));
        let said = why(of("long").await.expect("sent")).await;
        assert!(said.contains("longer than"), "{}", &said[..40]);
        server.abort();
    }

    /// A server whose clock is wrong is told so: it was sent looking for a deleted agent and a new join token
    #[tokio::test]
    async fn a_wrong_clock_is_not_called_a_deleted_agent() {
        for now in [(|| crate::util::now() + 3600) as fn() -> i64, || {
            crate::util::now() - 3600
        }] {
            let e = refused_by(now).await;
            assert!(e.contains("clock") && !e.contains("enroll"), "{}", e);
        }
        let e = refused_by(crate::util::now).await;
        assert!(e.contains("enroll again") && !e.contains("clock"), "{}", e);
    }

    #[test]
    fn identities_are_checked() {
        let ok = Config {
            url: "https://1.2.3.4:7443".into(),
            pin: "ab".repeat(32),
            id: "ir1".into(),
            secret: "s".repeat(48),
        };
        assert!(ok.check().is_ok());
        for bad in [
            Config {
                url: "http://1.2.3.4:7443".into(),
                ..ok.clone()
            },
            Config {
                url: "https://u@h:1".into(),
                ..ok.clone()
            },
            Config {
                url: "https://h:1/x".into(),
                ..ok.clone()
            },
            Config {
                pin: "x".into(),
                ..ok.clone()
            },
            Config {
                id: "A B".into(),
                ..ok.clone()
            },
            Config {
                secret: "short".into(),
                ..ok.clone()
            },
        ] {
            assert!(bad.check().is_err(), "{:?}", bad);
        }
    }
}
