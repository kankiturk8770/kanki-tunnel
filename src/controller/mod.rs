//! The controller: keeps the agents and tunnels (SQLite), answers API v1 over TLS and tells every agent
//! what to run. It carries no traffic itself: stopping it leaves every running tunnel as it is.
pub mod db;
pub mod door;
pub mod http;
pub mod quality;
pub mod service;
pub mod specs;

use crate::util::Env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Where the controller's settings are read from (the process environment wins)
pub const ENV_FILE: &str = "/etc/kanki-tunnel/controller.env";
const DEFAULT_LISTEN: &str = "0.0.0.0:7443";
const DEFAULT_DB: &str = "/var/lib/kanki-tunnel/controller/controller.db";
const DEFAULT_CERT: &str = "/var/lib/kanki-tunnel/controller/tls/cert.pem";
const DEFAULT_KEY: &str = "/var/lib/kanki-tunnel/controller/tls/key.pem";
/// The admin key is at least this long
pub const MIN_API_KEY: usize = 32;
/// how long in-flight requests may finish after a stop
const DRAIN: Duration = Duration::from_secs(10);
/// a TLS handshake that takes longer is dropped
const HANDSHAKE: Duration = Duration::from_secs(10);

/// The checked settings
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub db: String,
    pub api_key: String,
    pub cert: String,
    pub key: String,
    /// the URL agents and the panel reach the controller at (in join commands)
    pub public_url: String,
}

impl Config {
    /// Reads and checks the settings; any bad value stops the start with a clear message
    pub fn load(env: &Env) -> Result<Config, String> {
        let listen: SocketAddr = env
            .get_or("KT_LISTEN", DEFAULT_LISTEN)
            .parse()
            .map_err(|_| "KT_LISTEN must be ip:port, for example 0.0.0.0:7443".to_string())?;
        let api_key = env.get_or("KT_API_KEY", "");
        if api_key.len() < MIN_API_KEY
            || !api_key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(format!(
                "KT_API_KEY must be at least {} of [A-Za-z0-9-_] (install.sh controller writes one)",
                MIN_API_KEY
            ));
        }
        let public_url = env.get_or("KT_PUBLIC_URL", "");
        let host = public_url.strip_prefix("https://").ok_or(
            "KT_PUBLIC_URL must start with https:// (the address agents reach the controller at)",
        )?;
        let (h, p) = host
            .rsplit_once(':')
            .ok_or("KT_PUBLIC_URL must name the port: https://host:7443")?;
        let h = h.trim_start_matches('[').trim_end_matches(']');
        if !crate::api::host_ok(h) || p.parse::<u16>().map(|p| p == 0).unwrap_or(true) {
            return Err("KT_PUBLIC_URL is https://host:port with a real host and port".into());
        }
        Ok(Config {
            listen,
            db: env.get_or("KT_DB", DEFAULT_DB),
            api_key,
            cert: env.get_or("KT_CERT", DEFAULT_CERT),
            key: env.get_or("KT_KEY", DEFAULT_KEY),
            public_url,
        })
    }

    /// the host part of the public URL (named in a self-signed certificate)
    fn public_host(&self) -> String {
        let h = self
            .public_url
            .trim_start_matches("https://")
            .rsplit_once(':')
            .map(|x| x.0)
            .unwrap_or("");
        h.trim_start_matches('[').trim_end_matches(']').to_string()
    }
}

fn parent_dir(p: &str) -> Result<(), String> {
    if let Some(d) = std::path::Path::new(p).parent() {
        if !d.as_os_str().is_empty() {
            crate::util::private_dir(&d.to_string_lossy())
                .map_err(|e| format!("{}: {}", d.display(), e))?;
        }
    }
    Ok(())
}

/// The certificate's pin (prints for the operator; agents need it to enroll)
pub fn pin(cfg: &Config) -> Result<String, String> {
    parent_dir(&cfg.cert)?;
    let (certs, _) = crate::tls::load_or_make(&cfg.cert, &cfg.key, &[cfg.public_host()])?;
    Ok(crate::tls::fingerprint(&certs[0]))
}

/// Runs the controller until SIGTERM / SIGINT, then drains in-flight requests
pub async fn run(cfg: Config) -> Result<(), String> {
    parent_dir(&cfg.db)?;
    parent_dir(&cfg.cert)?;
    let db = Arc::new(db::Db::open(&cfg.db).map_err(|e| format!("{}: {}", cfg.db, e))?);
    let (certs, key) = crate::tls::load_or_make(&cfg.cert, &cfg.key, &[cfg.public_host()])?;
    let pin = crate::tls::fingerprint(&certs[0]);
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(crate::tls::server_config(certs, key)?));
    let ctl = Arc::new(http::Ctl::new(
        db,
        cfg.api_key.clone(),
        cfg.public_url.clone(),
        pin.clone(),
    ));
    let app = http::router(ctl.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("listen on {}: {}", cfg.listen, e))?;
    eprintln!(
        "kanki-tunnel controller {} on {} ({}), certificate pin {}",
        crate::api::VERSION,
        cfg.listen,
        cfg.public_url,
        pin
    );
    serve(listener, tls, app, crate::util::stop_signal()).await;
    match tokio::task::spawn_blocking(move || ctl.save_seen()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("controller: when the agents were last heard: {}", e),
        Err(e) => eprintln!("controller: database task: {}", e),
    }
    eprintln!("kanki-tunnel controller stopped");
    Ok(())
}

/// The accept loop: TLS, then HTTP/1.1 or HTTP/2, with a limit on how many are open at once, in all and
/// from one address (`door`); on `stop` no new connection is taken and the open ones get `DRAIN` to finish
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    mut app: axum::extract::connect_info::IntoMakeServiceWithConnectInfo<axum::Router, SocketAddr>,
    stop: F,
) where
    F: std::future::Future<Output = ()>,
{
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    use tower::Service;
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let door = Arc::new(door::Door::default());
    tokio::pin!(stop);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut stop => break,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // for example "too many open files": logged, and a short pause so it does not spin
                    eprintln!("controller: accept: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Some(place) = door.enter(peer.ip()) else {
            continue;
        };
        let svc = match app.call(peer).await {
            Ok(s) => s,
            Err(e) => match e {},
        };
        let tls = tls.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(HANDSHAKE, tls.accept(tcp)).await {
                Ok(Ok(s)) => door::Idle::new(s),
                Ok(Err(_)) | Err(_) => {
                    place.stranger("no TLS");
                    return;
                }
            };
            let builder = Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(
                TokioIo::new(stream),
                TowerToHyperService::new(svc),
            );
            // agents and the panel close their connections cleanly; what breaks the protocol here is a scanner
            if let Err(e) = watcher.watch(conn.into_owned()).await {
                place.stranger(&e.to_string());
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(DRAIN, graceful.shutdown())
        .await
        .is_err()
    {
        eprintln!(
            "controller: some requests did not finish within {} s",
            DRAIN.as_secs()
        );
    }
}
