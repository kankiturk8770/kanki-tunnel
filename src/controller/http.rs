//! API v1 of the controller.
//!
//! Admin (the panel or an operator), `Authorization: Bearer <API key>`:
//!   GET    /v1/agents                      agents with their state
//!   POST   /v1/agents                      {name, id?, ref?, addr?} -> {agent, join, command}
//!   GET    /v1/agents/{id|ref}
//!   PATCH  /v1/agents/{id|ref}             {name?, ref?, addr?}
//!   POST   /v1/agents/{id|ref}/join        a new join token (the agent enrolls again)
//!   DELETE /v1/agents/{id|ref}[?tunnels=1]
//!   GET    /v1/tunnels | POST /v1/tunnels  TunnelInput
//!   GET | PUT | DELETE /v1/tunnels/{id}
//!   GET    /v1/routes                      every tunnel with the state of both ends and its quality
//!   GET    /v1/paths                       every forwarded port: entry agent:port -> exit agent:port
//! Agents:
//!   POST   /v1/enroll                      {join, version} -> {id, secret} (once per join token)
//!   POST   /v1/agent/sync                  signed SyncRequest -> SyncResponse
//! Open:
//!   GET    /v1/health
use super::db::{self, Agent, DbError};
use super::quality::Quality;
use super::specs::specs_for;
use crate::api::{self, EnrollRequest, SyncRequest, SyncResponse, Tunnel, TunnelInput};
use crate::sys::Seldom;
use crate::tunnel::engine::{parse_ports, Status};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

/// How often agents sync (seconds)
pub const SYNC_EVERY: u64 = 5;
/// An agent not heard for this long is offline and its statuses are stale
pub const ONLINE_SECS: i64 = 30;
/// How often a sync writes where and when its agent was heard (seconds; a new address or version at once): what is
/// shown comes from `live`, to the second
const SEEN_EVERY: i64 = 60;
/// Wrong admin keys, join tokens and agent signatures from one address before it is locked out ...
const MAX_FAILS: u32 = 10;
/// ... for this long
const LOCK_SECS: i64 = 600;
/// most addresses remembered for the lockout (the oldest are forgotten first)
const MAX_FAIL_IPS: usize = 4096;
/// most nonces remembered per agent (a sync every 5 s fills 24 in the window)
const MAX_NONCES: usize = 256;

/// The controller's state
pub struct Ctl {
    pub db: Arc<db::Db>,
    api_key: String,
    /// what join commands name
    pub public_url: String,
    pub pin: String,
    /// agent -> (when, its last statuses)
    live: Mutex<HashMap<String, (i64, Vec<Status>)>>,
    quality: Mutex<Quality>,
    /// agent -> nonces seen in the signature window
    nonces: Mutex<HashMap<String, VecDeque<(i64, String)>>>,
    /// address -> (failures, since)
    fails: Mutex<HashMap<IpAddr, (u32, i64)>>,
    now: fn() -> i64,
}

impl Ctl {
    pub fn new(db: Arc<db::Db>, api_key: String, public_url: String, pin: String) -> Ctl {
        Ctl {
            db,
            api_key,
            public_url,
            pin,
            live: Mutex::default(),
            quality: Mutex::default(),
            nonces: Mutex::default(),
            fails: Mutex::default(),
            now: crate::util::now,
        }
    }

    #[cfg(test)]
    pub fn with_clock(mut self, now: fn() -> i64) -> Ctl {
        self.now = now;
        self
    }

    /// `a` with the moment it was really last heard: the database has it only every `SEEN_EVERY`
    fn heard(&self, mut a: Agent) -> Agent {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, _)) = live.get(&a.id) {
            a.seen_at = a.seen_at.max(*at);
        }
        a
    }

    /// Writes down when every agent was last heard (the controller stops: the next one knows them only from the
    /// database, and one written a minute ago would be shown offline). Blocking
    pub fn save_seen(&self) -> db::Res<()> {
        let live: Vec<(String, i64)> = {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            live.iter().map(|(id, (at, _))| (id.clone(), *at)).collect()
        };
        self.db.with(|c| {
            let tx = c.transaction()?;
            for (id, at) in &live {
                db::seen_at(&tx, id, *at)?;
            }
            Ok(tx.commit()?)
        })
    }
}

type St = State<Arc<Ctl>>;

fn berr(code: StatusCode, msg: impl Into<String>) -> Box<Response> {
    Box::new(err(code, msg))
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

/// A database call off the async workers; a refused rule is a 400 / 409, anything else a 500 (logged once)
async fn blocking<T: Send + 'static>(
    ctl: &Arc<Ctl>,
    f: impl FnOnce(&mut rusqlite::Connection) -> db::Res<T> + Send + 'static,
) -> Result<T, Box<Response>> {
    let d = ctl.db.clone();
    match tokio::task::spawn_blocking(move || d.with(f)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(DbError::Refused(m))) => Err(berr(StatusCode::CONFLICT, m)),
        Ok(Err(e)) => {
            eprintln!("controller: {}", e);
            Err(berr(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        }
        Err(e) => {
            eprintln!("controller: database task: {}", e);
            Err(berr(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    // equal-length digests compared without an early exit
    let (x, y) = (Sha256::digest(a), Sha256::digest(b));
    x.iter()
        .zip(y.iter())
        .fold(0u8, |acc, (p, q)| acc | (p ^ q))
        == 0
}

/// Whether `ip` is locked out: too many wrong admin keys, join tokens or agent signatures from it lately
fn locked_out(ctl: &Ctl, ip: IpAddr) -> bool {
    let f = ctl.fails.lock().unwrap_or_else(|e| e.into_inner());
    f.get(&ip)
        .is_some_and(|(n, since)| *n >= MAX_FAILS && (ctl.now)() - since < LOCK_SECS)
}

/// Counts a wrong admin key, join token or agent signature from `ip` (a new count once the last one is as old as a
/// lock); how many it has now
fn count_fail(ctl: &Ctl, ip: IpAddr) -> u32 {
    let now = (ctl.now)();
    let mut f = ctl.fails.lock().unwrap_or_else(|e| e.into_inner());
    if f.len() >= MAX_FAIL_IPS && !f.contains_key(&ip) {
        if let Some(old) = f.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
            f.remove(&old);
        }
    }
    let e = f.entry(ip).or_insert((0, now));
    if now - e.1 >= LOCK_SECS {
        *e = (0, now);
    }
    e.0 += 1;
    e.0
}

/// Admin check: the bearer key, with a lockout after repeated failures from one address
fn admin(ctl: &Ctl, h: &HeaderMap, ip: IpAddr) -> Result<(), Box<Response>> {
    if locked_out(ctl, ip) {
        return Err(berr(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts",
        ));
    }
    let given = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !given.is_empty() && ct_eq(given.as_bytes(), ctl.api_key.as_bytes()) {
        ctl.fails
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ip);
        return Ok(());
    }
    eprintln!(
        "controller: refused admin request from {} ({} failures)",
        ip,
        count_fail(ctl, ip)
    );
    Err(berr(StatusCode::UNAUTHORIZED, "unauthorized"))
}

/// Agent check: a signature by an enrolled agent's secret over this very request, fresh and not seen before. The same
/// lockout as the admin key: an address that goes on with unknown agents or wrong signatures gets no more database
/// lookups. A wrong clock is told before the lookup and is no failure: that agent is a real one.
async fn agent_auth(
    ctl: &Arc<Ctl>,
    ip: IpAddr,
    h: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String, Box<Response>> {
    static REFUSED: Seldom = Seldom::new();
    if locked_out(ctl, ip) {
        return Err(berr(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts, try later",
        ));
    }
    let hv = |k: &str| {
        h.get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (id, ts, nonce, sig) = (
        hv(api::H_AGENT),
        hv(api::H_TS),
        hv(api::H_NONCE),
        hv(api::H_SIG),
    );
    let unauthorized = || berr(StatusCode::UNAUTHORIZED, "unauthorized");
    if !api::id_ok(&id) || nonce.len() < 16 || nonce.len() > 64 || sig.len() != 64 {
        return Err(unauthorized());
    }
    let ts: i64 = ts.parse().map_err(|_| unauthorized())?;
    let now = (ctl.now)();
    if (now - ts).abs() > api::SIG_WINDOW_SECS {
        return Err(berr(StatusCode::UNAUTHORIZED, api::CLOCK_ERROR));
    }
    let aid = id.clone();
    let secret = blocking(ctl, move |c| db::agent_secret(c, &aid)).await?;
    let refused = |why: &str| {
        let n = count_fail(ctl, ip);
        REFUSED.say(|| {
            format!(
                "controller: refused sync as agent {} from {}: {} ({} failures)",
                id, ip, why, n
            )
        });
        unauthorized()
    };
    let Some(secret) = secret else {
        return Err(refused("no such agent is enrolled"));
    };
    let msg = api::sig_message(method, path, ts, &nonce, body);
    if !api::mac_ok(secret.as_bytes(), &msg, &sig) {
        return Err(refused("bad signature"));
    }
    // a replayed request (same nonce in the window) is refused
    let mut n = ctl.nonces.lock().unwrap_or_else(|e| e.into_inner());
    let q = n.entry(id.clone()).or_default();
    while q
        .front()
        .is_some_and(|(t, _)| now - t > 2 * api::SIG_WINDOW_SECS || q.len() > MAX_NONCES)
    {
        q.pop_front();
    }
    if q.iter().any(|(_, x)| *x == nonce) {
        eprintln!("controller: replayed request from agent {}", id);
        return Err(unauthorized());
    }
    q.push_back((now, nonce));
    Ok(id)
}

pub fn router(ctl: Arc<Ctl>) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/agents", get(agents_list).post(agent_add))
        .route(
            "/v1/agents/:key",
            get(agent_get).patch(agent_edit).delete(agent_del),
        )
        .route("/v1/agents/:key/join", post(agent_join))
        .route("/v1/tunnels", get(tunnels_list).post(tunnel_add))
        .route(
            "/v1/tunnels/:id",
            get(tunnel_get).put(tunnel_edit).delete(tunnel_del),
        )
        .route("/v1/routes", get(routes))
        .route("/v1/paths", get(paths))
        .route("/v1/enroll", post(enroll))
        .route("/v1/agent/sync", post(sync))
        .layer(DefaultBodyLimit::max(api::MAX_BODY))
        .with_state(ctl)
}

async fn health() -> Response {
    Json(json!({ "ok": true, "version": api::VERSION })).into_response()
}

// ------------------------------------------------------------------ agents

fn agent_json(ctl: &Ctl, a: &Agent, tunnels: &[Tunnel]) -> Value {
    let a = &ctl.heard(a.clone());
    let mut v = serde_json::to_value(a).unwrap_or(Value::Null);
    v["online"] = json!(a.seen_at > 0 && (ctl.now)() - a.seen_at <= ONLINE_SECS);
    v["tunnels"] = json!(tunnels
        .iter()
        .filter(|t| t.entry == a.id || t.exit == a.id)
        .count());
    v
}

async fn agents_list(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    match blocking(&ctl, |c| Ok((db::agents(c)?, db::tunnels(c)?))).await {
        Ok((a, t)) => Json(
            a.iter()
                .map(|x| agent_json(&ctl, x, &t))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(r) => *r,
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct AgentInput {
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "ref")]
    reference: Option<String>,
    addr: Option<String>,
    /// how long the join token lives (seconds, 60..=30 days; default a day)
    join_ttl: Option<i64>,
}

fn check_agent_fields(name: &str, reference: &str, addr: &str) -> Result<(), Box<Response>> {
    if !api::name_ok(name) {
        return Err(berr(
            StatusCode::BAD_REQUEST,
            format!("name is 1..={} characters", api::MAX_NAME),
        ));
    }
    if !reference.is_empty()
        && !api::id_ok(reference)
        && !(reference.len() <= 64
            && reference
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':' | b'.')))
    {
        return Err(berr(
            StatusCode::BAD_REQUEST,
            "ref is up to 64 of [A-Za-z0-9-_:.]",
        ));
    }
    if !addr.is_empty() && !api::host_ok(addr) {
        return Err(berr(
            StatusCode::BAD_REQUEST,
            "addr must be a host name or an IP address",
        ));
    }
    Ok(())
}

/// A new join token for `id` (token, hash, end) with a checked lifetime
fn new_join(id: &str, now: i64, ttl: Option<i64>) -> Result<(String, String, i64), Box<Response>> {
    let ttl = ttl.unwrap_or(api::JOIN_TTL_SECS);
    if !(60..=30 * 24 * 3600).contains(&ttl) {
        return Err(berr(
            StatusCode::BAD_REQUEST,
            "join_ttl is 60 seconds .. 30 days",
        ));
    }
    Ok(super::service::join_token(id, now, ttl))
}

fn join_answer(ctl: &Ctl, a: &Agent, token: &str, exp: i64) -> Value {
    json!({
        "agent": ctl.heard(a.clone()),
        "join": token,
        "expires": exp,
        "command": format!(
            "kanki-tunnel enroll --url {} --pin {} --join {}",
            ctl.public_url, ctl.pin, token
        ),
    })
}

async fn agent_add(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let Ok(b) = serde_json::from_slice::<AgentInput>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad JSON or unknown field");
    };
    let id = b.id.clone().unwrap_or_else(super::service::new_id);
    if !api::id_ok(&id) {
        return err(StatusCode::BAD_REQUEST, "id is 1..=32 of [a-z0-9-]");
    }
    let a = Agent {
        id: id.clone(),
        name: b.name.clone().unwrap_or_else(|| id.clone()),
        reference: b.reference.clone().unwrap_or_default(),
        addr: b.addr.clone().unwrap_or_default().trim().to_string(),
        created: (ctl.now)(),
        ..Default::default()
    };
    if let Err(r) = check_agent_fields(&a.name, &a.reference, &a.addr) {
        return *r;
    }
    let (token, hash, exp) = match new_join(&id, (ctl.now)(), b.join_ttl) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let row = a.clone();
    let saved = blocking(&ctl, move |c| {
        let tx = c.transaction()?;
        db::agent_insert(&tx, &row)?;
        db::set_join(&tx, &row.id, &hash, exp)?;
        tx.commit()?;
        db::agent(c, &row.id)
    })
    .await;
    match saved {
        Ok(Some(a)) => {
            eprintln!("controller: agent {} ({}) added", a.id, a.name);
            (
                StatusCode::CREATED,
                Json(join_answer(&ctl, &a, &token, exp)),
            )
                .into_response()
        }
        Ok(None) => err(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        Err(r) => *r,
    }
}

async fn find_agent(ctl: &Arc<Ctl>, key: String) -> Result<Agent, Box<Response>> {
    match blocking(ctl, move |c| db::agent_by_key(c, &key)).await? {
        Some(a) => Ok(a),
        None => Err(berr(StatusCode::NOT_FOUND, "no such agent")),
    }
}

async fn agent_get(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let a = match find_agent(&ctl, key).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    match blocking(&ctl, |c| db::tunnels(c)).await {
        Ok(t) => Json(agent_json(&ctl, &a, &t)).into_response(),
        Err(r) => *r,
    }
}

async fn agent_edit(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let Ok(b) = serde_json::from_slice::<AgentInput>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad JSON or unknown field");
    };
    if b.id.is_some() || b.join_ttl.is_some() {
        return err(
            StatusCode::BAD_REQUEST,
            "id and join_ttl cannot be changed here",
        );
    }
    let a = match find_agent(&ctl, key).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let name = b.name.unwrap_or(a.name.clone());
    let reference = b.reference.unwrap_or(a.reference.clone());
    let addr = b
        .addr
        .map(|x| x.trim().to_string())
        .unwrap_or(a.addr.clone());
    if let Err(r) = check_agent_fields(&name, &reference, &addr) {
        return *r;
    }
    let id = a.id.clone();
    match blocking(&ctl, move |c| {
        db::agent_update(c, &id, &name, &reference, &addr)?;
        db::agent(c, &id)
    })
    .await
    {
        Ok(Some(a)) => Json(ctl.heard(a)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "no such agent"),
        Err(r) => *r,
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct JoinInput {
    join_ttl: Option<i64>,
}

async fn agent_join(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let b: JoinInput = if body.is_empty() {
        JoinInput::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad JSON or unknown field"),
        }
    };
    let a = match find_agent(&ctl, key).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let (token, hash, exp) = match new_join(&a.id, (ctl.now)(), b.join_ttl) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let id = a.id.clone();
    if let Err(r) = blocking(&ctl, move |c| db::set_join(c, &id, &hash, exp)).await {
        return *r;
    }
    eprintln!("controller: new join token for agent {}", a.id);
    Json(join_answer(&ctl, &a, &token, exp)).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DelQuery {
    tunnels: Option<String>,
}

async fn agent_del(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<DelQuery>,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let a = match find_agent(&ctl, key).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let with = q.tunnels.as_deref() == Some("1");
    let id = a.id.clone();
    match blocking(&ctl, move |c| db::agent_delete(c, &id, with)).await {
        Ok(gone) => {
            ctl.live
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&a.id);
            ctl.nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&a.id);
            eprintln!(
                "controller: agent {} deleted (tunnels: {})",
                a.id,
                gone.join(", ")
            );
            Json(json!({ "deleted": a.id, "tunnels": gone })).into_response()
        }
        Err(r) => *r,
    }
}

// ------------------------------------------------------------------ tunnels

async fn tunnels_list(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    match blocking(&ctl, |c| db::tunnels(c)).await {
        Ok(t) => Json(t.iter().map(Tunnel::public).collect::<Vec<_>>()).into_response(),
        Err(r) => *r,
    }
}

async fn tunnel_get(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    match blocking(&ctl, move |c| db::tunnel(c, &id)).await {
        Ok(Some(t)) => Json(t.public()).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "no such tunnel"),
        Err(r) => *r,
    }
}

/// Saves a new or changed tunnel: built and checked against the whole list inside one transaction, so two
/// admins saving at once cannot both take the same port
async fn save_tunnel(ctl: &Arc<Ctl>, input: TunnelInput, id: Option<String>) -> Response {
    let now = (ctl.now)();
    let r = blocking(ctl, move |c| {
        let tx = c.transaction()?;
        let all = db::tunnels(&tx)?;
        let old = match &id {
            Some(id) => Some(
                all.iter()
                    .find(|t| &t.id == id)
                    .cloned()
                    .ok_or_else(|| DbError::Refused("no such tunnel".into()))?,
            ),
            None => None,
        };
        let others: Vec<Tunnel> = all
            .into_iter()
            .filter(|t| Some(&t.id) != id.as_ref())
            .collect();
        let t =
            super::service::build(&input, old.as_ref(), &others, now).map_err(DbError::Refused)?;
        for a in [&t.entry, &t.exit] {
            if db::agent(&tx, a)?.is_none() {
                return Err(DbError::Refused(format!("no agent {}", a)));
            }
        }
        db::tunnel_put(&tx, &t)?;
        tx.commit()?;
        Ok((t, old.is_none()))
    })
    .await;
    match r {
        Ok((t, new)) => {
            eprintln!(
                "controller: tunnel {} ({}) {}",
                t.id,
                t.name,
                if new { "added" } else { "changed" }
            );
            let code = if new {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            (code, Json(t.public())).into_response()
        }
        Err(r) => *r,
    }
}

async fn tunnel_add(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    match serde_json::from_slice::<TunnelInput>(&body) {
        Ok(i) => save_tunnel(&ctl, i, None).await,
        Err(e) => err(StatusCode::BAD_REQUEST, format!("bad tunnel: {}", e)),
    }
}

async fn tunnel_edit(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    if !api::id_ok(&id) {
        return err(StatusCode::NOT_FOUND, "no such tunnel");
    }
    match serde_json::from_slice::<TunnelInput>(&body) {
        Ok(i) => save_tunnel(&ctl, i, Some(id)).await,
        Err(e) => err(StatusCode::BAD_REQUEST, format!("bad tunnel: {}", e)),
    }
}

async fn tunnel_del(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let tid = id.clone();
    match blocking(&ctl, move |c| db::tunnel_delete(c, &tid)).await {
        Ok(true) => {
            eprintln!("controller: tunnel {} deleted", id);
            Json(json!({ "deleted": id })).into_response()
        }
        Ok(false) => err(StatusCode::NOT_FOUND, "no such tunnel"),
        Err(r) => *r,
    }
}

// ------------------------------------------------------------------ state of the tunnels

/// The fresh status of tunnel `tid` on agent `aid` (None = offline or not reported)
fn status_of(
    live: &HashMap<String, (i64, Vec<Status>)>,
    now: i64,
    aid: &str,
    tid: &str,
) -> Option<Status> {
    let (at, v) = live.get(aid)?;
    if now - at > ONLINE_SECS {
        return None;
    }
    v.iter().find(|s| s.id == tid).cloned()
}

fn end_json(s: &Option<Status>) -> Value {
    match s {
        None => Value::Null,
        Some(s) => json!({
            "links": s.links, "want": s.want, "rtt_ms": s.rtt_ms, "rx_bytes": s.rx_bytes,
            "tx_bytes": s.tx_bytes, "error": s.error, "since": s.since, "listening": s.listening,
            "mtu": s.mtu,
        }),
    }
}

async fn routes(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let list = match blocking(&ctl, |c| db::tunnels(c)).await {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let now = (ctl.now)();
    let live = ctl.live.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let q = ctl.quality.lock().unwrap_or_else(|e| e.into_inner());
    let out: Vec<Value> = list
        .iter()
        .map(|t| {
            let e = status_of(&live, now, &t.entry, &t.id);
            let x = status_of(&live, now, &t.exit, &t.id);
            let up = t.enabled && e.as_ref().is_some_and(|s| s.links > 0);
            json!({
                "id": t.id, "name": t.name, "entry": t.entry, "exit": t.exit, "kind": t.kind,
                "transport": t.transport, "enabled": t.enabled, "up": up,
                "entry_status": end_json(&e), "exit_status": end_json(&x),
                "quality": e.as_ref().and_then(|s| s.quality.clone()),
                "judged": q.view(&t.id, now),
            })
        })
        .collect();
    Json(out).into_response()
}

async fn paths(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    if let Err(r) = admin(&ctl, &h, peer.ip()) {
        return *r;
    }
    let list = match blocking(&ctl, |c| db::tunnels(c)).await {
        Ok(t) => t,
        Err(r) => return *r,
    };
    let now = (ctl.now)();
    let live = ctl.live.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut out = vec![];
    for t in list.iter().filter(|t| t.enabled) {
        let up = status_of(&live, now, &t.entry, &t.id).is_some_and(|s| s.links > 0);
        let (tcp, udp, target) = match (&t.kind[..], &t.awg) {
            ("awg", Some(a)) => (a.fwd_tcp.clone(), a.fwd_udp.clone(), a.fwd_target.clone()),
            _ => (t.tcp.clone(), t.udp.clone(), t.target.clone()),
        };
        for (list, udp) in [(&tcp, false), (&udp, true)] {
            for (a, b) in parse_ports(list) {
                out.push(json!({
                    "tunnel": t.id, "entry": t.entry, "entry_port": a, "exit": t.exit,
                    "exit_port": b, "udp": udp, "target": target, "up": up,
                }));
            }
        }
    }
    Json(out).into_response()
}

// ------------------------------------------------------------------ agents' own calls

async fn enroll(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<EnrollRequest>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad JSON or unknown field");
    };
    // kt1.<agent id>.<32 random>
    let parts: Vec<&str> = b.join.split('.').collect();
    if parts.len() != 3 || parts[0] != "kt1" || !api::id_ok(parts[1]) || parts[2].len() != 32 {
        return err(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    // the same lockout as the admin key: join tokens are not guessed either
    if locked_out(&ctl, peer.ip()) {
        return err(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts");
    }
    let id = parts[1].to_string();
    let hash = super::service::join_hash(&b.join);
    let secret = crate::util::rand_token(48);
    let (aid, s2, now) = (id.clone(), secret.clone(), (ctl.now)());
    match blocking(&ctl, move |c| db::enroll(c, &aid, &hash, now, &s2)).await {
        Ok(true) => {
            eprintln!(
                "controller: agent {} enrolled from {} (version {})",
                id,
                peer.ip(),
                b.version.chars().take(32).collect::<String>()
            );
            ctl.nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            Json(api::EnrollResponse { id, secret }).into_response()
        }
        Ok(false) => {
            eprintln!(
                "controller: refused enrollment for {} from {} ({} failures)",
                id,
                peer.ip(),
                count_fail(&ctl, peer.ip())
            );
            err(
                StatusCode::UNAUTHORIZED,
                "the join token is wrong, used or ended",
            )
        }
        Err(r) => *r,
    }
}

async fn sync(
    State(ctl): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let id = match agent_auth(&ctl, peer.ip(), &h, "POST", "/v1/agent/sync", &body).await {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let req: SyncRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("bad sync: {}", e)),
    };
    let now = (ctl.now)();
    // the address it is seen from is the one other agents dial when none is written
    let ip = match peer.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
    .to_string();
    let version: String = req
        .version
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(32)
        .collect();
    let aid = id.clone();
    let r = blocking(&ctl, move |c| {
        let mut agents = db::agents(c)?;
        // a write per agent every 5 s was most of what the disk did
        if let Some(a) = agents.iter_mut().find(|a| a.id == aid).filter(|a| {
            a.seen_ip != ip || a.version != version || (now - a.seen_at).abs() >= SEEN_EVERY
        }) {
            db::seen(c, &aid, &ip, &version, now)?;
            (a.seen_ip, a.version, a.seen_at) = (ip, version, now);
        }
        Ok((agents, db::tunnels(c)?))
    })
    .await;
    let (agents, tunnels) = match r {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let entry_quality: Vec<(String, Option<Value>)> = tunnels
        .iter()
        .filter(|t| t.entry == id)
        .map(|t| {
            (
                t.id.clone(),
                req.statuses
                    .iter()
                    .find(|s| s.id == t.id)
                    .and_then(|s| s.quality.clone()),
            )
        })
        .collect();
    ctl.live
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), (now, req.statuses));
    {
        // the quality of every tunnel this agent is the entry of; the others keep theirs
        let mut q = ctl.quality.lock().unwrap_or_else(|e| e.into_inner());
        let mut keep: Vec<(String, Option<Value>)> = tunnels
            .iter()
            .filter(|t| t.entry != id)
            .map(|t| (t.id.clone(), None))
            .collect();
        keep.extend(entry_quality);
        q.take(&keep, now);
    }
    let map: HashMap<String, Agent> = agents.into_iter().map(|a| (a.id.clone(), a)).collect();
    Json(SyncResponse {
        specs: specs_for(&tunnels, &map, &id),
        every: SYNC_EVERY,
    })
    .into_response()
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
