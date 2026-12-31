use super::*;
use axum::body::Body;
use axum::http::Request;
use std::sync::atomic::{AtomicI64, Ordering};
use tower::ServiceExt;

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn ctl(now: fn() -> i64) -> Arc<Ctl> {
    let db = Arc::new(db::Db::memory().expect("db"));
    let c = Ctl::new(
        db,
        KEY.into(),
        "https://192.0.2.9:7443".into(),
        "ab".repeat(32),
    );
    Arc::new(c.with_clock(now))
}

async fn answer(ctl: &Arc<Ctl>, from: &str, mut r: Request<Body>) -> (StatusCode, Value) {
    let peer = SocketAddr::new(from.parse().expect("ip"), 40000);
    r.extensions_mut().insert(ConnectInfo(peer));
    let a = router(ctl.clone()).oneshot(r).await.expect("answer");
    let status = a.status();
    let body = axum::body::to_bytes(a.into_body(), api::MAX_BODY).await;
    let body = serde_json::from_slice(&body.expect("body")).expect("JSON");
    (status, body)
}

async fn ask(ctl: &Arc<Ctl>, from: &str, r: Request<Body>) -> StatusCode {
    answer(ctl, from, r).await.0
}

async fn wrong_join(ctl: &Arc<Ctl>, from: &str) -> StatusCode {
    let body = json!({ "join": format!("kt1.ir1.{}", "x".repeat(32)), "version": "1" });
    let r = Request::post("/v1/enroll")
        .body(Body::from(body.to_string()))
        .expect("request");
    ask(ctl, from, r).await
}

async fn wrong_key(ctl: &Arc<Ctl>, from: &str) -> StatusCode {
    let r = Request::get("/v1/agents")
        .header("authorization", "Bearer wrong")
        .body(Body::empty())
        .expect("request");
    ask(ctl, from, r).await
}

/// An address that keeps guessing is locked out again after its first lock ended, whether it guesses join tokens or the
/// admin key; the others are not held up by it
#[tokio::test]
async fn an_address_that_goes_on_guessing_is_locked_out_every_time() {
    static T: AtomicI64 = AtomicI64::new(1_000_000);
    let c = ctl(|| T.load(Ordering::SeqCst));
    for round in 0..3 {
        for n in 0..MAX_FAILS {
            let s = wrong_join(&c, "192.0.2.1").await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "round {} try {}", round, n);
        }
        let s = wrong_join(&c, "192.0.2.1").await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "round {}", round);
        // one lock for both doors, and only for this address
        let s = wrong_key(&c, "192.0.2.1").await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "round {}", round);
        assert_eq!(
            wrong_join(&c, &format!("198.51.100.{}", round + 1)).await,
            StatusCode::UNAUTHORIZED
        );
        T.fetch_add(LOCK_SECS, Ordering::SeqCst);
    }
}

/// Wrong join tokens from many addresses do not grow the table without end
#[tokio::test]
async fn the_table_of_failures_stays_bounded() {
    let c = ctl(|| 1_000_000);
    {
        let mut f = c.fails.lock().expect("fails");
        for n in 0..MAX_FAIL_IPS as u32 {
            f.insert(IpAddr::from(n.to_be_bytes()), (1, 999_000 + i64::from(n)));
        }
    }
    assert_eq!(wrong_join(&c, "192.0.2.1").await, StatusCode::UNAUTHORIZED);
    let f = c.fails.lock().expect("fails");
    assert_eq!(f.len(), MAX_FAIL_IPS);
    assert!(f.contains_key(&"192.0.2.1".parse::<IpAddr>().expect("ip")));
    // the oldest one made room
    assert!(!f.contains_key(&IpAddr::from([0, 0, 0, 0])));
}

const SECRET: &str = "the-secret-of-the-agent-ir1";

/// An enrolled agent
fn enrolled(c: &Arc<Ctl>, id: &str) {
    let a = Agent {
        id: id.into(),
        name: id.into(),
        created: 1,
        ..Default::default()
    };
    let made = c.db.with(|d| {
        db::agent_insert(d, &a)?;
        db::set_join(d, id, "h", i64::MAX)?;
        db::enroll(d, id, "h", 1, SECRET)
    });
    assert!(made.expect("an agent"));
}

/// A sync as agent `id`, signed with `secret` at the time `ts`
async fn sync_as(
    c: &Arc<Ctl>,
    from: &str,
    id: &str,
    secret: &str,
    ts: i64,
    version: &str,
) -> (StatusCode, Value) {
    let body = json!({ "version": version, "statuses": [] }).to_string();
    let nonce = crate::util::rand_token(24);
    let msg = api::sig_message("POST", "/v1/agent/sync", ts, &nonce, body.as_bytes());
    let r = Request::post("/v1/agent/sync")
        .header(api::H_AGENT, id)
        .header(api::H_TS, ts)
        .header(api::H_NONCE, nonce)
        .header(api::H_SIG, api::mac_hex(secret.as_bytes(), &msg))
        .body(Body::from(body))
        .expect("request");
    answer(c, from, r).await
}

/// Forged syncs (an unknown agent, a wrong signature) lock their address out like wrong admin keys do, before the
/// database is asked; an agent whose clock is wrong is only told so, however often it asks
#[tokio::test]
async fn forged_syncs_are_locked_out_and_a_wrong_clock_is_not() {
    static T: AtomicI64 = AtomicI64::new(1_000_000);
    let c = ctl(|| T.load(Ordering::SeqCst));
    enrolled(&c, "ir1");
    let now = 1_000_000;
    for (from, id) in [("192.0.2.1", "ir1"), ("192.0.2.2", "nobody")] {
        for n in 0..MAX_FAILS {
            let (s, v) = sync_as(&c, from, id, "wrong", now, "1").await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{} try {}", id, n);
            assert_eq!(v["error"], "unauthorized");
        }
        // locked: also for the right signature, and at the other doors
        let (s, v) = sync_as(&c, from, "ir1", SECRET, now, "1").await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(v["error"], "too many failed attempts, try later");
        assert_eq!(wrong_key(&c, from).await, StatusCode::TOO_MANY_REQUESTS);
    }
    // the real agent at its own address, its clock wrong either way
    for n in 0..3 * MAX_FAILS as i64 {
        let off = (api::SIG_WINDOW_SECS + 1 + n) * if n % 2 == 0 { 1 } else { -1 };
        let (s, v) = sync_as(&c, "198.51.100.1", "ir1", SECRET, now + off, "1").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(v["error"], api::CLOCK_ERROR);
    }
    // … and set right
    let (s, v) = sync_as(&c, "198.51.100.1", "ir1", SECRET, now, "1").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // a lock ends
    T.fetch_add(LOCK_SECS, Ordering::SeqCst);
    let (s, _) = sync_as(&c, "192.0.2.1", "ir1", SECRET, now + LOCK_SECS, "1").await;
    assert_eq!(s, StatusCode::OK);
}

/// A sync writes to the database once a minute, or when the address or the version changed; what is shown is up to
/// date to the second, also after the controller was stopped
#[tokio::test]
async fn an_agent_is_written_down_once_a_minute_and_shown_to_the_second() {
    static T: AtomicI64 = AtomicI64::new(1_000_000);
    let c = ctl(|| T.load(Ordering::SeqCst));
    enrolled(&c, "ir1");
    let stored = |c: &Arc<Ctl>| {
        let a = c.db.with(|d| db::agent(d, "ir1")).expect("db");
        let a = a.expect("the agent");
        (a.seen_ip, a.version, a.seen_at)
    };
    let shown = || async {
        let r = Request::get("/v1/agents/ir1")
            .header("authorization", format!("Bearer {KEY}"))
            .body(Body::empty())
            .expect("request");
        let v = answer(&c, "127.0.0.1", r).await.1;
        (v["seen_at"].as_i64(), v["online"].as_bool())
    };
    let row = |ip: &str, version: &str, at: i64| (ip.to_string(), version.to_string(), at);
    // (when, from where, the version) -> what the database has afterwards
    for (at, ip, version, want) in [
        (0, "192.0.2.1", "4.3.4", row("192.0.2.1", "4.3.4", 0)),
        (5, "192.0.2.1", "4.3.4", row("192.0.2.1", "4.3.4", 0)),
        (55, "192.0.2.1", "4.3.4", row("192.0.2.1", "4.3.4", 0)),
        (60, "192.0.2.1", "4.3.4", row("192.0.2.1", "4.3.4", 60)),
        (65, "192.0.2.1", "4.3.5", row("192.0.2.1", "4.3.5", 65)),
        (70, "192.0.2.7", "4.3.5", row("192.0.2.7", "4.3.5", 70)),
        (110, "192.0.2.7", "4.3.5", row("192.0.2.7", "4.3.5", 70)),
    ] {
        let now = 1_000_000 + at;
        T.store(now, Ordering::SeqCst);
        let (s, v) = sync_as(&c, ip, "ir1", SECRET, now, version).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let want = (want.0, want.1, 1_000_000 + want.2);
        assert_eq!(stored(&c), want, "after {at} s");
        assert_eq!(shown().await, (Some(now), Some(true)), "after {at} s");
    }
    c.save_seen().expect("saved");
    assert_eq!(stored(&c).2, 1_000_110);
    // an agent that is made again under the same id starts without the old one's address and time
    let r = Request::delete("/v1/agents/ir1")
        .header("authorization", format!("Bearer {KEY}"))
        .body(Body::empty())
        .expect("request");
    assert_eq!(ask(&c, "127.0.0.1", r).await, StatusCode::OK);
    enrolled(&c, "ir1");
    assert_eq!(shown().await, (Some(0), Some(false)));
    let (s, _) = sync_as(&c, "192.0.2.7", "ir1", SECRET, 1_000_110, "4.3.5").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(stored(&c), row("192.0.2.7", "4.3.5", 1_000_110));
}
