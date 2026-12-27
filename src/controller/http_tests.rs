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

async fn ask(ctl: &Arc<Ctl>, from: &str, mut r: Request<Body>) -> StatusCode {
    let peer = SocketAddr::new(from.parse().expect("ip"), 40000);
    r.extensions_mut().insert(ConnectInfo(peer));
    router(ctl.clone())
        .oneshot(r)
        .await
        .expect("answer")
        .status()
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
