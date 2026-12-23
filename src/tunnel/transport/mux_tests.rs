use super::*;

/// A raw link: the exit side as a Session, the other end bare (it sends whatever frames the test wants)
async fn exit_and_raw(allowed: &[&str]) -> (Arc<Session>, Tx, Rx) {
    let shared = Arc::new(Shared::default());
    shared
        .allowed
        .lock()
        .unwrap()
        .extend(allowed.iter().map(|x| x.to_string()));
    exit_with(shared).await
}

/// The same as one more link of the tunnel side `shared`
async fn exit_with(shared: Arc<Shared>) -> (Arc<Session>, Tx, Rx) {
    exit_over(shared, 1 << 22, None).await
}

/// The same over a line that holds `line` bytes, with this end's half of a datagram lane
async fn exit_over(
    shared: Arc<Shared>,
    line: usize,
    port: Option<Arc<dgram::Port>>,
) -> (Arc<Session>, Tx, Rx) {
    let (a, b) = tokio::io::duplex(line);
    let (ra, rb) = (
        crate::tunnel::link::Raw::Stream(Box::new(a)),
        crate::tunnel::link::Raw::Stream(Box::new(b)),
    );
    let (x, y) = tokio::join!(
        crate::tunnel::link::handshake(ra, "tok", false, false),
        crate::tunnel::link::handshake(rb, "tok", true, false)
    );
    let (etx, erx, keys) = x.expect("exit handshake");
    let (ctx, crx, _) = y.expect("entry handshake");
    let lane = port.map(|p| dgram::Lane::new(p, &keys));
    let s = Session::start_with(etx, erx, false, shared, lane, None);
    (s, ctx, crx)
}

/// 4.1: an end that restarts says so (BYE), and one that crashed is known by its new run (HELLO): its old links
/// are dropped at once instead of taking traffic until their silence ends them
#[tokio::test]
async fn the_links_of_an_earlier_run_go_at_once() {
    let shared = Arc::new(Shared::default());
    let (a, mut atx, mut arx) = exit_with(shared.clone()).await;
    let (b, mut btx, _brx) = exit_with(shared.clone()).await;
    let (old, mut otx, _orx) = exit_with(shared.clone()).await;
    // this end names its run as the first thing on a link
    let hi = next_of(&mut arx, HELLO, 2000).await.expect("a hello");
    assert_eq!(hi[5..], shared.run.0);
    let gone = |s: Arc<Session>| async move {
        tokio::time::timeout(Duration::from_secs(2), s.closed())
            .await
            .is_ok()
    };
    // two links of the other end's first run, and one of an end that knows no HELLO
    for tx in [&mut atx, &mut btx] {
        tx.send(&frame(HELLO, 0, b"first-01")).await.unwrap();
    }
    tx_ping(&mut atx).await;
    assert!(next_of(&mut arx, PONG, 2000).await.is_some() && a.is_alive() && b.is_alive());
    // it crashed and is back: one new link is enough to end both old ones
    let (c, mut ctx, mut crx) = exit_with(shared.clone()).await;
    ctx.send(&frame(HELLO, 0, b"second-2")).await.unwrap();
    assert!(gone(a).await && gone(b).await);
    assert!(c.is_alive() && old.is_alive());
    // a restart that says goodbye ends its link by itself
    otx.send(&frame(BYE, 0, &[])).await.unwrap();
    assert!(gone(old).await);
    // and this end says it too, before it closes
    let leaving = c.clone();
    let bye = tokio::spawn(async move { leaving.bye().await });
    assert!(next_of(&mut crx, BYE, 2000).await.is_some());
    bye.await.unwrap();
    assert!(!c.is_alive());
}

async fn tx_ping(tx: &mut Tx) {
    tx.send(&frame(PING, 0, &now_ms().to_be_bytes()))
        .await
        .unwrap();
}

/// A session killed before its tasks first ran (a link that came up as the tunnel stopped) still closes its
/// connection: the tasks see the kill that came before they subscribed, so the other side is not left with
/// a link nobody serves. Single-threaded: nothing runs between the start and the kill.
#[tokio::test]
async fn a_session_killed_before_its_tasks_ran_still_closes_the_link() {
    let (s, _ctx, mut crx) = exit_and_raw(&[]).await;
    s.kill();
    let gone = tokio::time::timeout(CLOSE_TIMEOUT * 3, async {
        while crx.recv().await.is_ok() {}
    })
    .await;
    assert!(gone.is_ok(), "the killed side kept the link open");
}

/// the next frame of type `t` from the exit within `ms`
async fn next_of(rx: &mut Rx, t: u8, ms: u64) -> Option<Vec<u8>> {
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        let f = tokio::time::timeout_at(end, rx.recv()).await.ok()?.ok()?;
        if f[0] == t {
            return Some(f);
        }
    }
}

/// 3.85: a peer that ignores its window has that stream cut, the link and its other streams stay; an id in use
/// is not opened again; no more than MAX_SLOTS streams
#[tokio::test]
async fn a_peer_past_its_window_is_cut_and_streams_are_bounded() {
    // a target that takes the connection and never reads
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = l.local_addr().unwrap().to_string();
    let hold = tokio::spawn(async move {
        let mut held = vec![];
        while let Ok((c, _)) = l.accept().await {
            held.push(c);
        }
    });
    let (s, mut tx, mut rx) = exit_and_raw(&[&target]).await;
    tx.send(&frame(OPEN, 1, target.as_bytes())).await.unwrap();
    tx.send(&frame(OPEN, 1, b"10.0.0.1:22")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        s.slots.lock().unwrap().len(),
        1,
        "a second OPEN of id 1 is ignored"
    );
    // 16 MiB without waiting for a single WIN: far past the window and the socket buffers
    let chunk = vec![7u8; CHUNK];
    let mut cut = None;
    for _ in 0..1024 {
        if tx.send(&frame(DATA, 1, &chunk)).await.is_err() {
            break;
        }
        if let Ok(Ok(f)) = tokio::time::timeout(Duration::from_millis(1), rx.recv()).await {
            if f[0] == RST {
                cut = Some(f);
                break;
            }
        }
    }
    let cut = match cut {
        Some(f) => f,
        None => next_of(&mut rx, RST, 3000)
            .await
            .expect("the stream is reset"),
    };
    assert_eq!(u32::from_be_bytes([cut[1], cut[2], cut[3], cut[4]]), 1);
    assert!(s.is_alive(), "only the stream goes, not the link");
    // PING is still answered
    tx.send(&frame(PING, 0, &42u64.to_be_bytes()))
        .await
        .unwrap();
    assert!(next_of(&mut rx, PONG, 3000).await.is_some());
    // the stream table has a ceiling
    s.slots.lock().unwrap().clear();
    for id in 0..MAX_SLOTS as u32 {
        assert!(s.add_slot(10_000 + id).is_some());
    }
    assert!(s.add_slot(99).is_none());
    hold.abort();
}

/// 3.85: a UDP packet that cannot be framed (a target over 255 bytes, a frame over one record) is dropped and
/// the link goes on
#[tokio::test]
async fn an_unframable_udp_packet_is_dropped_not_the_link() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (ra, rb) = (
        crate::tunnel::link::Raw::Stream(Box::new(a)),
        crate::tunnel::link::Raw::Stream(Box::new(b)),
    );
    let (x, y) = tokio::join!(
        crate::tunnel::link::handshake(ra, "tok", true, false),
        crate::tunnel::link::handshake(rb, "tok", false, false)
    );
    let (etx, erx, _) = x.unwrap();
    let (_xtx, mut xrx, _) = y.unwrap();
    let entry = Session::start_with(etx, erx, true, Arc::new(Shared::default()), None, Some(0));
    let long = "a".repeat(300);
    assert!(!entry.try_send_udp(1, &long, b"x"));
    let big = vec![0u8; crate::tunnel::link::MAX_RECORD];
    assert!(!entry.try_send_udp(2, "127.0.0.1:53", &big));
    assert!(entry.try_send_udp(3, "127.0.0.1:53", b"fits"));
    let f = next_of(&mut xrx, UDP, 2000)
        .await
        .expect("the packet that fits arrives");
    assert_eq!(
        u32::from_be_bytes([f[1], f[2], f[3], f[4]]),
        3,
        "the ones that do not fit never went"
    );
    assert!(entry.is_alive());
}

/// the monotonic clock never goes back and starts far from 0
#[test]
fn mux_time_is_monotonic() {
    let a = now_ms();
    let b = now_ms();
    assert!(b >= a && a >= 1 << 32);
    assert!(wall_ms() > 1_600_000_000_000);
}

/// An exit with nothing to forward (a smart test) dials nothing the entry names, loopback least of all
#[test]
fn an_exit_dials_only_what_it_forwards() {
    let s = Shared::default();
    assert!(!s.may_dial("127.0.0.1:8080") && !s.may_dial("10.0.0.1:22"));
    s.allowed.lock().unwrap().insert("127.0.0.1:51820".into());
    assert!(s.may_dial("127.0.0.1:51820") && !s.may_dial("127.0.0.1:8080"));
}

/// 4.3: what is urgent leaves ahead of the megabytes a download has queued: a PING was answered seconds later on a
/// slow link, or not at all when the queue was full
#[tokio::test]
async fn a_ping_and_a_packet_do_not_wait_behind_a_download() {
    // targets that send without end
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = l.local_addr().unwrap().to_string();
    let source = tokio::spawn(async move {
        let mut all = tokio::task::JoinSet::new();
        while let Ok((mut c, _)) = l.accept().await {
            all.spawn(async move {
                let block = [1u8; 65536];
                while c.write_all(&block).await.is_ok() {}
            });
        }
    });
    let shared = Arc::new(Shared::default());
    shared.allowed.lock().unwrap().insert(target.clone());
    // a line that holds 64 KB, and an entry that reads nothing yet
    let line = 1 << 16;
    let (s, mut tx, mut rx) = exit_over(shared, line, None).await;
    for id in 1..=8 {
        tx.send(&frame(OPEN, id, target.as_bytes())).await.unwrap();
    }
    let full = async {
        while s.out.data.capacity() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), full)
        .await
        .expect("the downloads fill the queue");
    tx_ping(&mut tx).await;
    let echo = udp_frame(9, crate::tunnel::probe::ECHO, b"shot").unwrap();
    tx.send(&echo).await.unwrap();
    while s.out.control.capacity() == s.out.control.max_capacity()
        || s.out.udp.capacity() == s.out.udp.max_capacity()
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // only what was on the line and in the writer's hands is ahead of them
    let mut ahead = 0;
    let mut seen = vec![];
    while seen.len() < 2 {
        let f = rx.recv().await.unwrap();
        match f[0] {
            DATA => ahead += f.len(),
            t @ (PONG | UDP) => seen.push(t),
            _ => {}
        }
    }
    assert_eq!(seen, [PONG, UDP]);
    assert!(ahead <= line + 2 * (CHUNK + 64), "{ahead} bytes ahead");
    source.abort();
}

/// 4.3: a short stall of the line is no reason to end a link and every stream on it (5 s were); a frame that does
/// not move for 15 s is
#[tokio::test]
async fn only_a_long_stall_ends_a_link() {
    let (s, _tx, _rx) = exit_over(Arc::new(Shared::default()), 2048, None).await;
    assert!(
        !s.stuck_at(now_ms() + 10 * STALL_MS),
        "an idle writer is not stuck"
    );
    // a frame bigger than what the line holds, and nobody reads
    assert!(s.send(&s.out.data, frame(DATA, 1, &[0; CHUNK])).await);
    while s.writing.load(Ordering::Relaxed) == 0 {
        tokio::task::yield_now().await;
    }
    let now = now_ms();
    assert!(!s.stuck_at(now + 6_000) && !s.stuck_at(now + QUIET_MS));
    assert!(s.stuck_at(now + STALL_MS + 1_000));
    // a link that is given up ends, also in the middle of that write
    s.give_up();
    tokio::time::timeout(Duration::from_secs(2), s.closed())
        .await
        .expect("closed");
}

/// 4.3: an end that gives a link up because it hears nothing says so, in case the other one still hears it
#[tokio::test]
async fn a_link_given_up_is_said_goodbye() {
    let (s, _tx, mut rx) = exit_and_raw(&[]).await;
    assert!(next_of(&mut rx, HELLO, 2000).await.is_some());
    s.give_up();
    assert!(next_of(&mut rx, BYE, 2000).await.is_some());
}

/// 4.3: a link that comes back as the dialer's number n ends the one before it at once: that one took traffic to
/// nowhere for 10 s and counted as a link for 20 s
#[tokio::test]
async fn a_link_that_comes_back_ends_its_zombie() {
    let shared = Arc::new(Shared::default());
    let hello =
        |run: &'static [u8; 8], n: u32| [frame(HELLO, 0, run), frame(SLOT, 0, &n.to_be_bytes())];
    let mut links = vec![];
    // links 0 and 1 of this run, one of an older end that says no number, and a number out of range
    for first in [
        hello(b"this-run", 0).to_vec(),
        hello(b"this-run", 1).to_vec(),
        vec![frame(HELLO, 0, b"this-run")],
        hello(b"this-run", u32::MAX).to_vec(),
    ] {
        let (s, mut tx, mut rx) = exit_with(shared.clone()).await;
        for f in first {
            tx.send(&f).await.unwrap();
        }
        tx_ping(&mut tx).await;
        assert!(next_of(&mut rx, PONG, 2000).await.is_some());
        links.push((s, tx, rx));
    }
    assert!(links.iter().all(|(s, ..)| s.is_alive()));
    assert_eq!(links[1].0.number(), 1);
    // number 1 comes back; its old link never said a word
    let (again, mut tx, mut rx) = exit_with(shared.clone()).await;
    for f in hello(b"this-run", 1) {
        tx.send(&f).await.unwrap();
    }
    tx_ping(&mut tx).await;
    assert!(next_of(&mut rx, PONG, 2000).await.is_some());
    let alive: Vec<bool> = links.iter().map(|(s, ..)| s.is_alive()).collect();
    assert_eq!(alive, [true, false, true, true]);
    assert!(again.is_alive() && again.number() == 1);
    // a frame that was late: the older of two is the one that goes, whoever speaks last
    let (old, mut otx, mut orx) = exit_with(shared.clone()).await;
    let (new, mut ntx, mut nrx) = exit_with(shared.clone()).await;
    for (tx, rx) in [(&mut ntx, &mut nrx), (&mut otx, &mut orx)] {
        for f in hello(b"this-run", 5) {
            tx.send(&f).await.unwrap();
        }
        // (the old one closes instead of answering)
        if tx.send(&frame(PING, 0, &[0; 8])).await.is_ok() {
            next_of(rx, PONG, 2000).await;
        }
    }
    assert!(new.is_alive() && !old.is_alive());
}

/// What the target of a UDP flow sees and says
async fn target() -> (UdpSocket, String) {
    let t = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = t.local_addr().unwrap().to_string();
    (t, a)
}

async fn heard(t: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut b = [0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), t.recv_from(&mut b))
        .await
        .expect("a packet")
        .unwrap();
    (b[..n].to_vec(), from)
}

/// 4.3: a UDP flow that moves to another link keeps its socket on the exit: the target sees the same port, and its
/// answers find the way back over the link that is there
#[tokio::test]
async fn a_flow_keeps_its_port_when_its_link_changes() {
    let (t, addr) = target().await;
    let shared = Arc::new(Shared::default());
    shared.allowed.lock().unwrap().insert(addr.clone());
    let (a, mut atx, mut arx) = exit_with(shared.clone()).await;
    let (b, mut btx, mut brx) = exit_with(shared.clone()).await;
    for tx in [&mut atx, &mut btx] {
        tx.send(&frame(HELLO, 0, b"this-run")).await.unwrap();
    }
    let packet = |data: &[u8]| udp_frame(7, &addr, data).unwrap();
    atx.send(&packet(b"one")).await.unwrap();
    let (data, port) = heard(&t).await;
    assert_eq!(data, b"one");
    t.send_to(b"re one", port).await.unwrap();
    assert_eq!(&next_of(&mut arx, UDP, 2000).await.unwrap()[6..], b"re one");
    // the entry moves the flow: same port, and the answer comes on the new link
    btx.send(&packet(b"two")).await.unwrap();
    assert_eq!(heard(&t).await, (b"two".to_vec(), port));
    t.send_to(b"re two", port).await.unwrap();
    assert_eq!(&next_of(&mut brx, UDP, 2000).await.unwrap()[6..], b"re two");
    // that link dies while the target is sending: the rest goes over the other one, without a word of the entry
    btx.send(&frame(BYE, 0, &[])).await.unwrap();
    b.closed().await;
    t.send_to(b"more", port).await.unwrap();
    assert_eq!(&next_of(&mut arx, UDP, 2000).await.unwrap()[6..], b"more");
    // every link is gone for a moment: the flow is still there when one comes back
    a.kill();
    let (_c, mut ctx, _crx) = exit_with(shared.clone()).await;
    ctx.send(&frame(HELLO, 0, b"this-run")).await.unwrap();
    ctx.send(&packet(b"back")).await.unwrap();
    assert_eq!(heard(&t).await, (b"back".to_vec(), port));
    // the entry started again: its flow 7 is somebody else's, and gets a port of its own
    let (_d, mut dtx, _drx) = exit_with(shared.clone()).await;
    dtx.send(&frame(HELLO, 0, b"next-run")).await.unwrap();
    dtx.send(&packet(b"new")).await.unwrap();
    let (data, other) = heard(&t).await;
    assert!(data == b"new" && other != port);
    assert_eq!(shared.udp_out.len(), 1, "the earlier run's flow is closed");
    shared.end();
    assert_eq!(shared.udp_out.len(), 0);
}

/// An entry from before 4.1 does not say which run it is: its flow numbers only hold on their own link, and the
/// flows end with it
#[tokio::test]
async fn the_flows_of_a_nameless_end_stay_with_their_link() {
    let (t, addr) = target().await;
    let shared = Arc::new(Shared::default());
    shared.allowed.lock().unwrap().insert(addr.clone());
    let (a, mut atx, _arx) = exit_with(shared.clone()).await;
    let (_b, mut btx, _brx) = exit_with(shared.clone()).await;
    let packet = udp_frame(7, &addr, b"x").unwrap();
    atx.send(&packet).await.unwrap();
    let (_, first) = heard(&t).await;
    btx.send(&packet).await.unwrap();
    assert_ne!(heard(&t).await.1, first);
    assert_eq!(shared.udp_out.len(), 2);
    a.kill();
    assert_eq!(shared.udp_out.len(), 1);
}

/// 4.3: big UDP packets take the datagram lane in pieces when the other end says it knows them, and the stream when
/// it is from before 4.3 and says nothing
#[tokio::test]
async fn an_older_end_gets_its_big_packets_on_the_stream() {
    for (says, pieces) in [(&[][..], false), (&[dgram::VERSION][..], true)] {
        let (port, mut relay) = dgram::Port::pair(dgram::MAX_WIRE);
        let shared = Arc::new(Shared::default());
        let (s, mut tx, mut rx) = exit_over(shared, 1 << 20, Some(port)).await;
        let echo = |n| udp_frame(1, crate::tunnel::probe::ECHO, &vec![5; n]).unwrap();
        // not agreed yet: on the stream
        tx.send(&echo(100)).await.unwrap();
        assert!(next_of(&mut rx, UDP, 2000).await.is_some() && !s.lane_on());
        tx.send(&frame(DGOK, 0, says)).await.unwrap();
        let answer = next_of(&mut rx, DGOK, 2000).await.expect("an answer");
        assert_eq!(answer[5..], [dgram::VERSION], "this end says its version");
        assert!(s.lane_on());
        tx.send(&echo(100)).await.unwrap();
        tx.send(&echo(1452)).await.unwrap();
        assert!(relay.out.recv().await.is_some(), "a small one: on the lane");
        if pieces {
            assert!(relay.out.recv().await.is_some() && relay.out.recv().await.is_some());
        } else {
            let f = next_of(&mut rx, UDP, 2000).await.expect("on the stream");
            assert_eq!(f, echo(1452));
        }
        tx_ping(&mut tx).await;
        assert!(next_of(&mut rx, PONG, 2000).await.is_some());
        assert!(relay.out.try_recv().is_err(), "each way only once");
    }
}
