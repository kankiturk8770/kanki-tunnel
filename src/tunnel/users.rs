//! The entry's user ports: every TCP connection and UDP flow that comes in on one goes through a link of the tunnel
//! to its port on the exit's side.

use super::engine::{host_port, State};
use super::exit_udp::oldest_eighth;
use super::mux::now_ms;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};

/// Most user TCP connections one port carries at the same time (3.85: a flood of connections waited for a link
/// with no limit, each a task and a socket)
const MAX_USER_TCP: usize = 4096;

pub async fn tcp(bind: String, port: u16, target: String, state: Arc<State>) {
    let addr = host_port(&bind, port);
    let busy = format!("TCP port {} is busy", port);
    let l = loop {
        match crate::sys::bind_port(|| TcpListener::bind(&addr)).await {
            Ok(l) => {
                state.clear_err(&busy);
                break l;
            }
            Err(e) => {
                state.set_err(format!("{}: {}", busy, e));
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    };
    let target = Arc::new(target);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_USER_TCP));
    loop {
        // a free place first: past the limit, new connections wait in the kernel's backlog
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let Ok((user, _)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if let Err(e) = user.set_nodelay(true) {
            // the connection is already gone
            state.set_err(format!("TCP port {}: {}", port, e));
            continue;
        }
        let (state, target) = (state.clone(), target.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let key = state.rr.fetch_add(1, Ordering::Relaxed);
            state.last_tcp.store(now_ms(), Ordering::Relaxed);
            if let Some(s) = state.wait_pick(key).await {
                s.open_tcp(user, &target).await;
            }
        });
    }
}

/// Most UDP flows one user-facing port keeps at the same time; a flood past this evicts the
/// idlest flows instead of growing without bounds (see below)
const MAX_UDP_FLOWS: usize = 8192;
/// a flow is forgotten after this long without a packet from its user (ms)
const UDP_IDLE: u64 = 180_000;

/// How long to wait after the `n`th failed receive in a row. An error that only says "that packet is lost" is over
/// once it was read, so the next packet is taken at once (it cost every user of the port up to half a second); what
/// keeps failing is asked for less often, never in a busy loop.
fn pause(n: u32, passing: bool) -> Option<Duration> {
    let n = if passing { n.checked_sub(100)? } else { n };
    Some(Duration::from_millis(5 << n.min(5)))
}

/// Users' flows are numbered from 1 up to here, then from 1 again: 0 is no flow, and the numbers above belong to the
/// tunnel's own checks (`engine::QUALITY_FLOW`, `probe`), whose packets a user's flow would take
pub(super) const USER_FLOWS: u32 = 0x7FFF_0000;

/// The next number of a user's flow
fn next_flow(next: &AtomicU32) -> u32 {
    let after = |n: u32| if n < USER_FLOWS - 1 { n + 1 } else { 1 };
    next.update(Ordering::Relaxed, Ordering::Relaxed, after)
}

/// Every UDP flow of one user port: the user's address -> (the flow's number, its last packet (ms))
struct Flows {
    state: Arc<State>,
    sock: Arc<UdpSocket>,
    by_user: HashMap<SocketAddr, (u32, u64)>,
}

impl Flows {
    /// The number of the flow of `from`; a new one is entered in the table the replies are looked up in
    fn number(&mut self, from: SocketAddr, now: u64) -> u32 {
        if let Some(f) = self.by_user.get_mut(&from) {
            f.1 = now;
            return f.0;
        }
        // a UDP flood from many forged sources would otherwise open a flow (and on the
        // exit, a socket) per source until fds and memory run out: cap the table and
        // evict the idlest eighth when it is full (in a batch, so a flood does not cost
        // a scan of the whole table per packet)
        if self.by_user.len() >= MAX_UDP_FLOWS {
            let old = oldest_eighth(self.by_user.iter().map(|(a, f)| (*a, f.1)));
            self.forget(old);
        }
        let mut back = self
            .state
            .shared
            .udp_back
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // (after the last number, one a long flow still has is passed over)
        let id = loop {
            let id = next_flow(&self.state.next_udp);
            if !back.contains_key(&id) {
                break id;
            }
        };
        back.insert(id, (self.sock.clone(), from));
        self.by_user.insert(from, (id, now));
        id
    }

    fn forget_idle(&mut self, now: u64) {
        let old = self
            .by_user
            .iter()
            .filter(|(_, f)| now.saturating_sub(f.1) > UDP_IDLE)
            .map(|(a, _)| *a)
            .collect();
        self.forget(old);
    }

    fn forget(&mut self, users: Vec<SocketAddr>) {
        let mut back = self
            .state
            .shared
            .udp_back
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for a in users {
            if let Some((id, _)) = self.by_user.remove(&a) {
                back.remove(&id);
            }
        }
    }
}

pub async fn udp(bind: String, port: u16, target: String, state: Arc<State>) {
    let addr = host_port(&bind, port);
    let busy = format!("UDP port {} is busy", port);
    let sock = loop {
        match crate::sys::bind_port(|| UdpSocket::bind(&addr)).await {
            Ok(s) => {
                state.clear_err(&busy);
                crate::sys::deep_buffers(&s);
                break Arc::new(s);
            }
            Err(e) => {
                state.set_err(format!("{}: {}", busy, e));
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    };
    serve_udp(sock, &target, state).await
}

/// Reads every user's packets from one socket. Nothing in here waits for a link: a packet for one that is behind is
/// lost, and everybody else's goes on (4.3: one congested link stopped the whole port for seconds)
async fn serve_udp(sock: Arc<UdpSocket>, target: &str, state: Arc<State>) {
    let mut flows = Flows {
        state: state.clone(),
        sock: sock.clone(),
        by_user: HashMap::new(),
    };
    let mut buf = vec![0u8; 65536];
    // 3.85: idle flows go once a minute even when nothing comes in (before, only the next packet cleaned up)
    let mut clean = tokio::time::interval(Duration::from_secs(60));
    clean.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut errors = 0u32;
    loop {
        let got = tokio::select! {
            r = sock.recv_from(&mut buf) => r,
            _ = clean.tick() => {
                flows.forget_idle(now_ms());
                continue;
            }
        };
        let (n, from) = match got {
            Ok(x) => x,
            Err(e) => {
                let passing = super::dgram::transient(&e);
                if errors == 0 && !passing {
                    state.set_err(format!("a user's UDP port: {}", e));
                }
                if let Some(d) = pause(errors, passing) {
                    tokio::time::sleep(d).await;
                }
                errors = errors.saturating_add(1);
                continue;
            }
        };
        errors = 0;
        let now = now_ms();
        let id = flows.number(from, now);
        state.last_udp.store(now, Ordering::Relaxed);
        // one flow stays on one link, so its packets keep their order
        if let Some(s) = state.pick_lane(id as usize, true) {
            s.try_send_udp(id, target, &buf[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::link::{handshake, Raw, Rx, Tx};
    use super::super::links;
    use super::super::mux::{Session, Shared};
    use super::*;

    /// A link of the entry `state` over a line that holds `line` bytes, and the exit's bare end of it
    async fn link(state: &Arc<State>, slot: u32, line: usize) -> (Arc<Session>, Tx, Rx) {
        let (a, b) = tokio::io::duplex(line);
        let (x, y) = tokio::join!(
            handshake(Raw::Stream(Box::new(a)), "tok", true, false),
            handshake(Raw::Stream(Box::new(b)), "tok", false, false)
        );
        let (etx, erx, _) = x.expect("entry handshake");
        let (tx, rx, _) = y.expect("exit handshake");
        let s = Session::start_with(etx, erx, true, state.shared.clone(), None, Some(slot));
        state.add(s.clone());
        (s, tx, rx)
    }

    /// the next UDP packet that leaves on a link: its flow and its data
    async fn next_packet(rx: &mut Rx) -> (u32, Vec<u8>) {
        loop {
            let f = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("a packet in time")
                .expect("an open link");
            if f[0] == 6 {
                let id = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);
                return (id, f[6 + f[5] as usize..].to_vec());
            }
        }
    }

    /// 4.3: a link that takes nothing any more costs its own packets, not everybody's: the port goes on reading, and
    /// the users on the other link do not notice
    #[tokio::test]
    async fn a_stalled_link_does_not_stop_the_other_users() {
        let state = Arc::new(State::new(Arc::new(Shared::default())));
        // link 0 holds 4 KB and nobody reads it; link 1 is healthy
        let (stalled, _tx0, _rx0) = link(&state, 0, 4096).await;
        let (_ok, _tx1, mut rx1) = link(&state, 1, 1 << 20).await;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = sock.local_addr().unwrap();
        let serve = tokio::spawn({
            let (sock, state) = (sock.clone(), state.clone());
            async move { serve_udp(sock, "10.0.0.1:51820", state).await }
        });
        // the first flows until each link has one (flows are numbered from 1)
        let both = [0, 1].map(|number| links::Link {
            number,
            fresh: true,
        });
        let on = |flow: u32| links::choose(&both, flow as u64, true, false).unwrap();
        let mut users = vec![];
        for flow in 1..=16u32 {
            let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            u.connect(port).await.unwrap();
            u.send(format!("hello {flow}").as_bytes()).await.unwrap();
            while state.shared.udp_back.read().unwrap().len() < flow as usize {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            users.push((on(flow), u));
        }
        let of = |link: usize| &users.iter().find(|(l, _)| *l == link).expect("a flow").1;
        // a megabyte for the stalled one: far more than its queue holds
        for i in 0..700 {
            of(0).send(&[9; 1400]).await.unwrap();
            if i % 20 == 0 {
                // (so that the kernel's own queue of this small test socket does not overflow)
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        // everybody on the healthy link is served
        for i in 0..50u32 {
            of(1).send(&i.to_be_bytes()).await.unwrap();
        }
        let mut got = vec![];
        while got.last() != Some(&49u32.to_be_bytes().to_vec()) {
            let (id, data) = next_packet(&mut rx1).await;
            assert_eq!(on(id), 1, "only its own flows");
            if data.len() == 4 {
                got.push(data);
            }
        }
        assert_eq!(got.len(), 50, "and none of their packets is missing");
        assert!(stalled.is_alive(), "a short stall ends no link");
        // the replies find their users: a flow is entered once, when it begins
        assert_eq!(state.shared.udp_back.read().unwrap().len(), 16);
        serve.abort();
    }

    /// 4.3.5: after the last number the flows begin at 1 again: never 0, never one of the tunnel's own checks, and never
    /// one that a user still has
    #[tokio::test]
    async fn the_numbers_of_flows_come_round_without_the_reserved_ones() {
        let state = Arc::new(State::new(Arc::new(Shared::default())));
        let mut flows = Flows {
            state: state.clone(),
            sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            by_user: HashMap::new(),
        };
        let user = |n: u16| SocketAddr::from(([192, 0, 2, 1], n));
        assert_eq!([1, 2].map(|n| flows.number(user(n), 0)), [1, 2]);
        state.next_udp.store(USER_FLOWS - 2, Ordering::Relaxed);
        let got = [3, 4, 5, 6].map(|n| flows.number(user(n), 0));
        assert_eq!(got, [USER_FLOWS - 2, USER_FLOWS - 1, 3, 4]);
        assert_eq!(flows.number(user(1), 9), 1, "a running flow keeps its own");
    }

    /// A user port another program held for a while: the status says so until the tunnel has it, not longer
    #[tokio::test(start_paused = true)]
    async fn a_port_that_is_free_again_is_no_error_any_more() {
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        let state = Arc::new(State::new(Arc::new(Shared::default())));
        let serve = tokio::spawn(tcp("127.0.0.1".into(), port, "x:1".into(), state.clone()));
        let about = format!("TCP port {port} is busy");
        // (the time is not real: ten minutes pass at once)
        let until = |done: fn(&str, &str) -> bool| {
            let (state, about) = (state.clone(), about.clone());
            tokio::time::timeout(Duration::from_secs(600), async move {
                while !done(&state.err(), &about) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
        };
        until(|e, about| e.starts_with(about))
            .await
            .expect("it says so");
        drop(holder);
        until(|e, _| e.is_empty()).await.expect("no error any more");
        // another fault is not taken for this one
        state.set_err("the exit did not answer");
        state.clear_err(&about);
        assert_eq!(state.err(), "the exit did not answer");
        serve.abort();
    }

    /// An ICMP error of an earlier packet does not stop the port (each cost up to half a second); what fails again
    /// and again is not asked for in a busy loop
    #[test]
    fn a_passing_error_costs_no_time() {
        assert!((0..100).all(|n| pause(n, true).is_none()));
        assert!(pause(100, true).is_some());
        assert_eq!(pause(0, false), Some(Duration::from_millis(5)));
        assert_eq!(pause(u32::MAX, false), Some(Duration::from_millis(160)));
    }
}
