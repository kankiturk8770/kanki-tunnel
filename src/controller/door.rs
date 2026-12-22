//! The controller's door: how many connections may be open (in all and from one address), how long one may
//! say nothing, and what is said in the log about strangers. The port is open to the internet, so scanners
//! come all day: they must neither take the agents' places nor fill the log.
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// most connections open at once
const MAX_CONNS: usize = 1024;
/// ... and from one address (an agent keeps one or two, the panel a few)
const MAX_PER_IP: usize = 32;
/// a connection that sends nothing for this long after its TLS handshake is closed
const FIRST_WORD: Duration = Duration::from_secs(15);
/// ... and later, between two requests (agents sync every few seconds)
const QUIET: Duration = Duration::from_secs(90);
/// strangers are said in the log at most this often, as one number
const SAY_EVERY: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Inner {
    open: usize,
    by_ip: HashMap<IpAddr, usize>,
    strangers: u64,
    said: Option<Instant>,
}

#[derive(Default)]
pub struct Door(Mutex<Inner>);

impl Door {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for a connection from `ip`, given back when it is dropped; None when there is none
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let mut d = self.inner();
        if d.open >= MAX_CONNS || d.by_ip.get(&ip).is_some_and(|n| *n >= MAX_PER_IP) {
            drop(d);
            self.stranger(ip, "too many connections");
            return None;
        }
        d.open += 1;
        *d.by_ip.entry(ip).or_default() += 1;
        drop(d);
        Some(Place {
            door: self.clone(),
            ip,
        })
    }

    /// Counts a connection that was none of ours; said once an hour with how many there were
    fn stranger(&self, ip: IpAddr, what: &str) {
        let mut d = self.inner();
        d.strangers += 1;
        if d.said.is_some_and(|t| t.elapsed() < SAY_EVERY) {
            return;
        }
        let n = std::mem::take(&mut d.strangers);
        d.said = Some(Instant::now());
        drop(d);
        let what: String = what.chars().take(120).collect();
        eprintln!(
            "controller: {} connection(s) that are not ours were closed (the last from {}: {}); said once an hour",
            n, ip, what
        );
    }
}

/// One open connection's place
pub struct Place {
    door: Arc<Door>,
    ip: IpAddr,
}

impl Place {
    pub fn stranger(&self, what: &str) {
        self.door.stranger(self.ip, what);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut d = self.door.inner();
        d.open = d.open.saturating_sub(1);
        if let Some(n) = d.by_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                d.by_ip.remove(&self.ip);
            }
        }
    }
}

/// A connection that ends when the other side says nothing for too long
pub struct Idle<S> {
    io: S,
    limit: Duration,
    end: Pin<Box<tokio::time::Sleep>>,
}

impl<S> Idle<S> {
    pub fn new(io: S) -> Idle<S> {
        Idle {
            io,
            limit: QUIET,
            end: Box::pin(tokio::time::sleep(FIRST_WORD)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Idle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        use std::future::Future;
        match Pin::new(&mut self.io).poll_read(cx, buf) {
            Poll::Ready(r) => {
                let next = tokio::time::Instant::now() + self.limit;
                self.end.as_mut().reset(next);
                Poll::Ready(r)
            }
            Poll::Pending => match self.end.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(std::io::ErrorKind::TimedOut.into())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Idle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// One address cannot take the places of the others, and a place comes back when its connection ends
    #[test]
    fn one_address_cannot_shut_the_others_out() {
        let d = Arc::new(Door::default());
        let bad: IpAddr = "192.0.2.1".parse().expect("ip");
        let good: IpAddr = "192.0.2.2".parse().expect("ip");
        let mut held: Vec<Place> = (0..MAX_PER_IP).filter_map(|_| d.enter(bad)).collect();
        assert_eq!(held.len(), MAX_PER_IP);
        assert!(d.enter(bad).is_none());
        assert!(d.enter(good).is_some());
        held.pop();
        assert!(d.enter(bad).is_some());
        held.clear();
        assert_eq!(d.inner().open, 0);
        assert!(d.inner().by_ip.is_empty());
    }

    /// A connection that never says a word is closed; one that spoke is kept longer between two requests
    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_ends() {
        let (a, _keep) = tokio::io::duplex(64);
        let t0 = tokio::time::Instant::now();
        let mut b = [0u8; 8];
        let e = Idle::new(a).read(&mut b).await.expect_err("silent");
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(t0.elapsed().as_secs(), FIRST_WORD.as_secs());
        let (a, mut other) = tokio::io::duplex(64);
        let mut s = Idle::new(a);
        other.write_all(b"hi").await.expect("write");
        assert_eq!(s.read(&mut b).await.expect("read"), 2);
        let t0 = tokio::time::Instant::now();
        assert!(s.read(&mut b).await.is_err());
        assert_eq!(t0.elapsed().as_secs(), QUIET.as_secs());
    }
}
