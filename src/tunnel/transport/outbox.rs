//! What waits to leave on a link, in three bounded queues by how urgent it is.
//!
//! One queue held everything (1024 frames of up to 16 KB): a PING, a window update or a game's packet waited
//! behind 16 MB of downloads, and a full queue threw the PONG away. Now the writer always takes
//!
//! 1. control frames (HELLO, SLOT, DGOK, BYE, PING, PONG, OPEN, WIN, RST), then
//! 2. UDP packets (few: one that would wait long is worth nothing), then
//! 3. the bytes of TCP streams, and the FIN that ends one: it says "no more bytes", so it goes behind them.

use tokio::sync::mpsc;

/// A stream has one window update in here for every frame it wrote out, so there is room for many streams
const CONTROL: usize = 1024;
const UDP: usize = 256;
/// 2 MB of full frames: enough to keep a fast link busy, a sixth of a second at 100 Mbit/s
const DATA: usize = 128;

type Frames = mpsc::Receiver<Vec<u8>>;

/// The senders' half
pub struct Queues {
    pub control: mpsc::Sender<Vec<u8>>,
    pub udp: mpsc::Sender<Vec<u8>>,
    pub data: mpsc::Sender<Vec<u8>>,
}

/// The writer's half
pub struct Outbox {
    control: Frames,
    udp: Frames,
    data: Frames,
    /// a stream's frame that was taken, but may have to let a control frame go first
    held: Option<Vec<u8>>,
}

pub fn outbox() -> (Queues, Outbox) {
    let (control, c) = mpsc::channel(CONTROL);
    let (udp, u) = mpsc::channel(UDP);
    let (data, d) = mpsc::channel(DATA);
    (
        Queues { control, udp, data },
        Outbox {
            control: c,
            udp: u,
            data: d,
            held: None,
        },
    )
}

impl Outbox {
    /// The next frame to write; None when the link's senders are gone. A frame is never lost when this is
    /// cancelled.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            // A stream's first bytes may be taken in the very moment its OPEN is being queued (`select!` had just
            // looked at the control queue and found it empty). So they are held, and the queues before them are
            // looked at once more: whoever queued these bytes had queued the OPEN by then.
            if let Ok(f) = self.control.try_recv() {
                return Some(f);
            }
            if let Ok(f) = self.udp.try_recv() {
                return Some(f);
            }
            if let Some(f) = self.held.take() {
                return Some(f);
            }
            tokio::select! {
                biased;
                Some(f) = self.control.recv() => return Some(f),
                Some(f) = self.udp.recv() => return Some(f),
                Some(f) = self.data.recv() => self.held = Some(f),
                else => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 4.3: what is urgent does not wait behind megabytes of a download, and the queues are short
    #[tokio::test]
    async fn urgent_frames_overtake_a_full_data_queue() {
        let (q, mut out) = outbox();
        let mut queued = 0;
        while q.data.try_send(vec![b'd'; 16 * 1024]).is_ok() {
            queued += 1;
        }
        assert_eq!(queued, DATA);
        // the writer is busy with the first one
        assert_eq!(out.next().await.unwrap()[0], b'd');
        for f in [b"u1", b"u2"] {
            q.udp.try_send(f.to_vec()).unwrap();
        }
        for f in [b"c1", b"c2"] {
            q.control.try_send(f.to_vec()).unwrap();
        }
        let mut order = vec![];
        for _ in 0..5 {
            order.push(out.next().await.unwrap()[..2].to_vec());
        }
        assert_eq!(order, [&b"c1"[..], b"c2", b"u1", b"u2", b"dd"]);
        drop(q);
        let mut rest = 0;
        while out.next().await.is_some() {
            rest += 1;
        }
        assert_eq!(rest, DATA - 2, "what was queued still goes");
    }

    /// The OPEN of a stream is always written before its bytes, whatever moment the writer looks
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_is_opened_before_its_bytes() {
        let (q, mut out) = outbox();
        let sender = tokio::spawn(async move {
            // (all three queues: they close when this task ends)
            let q = q;
            for i in 0..20_000u32 {
                q.control.send(i.to_be_bytes().to_vec()).await.unwrap();
                let mut d = vec![b'd'];
                d.extend_from_slice(&i.to_be_bytes());
                q.data.send(d).await.unwrap();
            }
        });
        let mut opened = 0;
        while let Some(f) = out.next().await {
            if f.len() == 4 {
                opened = u32::from_be_bytes(f.try_into().unwrap()) + 1;
            } else {
                let i = u32::from_be_bytes(f[1..].try_into().unwrap());
                assert!(i < opened, "the bytes of {i} came before its OPEN");
            }
        }
        sender.await.unwrap();
    }
}
