//! Forward error correction for the `game` transport: Reed-Solomon over groups of consecutive
//! KCP packets, so the receiver rebuilds a lost packet from the parity shards instead of waiting
//! a round trip for KCP to resend it. (Ported from the Kariz project, `transport/kcp/fec.rs`.)
//!
//! A group has up to `data` packets. Each goes out at once as a *data shard*
//! (`len (2, LE) | packet`); when the group is full, `parity` parity shards follow, computed over
//! the data shards padded to the longest (even) length. A group that is not full after
//! `max_delay` is closed early with the packets it has and a proportional number of parity shards
//! (at least one), so FEC never holds recovery back by more than that. A receiver that has any
//! `k` of a group's `k + m` shards rebuilds the missing data.
//!
//! Several encoders may feed one decoder (`game` codes the game apart from the stream): they take their
//! group numbers from one counter, when a group opens, so the numbers a decoder sees stay close together.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::time::Instant;

/// Groups a receiver keeps while waiting for their missing shards: the repairs of a lone game packet come up to
/// 30 ms after it, and a busy stream next to it opens many groups meanwhile.
const KEEP_GROUPS: usize = 128;

/// Most repairs of a packet that is alone in its group
const LONE_PARITY: usize = 2;

/// A shard to send, as the encoder hands it out.
#[derive(Debug, PartialEq, Eq)]
pub enum Shard<'a> {
    Data {
        group: u32,
        index: u8,
        /// `len (2) | packet`.
        shard: &'a [u8],
    },
    Parity {
        group: u32,
        index: u8,
        /// Data shards in the group.
        data_count: u8,
        /// Parity shards in the group.
        parity_count: u8,
        shard: &'a [u8],
    },
}

/// Sending side.
pub struct FecEncoder {
    data: usize,
    parity: usize,
    max_delay: Duration,
    /// The open group's number (from the caller's counter).
    group: u32,
    /// The open group's data shards (`len (2) | packet`, unpadded).
    shards: Vec<Vec<u8>>,
    opened: Option<Instant>,
    /// Game-FEC Pro: never more repair shards than data shards in a group (at most twice the bytes,
    /// whatever the line does), and `parity` may be 0 (a clean line: the data shards alone)
    cap: bool,
}

impl FecEncoder {
    /// `data` 1-64 and `parity` 1-32 (checked by the caller).
    pub fn new(data: usize, parity: usize, max_delay: Duration) -> Self {
        Self {
            data,
            parity,
            max_delay,
            group: 0,
            shards: Vec::with_capacity(data),
            opened: None,
            cap: false,
        }
    }

    /// Game-FEC Pro: a group of `data` (1-64) with `parity` (0-32) repairs, capped at one repair per data
    /// shard; it can be reshaped while running (`set_shape`)
    pub fn adaptive(data: usize, parity: usize, max_delay: Duration) -> Self {
        Self {
            cap: true,
            ..Self::new(data.clamp(1, 64), parity.min(32), max_delay)
        }
    }

    /// The next groups' shape (Game-FEC Pro). A group open now keeps its packets; it closes at once when it
    /// already holds the new size.
    pub fn set_shape(&mut self, data: usize, parity: usize, send: &mut impl FnMut(Shard<'_>)) {
        self.data = data.clamp(1, 64);
        self.parity = parity.min(32);
        if self.shards.len() >= self.data {
            self.close(send);
        }
    }

    /// (data, parity) of the next groups
    pub fn shape(&self) -> (usize, usize) {
        (self.data, self.parity)
    }

    /// Adds a packet to the open group: `send` gets its data shard at once, and the group's
    /// parity shards if this filled it. The packet that opens a group takes its number from `next`.
    pub fn push(
        &mut self,
        packet: &[u8],
        now: Instant,
        next: &mut u32,
        send: &mut impl FnMut(Shard<'_>),
    ) {
        if self.shards.is_empty() {
            self.group = *next;
            *next = next.wrapping_add(1);
        }
        let len = u16::try_from(packet.len()).unwrap_or(u16::MAX) as usize;
        let packet = &packet[..packet.len().min(len)];
        let mut shard = Vec::with_capacity(packet.len() + 2);
        shard.extend_from_slice(&(packet.len() as u16).to_le_bytes());
        shard.extend_from_slice(packet);
        send(Shard::Data {
            group: self.group,
            index: self.shards.len() as u8,
            shard: &shard,
        });
        self.shards.push(shard);
        self.opened.get_or_insert(now);
        if self.shards.len() == self.data {
            self.close(send);
        }
    }

    /// When the open group has to be closed, if one is open.
    pub fn deadline(&self) -> Option<Instant> {
        self.opened.map(|at| at + self.max_delay)
    }

    /// Closes the open group early if it is due.
    pub fn close_if_due(&mut self, now: Instant, send: &mut impl FnMut(Shard<'_>)) {
        if self.deadline().is_some_and(|at| at <= now) {
            self.close(send);
        }
    }

    fn close(&mut self, send: &mut impl FnMut(Shard<'_>)) {
        let k = self.shards.len();
        if k == 0 {
            return;
        }
        // A full group gets `parity`. One closed early gets as many in proportion, at least one and never more than
        // it has packets (a lone one: at most two): a game sends one packet every 15-30 ms, so nearly all of its
        // groups hold one, and with all three repairs of 8:3 for each it took four times its bandwidth on a clean
        // line. The repairs go apart in time (`game`), so an outage that took the packet does not take them.
        let mut m = if k >= self.data {
            self.parity
        } else {
            (self.parity * k)
                .div_ceil(self.data)
                .clamp(1, k.max(LONE_PARITY))
        };
        if self.cap {
            // the circuit breaker: never more than twice the bytes; a clean line sends no repairs
            m = if self.parity == 0 { 0 } else { m.min(k) };
        }
        if m == 0 {
            self.shards.clear();
            self.opened = None;
            return;
        }
        let size = self
            .shards
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(0)
            .next_multiple_of(2);
        for shard in &mut self.shards {
            shard.resize(size, 0);
        }
        if let Ok(parity) = reed_solomon_simd::encode(k, m, &self.shards) {
            for (index, shard) in parity.iter().enumerate() {
                send(Shard::Parity {
                    group: self.group,
                    index: index as u8,
                    data_count: k as u8,
                    parity_count: m as u8,
                    shard,
                });
            }
        }
        self.shards.clear();
        self.opened = None;
    }
}

#[derive(Default)]
struct Group {
    data: HashMap<u8, Vec<u8>>,
    parity: HashMap<u8, Vec<u8>>,
    /// `(data, parity)` shard counts, known once a parity shard came.
    counts: Option<(usize, usize)>,
    /// Every data shard is there, or was rebuilt.
    done: bool,
}

/// Receiving side.
#[derive(Default)]
pub struct FecDecoder {
    groups: HashMap<u32, Group>,
    /// the kept groups, oldest first (group numbers wrap around after 2^32: order is by arrival, and
    /// "older" is decided with wrapping arithmetic, so recovery keeps working after the wrap)
    order: VecDeque<u32>,
}

impl FecDecoder {
    /// Records a data shard (its packet is handed on by the caller) and returns the packets it
    /// let us rebuild.
    pub fn data(&mut self, group: u32, index: u8, shard: &[u8]) -> Vec<Vec<u8>> {
        let Some(g) = self.group(group) else {
            return Vec::new();
        };
        if g.done {
            return Vec::new();
        }
        g.data.insert(index, shard.to_vec());
        self.try_rebuild(group)
    }

    /// Records a parity shard and returns the packets it let us rebuild.
    pub fn parity(
        &mut self,
        group: u32,
        index: u8,
        data_count: u8,
        parity_count: u8,
        shard: &[u8],
    ) -> Vec<Vec<u8>> {
        let (k, m) = (data_count as usize, parity_count as usize);
        if k == 0
            || m == 0
            || index as usize >= m
            || shard.is_empty()
            || !shard.len().is_multiple_of(2)
        {
            return Vec::new();
        }
        let Some(g) = self.group(group) else {
            return Vec::new();
        };
        // 3.85: every parity shard of a group has the same length (they were made over equally padded data);
        // one of another length is not of this group, and the decoder refused the whole group for it
        if g.done
            || g.counts.is_some_and(|c| c != (k, m))
            || g.parity
                .values()
                .next()
                .is_some_and(|p| p.len() != shard.len())
        {
            return Vec::new();
        }
        g.counts = Some((k, m));
        g.parity.insert(index, shard.to_vec());
        self.try_rebuild(group)
    }

    /// The group's state, unless it is too old to keep.
    fn group(&mut self, id: u32) -> Option<&mut Group> {
        if !self.groups.contains_key(&id) {
            if self.groups.len() >= KEEP_GROUPS {
                let oldest = self.order.front().copied()?;
                // a late shard of a group older than every kept one (wrapping: id is "behind" oldest)
                if (oldest.wrapping_sub(id) as i32) > 0 {
                    return None;
                }
                self.order.pop_front();
                self.groups.remove(&oldest);
            }
            self.groups.insert(id, Group::default());
            self.order.push_back(id);
        }
        self.groups.get_mut(&id)
    }

    fn try_rebuild(&mut self, id: u32) -> Vec<Vec<u8>> {
        let Some(g) = self.groups.get_mut(&id) else {
            return Vec::new();
        };
        let Some((k, m)) = g.counts else {
            return Vec::new();
        };
        let have = g.data.keys().filter(|&&i| (i as usize) < k).count();
        if have == k {
            g.done = true;
            g.parity.clear();
            g.data.clear();
            return Vec::new();
        }
        if have + g.parity.len() < k {
            return Vec::new();
        }
        let size = g.parity.values().next().map_or(0, Vec::len);
        let originals: Vec<(usize, Vec<u8>)> = g
            .data
            .iter()
            .filter(|(&i, s)| (i as usize) < k && s.len() <= size)
            .map(|(&i, s)| {
                let mut s = s.clone();
                s.resize(size, 0);
                (i as usize, s)
            })
            .collect();
        let recovery = g.parity.iter().map(|(&i, s)| (i as usize, s));
        // 3.85: only a group that was rebuilt is done; one that could not be (a damaged shard) waits for more
        let Ok(rebuilt) = reed_solomon_simd::decode(k, m, originals, recovery) else {
            return Vec::new();
        };
        g.done = true;
        g.data.clear();
        g.parity.clear();
        rebuilt
            .into_values()
            .filter_map(|shard| {
                let len = u16::from_le_bytes(shard.get(..2)?.try_into().ok()?) as usize;
                shard.get(2..2 + len).map(<[u8]>::to_vec)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    /// 3.85: a parity shard of another length than the group's is not taken (it made the rebuild fail and the
    /// group was given up); the right ones still rebuild the lost packets
    #[test]
    fn a_parity_shard_of_the_wrong_length_does_not_spoil_the_group() {
        use super::*;
        let mut enc = FecEncoder::new(2, 2, std::time::Duration::from_secs(1));
        let now = tokio::time::Instant::now();
        let mut parity: Vec<(u32, u8, u8, u8, Vec<u8>)> = vec![];
        for p in [&b"first packet"[..], &b"second"[..]] {
            enc.push(p, now, &mut 0, &mut |s| {
                if let Shard::Parity {
                    group,
                    index,
                    data_count,
                    parity_count,
                    shard,
                } = s
                {
                    parity.push((group, index, data_count, parity_count, shard.to_vec()));
                }
            });
        }
        assert_eq!(parity.len(), 2);
        let mut dec = FecDecoder::default();
        let (g, i, k, m, ref sh) = parity[0];
        assert!(dec.parity(g, i, k, m, sh).is_empty());
        // a forged second shard, two bytes longer
        let mut bad = parity[1].4.clone();
        bad.extend_from_slice(&[0, 0]);
        assert!(dec.parity(g, parity[1].1, k, m, &bad).is_empty());
        let mut back = dec.parity(g, parity[1].1, k, m, &parity[1].4);
        back.sort();
        assert_eq!(
            back,
            vec![b"first packet".to_vec(), b"second".to_vec()],
            "both data shards were lost and rebuilt"
        );
    }

    #[test]
    fn recovery_keeps_working_after_the_group_number_wraps() {
        let mut enc = FecEncoder::new(2, 1, std::time::Duration::from_secs(1));
        let mut next = u32::MAX - 40;
        let mut dec = FecDecoder::default();
        let now = tokio::time::Instant::now();
        let mut lost_and_back = 0;
        for i in 0..100u32 {
            let mut shards: Vec<(bool, u32, u8, u8, u8, Vec<u8>)> = vec![];
            for p in [format!("a{}", i), format!("b{}", i)] {
                enc.push(p.as_bytes(), now, &mut next, &mut |s| match s {
                    Shard::Data {
                        group,
                        index,
                        shard,
                    } => shards.push((true, group, index, 0, 0, shard.to_vec())),
                    Shard::Parity {
                        group,
                        index,
                        data_count,
                        parity_count,
                        shard,
                    } => shards.push((
                        false,
                        group,
                        index,
                        data_count,
                        parity_count,
                        shard.to_vec(),
                    )),
                });
            }
            // the first data shard of every group is lost: parity must bring it back
            for (data, g, idx, k, m, sh) in shards.into_iter().skip(1) {
                let out = if data {
                    dec.data(g, idx, &sh)
                } else {
                    dec.parity(g, idx, k, m, &sh)
                };
                if out.iter().any(|x| x == format!("a{}", i).as_bytes()) {
                    lost_and_back += 1;
                }
            }
        }
        assert_eq!(lost_and_back, 100);
    }

    use super::*;

    /// What an encoder sends, owned.
    #[derive(Debug, Clone)]
    enum Sent {
        Data(u32, u8, Vec<u8>),
        Parity(u32, u8, u8, u8, Vec<u8>),
    }

    fn collect(sent: &mut Vec<Sent>) -> impl FnMut(Shard<'_>) + '_ {
        move |s| {
            sent.push(match s {
                Shard::Data {
                    group,
                    index,
                    shard,
                } => Sent::Data(group, index, shard.to_vec()),
                Shard::Parity {
                    group,
                    index,
                    data_count,
                    parity_count,
                    shard,
                } => Sent::Parity(group, index, data_count, parity_count, shard.to_vec()),
            })
        }
    }

    fn packet(i: usize) -> Vec<u8> {
        (0..(24 + i * 37 % 1300))
            .map(|b| (b * 7 + i) as u8)
            .collect()
    }

    /// Feeds `sent` to a decoder, skipping the shards at `lost`, and returns every packet the
    /// receiver ends up with (received or rebuilt).
    fn receive(sent: &[Sent], lost: &[usize]) -> Vec<Vec<u8>> {
        let mut d = FecDecoder::default();
        let mut got = Vec::new();
        for (i, s) in sent.iter().enumerate() {
            if lost.contains(&i) {
                continue;
            }
            match s {
                Sent::Data(g, idx, shard) => {
                    got.push(shard[2..].to_vec());
                    got.extend(d.data(*g, *idx, shard));
                }
                Sent::Parity(g, idx, k, m, shard) => got.extend(d.parity(*g, *idx, *k, *m, shard)),
            }
        }
        got.sort();
        got
    }

    fn sorted(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        v.sort();
        v
    }

    #[test]
    fn a_full_group_sends_data_then_parity() {
        let now = Instant::now();
        let mut e = FecEncoder::new(4, 2, Duration::from_millis(20));
        let mut next = 0;
        let mut sent = Vec::new();
        for i in 0..4 {
            e.push(&packet(i), now, &mut next, &mut collect(&mut sent));
        }
        assert_eq!(sent.len(), 6);
        assert!(matches!(sent[3], Sent::Data(0, 3, _)));
        assert!(matches!(sent[4], Sent::Parity(0, 0, 4, 2, _)));
        assert!(matches!(sent[5], Sent::Parity(0, 1, 4, 2, _)));
        assert_eq!(
            e.deadline(),
            None,
            "the next group opens with its first packet"
        );
        e.push(&packet(9), now, &mut next, &mut collect(&mut sent));
        assert!(matches!(sent[6], Sent::Data(1, 0, _)));
    }

    /// Any `k` of the `k + m` shards rebuild the group, whichever are lost.
    #[test]
    fn any_data_count_of_the_shards_rebuild_the_group() {
        let (k, m) = (5, 3);
        let now = Instant::now();
        let mut e = FecEncoder::new(k, m, Duration::from_millis(20));
        let mut next = 0;
        let mut sent = Vec::new();
        let packets: Vec<_> = (0..k).map(packet).collect();
        for p in &packets {
            e.push(p, now, &mut next, &mut collect(&mut sent));
        }
        assert_eq!(sent.len(), k + m);
        let n = k + m;
        for mask in 0u32..(1 << n) {
            let lost: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
            let got = receive(&sent, &lost);
            if lost.len() <= m {
                assert_eq!(got, sorted(packets.clone()), "lost {lost:?}");
            } else {
                assert!(got.len() < k, "lost {lost:?}: cannot have everything");
            }
        }
    }

    /// A group not full after the delay is closed with what it has, and its parity still
    /// rebuilds it.
    #[test]
    fn a_slow_group_is_closed_after_the_delay() {
        let delay = Duration::from_millis(20);
        let start = Instant::now();
        let mut e = FecEncoder::new(10, 3, delay);
        let mut next = 0;
        let mut sent = Vec::new();
        e.push(&packet(1), start, &mut next, &mut collect(&mut sent));
        e.push(
            &packet(2),
            start + Duration::from_millis(5),
            &mut next,
            &mut collect(&mut sent),
        );
        assert_eq!(
            e.deadline(),
            Some(start + delay),
            "counted from the first packet"
        );
        e.close_if_due(start + Duration::from_millis(19), &mut collect(&mut sent));
        assert_eq!(sent.len(), 2, "not due yet");
        e.close_if_due(start + delay, &mut collect(&mut sent));
        // 2 of 10 data shards: one of the three parity shards, the group's share
        assert_eq!(sent.len(), 3);
        assert!(matches!(sent[2], Sent::Parity(0, 0, 2, 1, _)));
        assert_eq!(e.deadline(), None);
        for lost in [vec![0], vec![1], vec![2]] {
            assert_eq!(receive(&sent, &lost), sorted(vec![packet(1), packet(2)]));
        }
    }

    #[test]
    fn parity_before_data_and_duplicates() {
        let (k, m) = (4, 2);
        let now = Instant::now();
        let mut e = FecEncoder::new(k, m, Duration::from_millis(20));
        let mut next = 0;
        let mut sent = Vec::new();
        let packets: Vec<_> = (0..k).map(packet).collect();
        for p in &packets {
            e.push(p, now, &mut next, &mut collect(&mut sent));
        }
        // data shard 1 is lost; parity arrives first; duplicates are harmless
        let mut d = FecDecoder::default();
        let mut got = Vec::new();
        for s in sent.iter().skip(2).chain(sent.iter().skip(2)) {
            match s {
                Sent::Data(g, idx, shard) => got.extend(d.data(*g, *idx, shard)),
                Sent::Parity(g, idx, kk, mm, shard) => {
                    got.extend(d.parity(*g, *idx, *kk, *mm, shard))
                }
            }
        }
        assert!(
            got.iter().any(|p| *p == packets[1]),
            "shard 1 rebuilt from parity"
        );
    }

    #[test]
    fn old_groups_are_forgotten() {
        let mut d = FecDecoder::default();
        for g in 0..(KEEP_GROUPS as u32 + 8) {
            d.data(g, 0, &[1, 0, 42]);
        }
        // group 0 is gone: answering for it does nothing and does not panic
        assert!(d.data(0, 1, &[1, 0, 43]).is_empty());
    }
    /// 4.3: a packet alone in its group costs one repair with the usual 8:3 (it was three: four times the bytes on a
    /// clean line), never more than two whatever is asked for; a full group still gets all of them
    #[test]
    fn a_lone_packet_gets_few_repairs() {
        let delay = Duration::from_millis(4);
        let now = Instant::now();
        let repairs = |data: usize, parity: usize, packets: usize| {
            let mut e = FecEncoder::new(data, parity, delay);
            let mut sent = Vec::new();
            for i in 0..packets {
                e.push(&packet(i), now, &mut 0, &mut collect(&mut sent));
            }
            e.close_if_due(now + delay, &mut collect(&mut sent));
            let (d, p): (Vec<_>, Vec<_>) = sent.iter().partition(|s| matches!(s, Sent::Data(..)));
            assert_eq!(d.len(), packets);
            p.len()
        };
        assert_eq!(repairs(8, 3, 1), 1);
        assert_eq!(repairs(8, 3, 2), 1);
        assert_eq!(repairs(8, 3, 4), 2);
        assert_eq!(repairs(8, 3, 8), 3);
        assert_eq!(repairs(2, 8, 1), 2);
        assert_eq!(repairs(2, 8, 2), 8);
        assert_eq!(repairs(20, 1, 1), 1);
    }

    /// 4.3: two encoders on one counter (the game next to the stream) feed one decoder: every lost packet comes back,
    /// also when the groups of the one open while a group of the other is still open
    #[test]
    fn two_encoders_share_one_decoder() {
        let delay = Duration::from_millis(4);
        let now = Instant::now();
        let mut next = u32::MAX - 3;
        let (mut game, mut stream) = (FecEncoder::new(8, 3, delay), FecEncoder::new(8, 3, delay));
        let mut sent = Vec::new();
        for round in 0..20 {
            game.push(&packet(round), now, &mut next, &mut collect(&mut sent));
            for i in 0..20 {
                stream.push(&packet(100 + i), now, &mut next, &mut collect(&mut sent));
            }
            game.close_if_due(now + delay, &mut collect(&mut sent));
        }
        let mut d = FecDecoder::default();
        let mut back = Vec::new();
        for s in &sent {
            match s {
                // the only packet of every game group is lost
                Sent::Data(_, _, shard) if (0..20).any(|r| shard[2..] == packet(r)) => {}
                Sent::Data(g, idx, shard) => assert!(d.data(*g, *idx, shard).is_empty()),
                Sent::Parity(g, idx, k, m, shard) => back.extend(d.parity(*g, *idx, *k, *m, shard)),
            }
        }
        assert_eq!(back, (0..20).map(packet).collect::<Vec<_>>());
    }
}
