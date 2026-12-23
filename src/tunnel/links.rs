//! Which link of a tunnel carries what.
//!
//! With two or more links and both kinds of traffic going, UDP (games, WireGuard, AmneziaWG) gets the links with an
//! even number and TCP (Xray, downloads) the odd ones: a big TCP download then never sits in the same ordered link as
//! game packets, so a game packet never waits for a lost download packet to be sent again. Otherwise each kind uses
//! every link.
//!
//! 4.3: a UDP flow is tied to a link by the link's number (rendezvous hashing: every link gets a weight for the flow,
//! the heaviest one carries it). It was the flow's number modulo the count of links that work: one link that went
//! away or came back moved nearly every flow of the tunnel to another link. Now only the flows of that link move.

/// A link as the choice sees it: its number (`Session::number`) and whether it was heard from a moment ago
#[derive(Clone, Copy)]
pub struct Link {
    pub number: u32,
    pub fresh: bool,
}

/// Whether a link belongs to UDP when the two kinds are kept apart (the dialing side keeps them apart in `h2` too:
/// each half has TCP connections of its own)
pub fn for_udp(number: u32) -> bool {
    number.is_multiple_of(2)
}

/// How much link `number` is for the flow `key` (the finalizer of splitmix64: every bit counts)
fn weight(key: u64, number: u32) -> u64 {
    let mut x = key
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(u64::from(number) + 1)
        .wrapping_mul(0xD1B5_4A32_D192_ED03);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// The link (its place in `links`) for the UDP flow or TCP connection `key`; `split` = the two kinds are kept apart.
/// A link that is quiet, or the other kind's, is only used when there is no better one. TCP connections take turns:
/// each stays on its link anyway, and turns share a few of them out better than chance.
pub fn choose(links: &[Link], key: u64, udp: bool, split: bool) -> Option<usize> {
    let rank = |l: &Link| (l.fresh, !split || for_udp(l.number) == udp);
    let best = links.iter().map(rank).max()?;
    let mut good = links.iter().enumerate().filter(|(_, l)| rank(l) == best);
    if udp {
        good.max_by_key(|(_, l)| weight(key, l.number))
    } else {
        let n = good.clone().count() as u64;
        good.nth((key % n) as usize)
    }
    .map(|(i, _)| i)
}

/// The lowest number none of `taken` has (a link whose other end does not say its number)
pub fn free_number(taken: &[u32]) -> u32 {
    (0..).find(|n| !taken.contains(n)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(numbers: &[u32]) -> Vec<Link> {
        numbers
            .iter()
            .map(|&number| Link {
                number,
                fresh: true,
            })
            .collect()
    }

    fn number(l: &[Link], key: u64, udp: bool, split: bool) -> u32 {
        l[choose(l, key, udp, split).expect("a link")].number
    }

    /// With both kinds going, UDP and TCP never share a link while each has one; with one link, or only one kind of
    /// traffic, everything is used
    #[test]
    fn udp_and_tcp_get_their_own_links() {
        for n in 2..=16u32 {
            let l = links(&(0..n).collect::<Vec<_>>());
            for key in 0..500 {
                assert!(for_udp(number(&l, key, true, true)));
                assert!(!for_udp(number(&l, key, false, true)));
            }
            for (udp, split, want) in [
                (true, true, n.div_ceil(2)),
                (false, true, n / 2),
                (true, false, n),
                (false, false, n),
            ] {
                let used: std::collections::HashSet<u32> =
                    (0..500).map(|k| number(&l, k, udp, split)).collect();
                assert_eq!(used.len() as u32, want, "{n} {udp} {split}");
            }
        }
        let one = links(&[3]);
        assert!([true, false].iter().all(|u| number(&one, 9, *u, true) == 3));
        assert_eq!(choose(&[], 1, true, true), None);
    }

    /// 4.3: a link that goes away or comes back moves its own flows and nobody else's
    #[test]
    fn only_the_flows_of_a_changed_link_move() {
        let all = links(&[0, 1, 2, 3, 4, 5]);
        for split in [false, true] {
            for gone in 0..6u32 {
                // (in another order too: a link that is made again is the last in the list)
                let mut rest: Vec<Link> =
                    all.iter().copied().filter(|l| l.number != gone).collect();
                rest.reverse();
                let mut quiet = all.clone();
                quiet[gone as usize].fresh = false;
                let mut moved = 0;
                for flow in 1..=3000 {
                    let was = number(&all, flow, true, split);
                    let now = number(&rest, flow, true, split);
                    assert_eq!(now, number(&quiet, flow, true, split), "quiet = gone");
                    if was == gone {
                        assert_ne!(now, gone);
                        moved += 1;
                    } else {
                        assert_eq!(now, was, "flow {flow} was not on link {gone}");
                    }
                }
                // a fair share each: 3000 flows over 6 links, or over 3
                let share = match (split, for_udp(gone)) {
                    (false, _) => 400..600,
                    (true, true) => 850..1150,
                    (true, false) => 0..1,
                };
                assert!(share.contains(&moved), "{split} {gone} {moved}");
            }
        }
    }

    /// The other kind's links are better than none, and a quiet link is the last choice
    #[test]
    fn a_kind_without_links_uses_the_others() {
        let mut l = links(&[1, 3]);
        assert_eq!(number(&l, 7, true, true) % 2, 1);
        l.push(Link {
            number: 0,
            fresh: false,
        });
        assert_eq!(number(&l, 7, true, true) % 2, 1, "0 is UDP's, but quiet");
        for x in &mut l {
            x.fresh = false;
        }
        assert_eq!(number(&l, 7, true, true), 0, "an outage of the whole line");
    }

    #[test]
    fn a_link_without_a_number_gets_the_lowest_free_one() {
        assert_eq!(free_number(&[]), 0);
        assert_eq!(free_number(&[0, 2, 3]), 1);
        assert_eq!(free_number(&[1, 0]), 2);
    }
}
