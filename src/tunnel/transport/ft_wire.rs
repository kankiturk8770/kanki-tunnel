//! The packets of `faketcp` (`faketcp.rs`): IPv4 + TCP segments built and read by hand, and the raw sockets that
//! carry them.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub(super) const FLAG_FIN: u8 = 0x01;
pub(super) const FLAG_SYN: u8 = 0x02;
pub(super) const FLAG_RST: u8 = 0x04;
pub(super) const FLAG_PSH: u8 = 0x08;
pub(super) const FLAG_ACK: u8 = 0x10;

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp.len() + 1);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(libc::IPPROTO_TCP as u8);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp);
    checksum(&pseudo)
}

/// The options a SYN and its SYN-ACK carry, as a real stack writes them: MSS 1460, selective acknowledgements,
/// window scale 7. The scale is what matters: a firewall that follows connections (conntrack, on every server with
/// ufw) allows no more bytes under way than the window says, 64 KB without it, and calls every packet past that
/// invalid and drops it: 5 Mbit/s at 100 ms. With it the window is 8 MB.
pub(super) const SYN_OPTIONS: [u8; 12] = [2, 4, 0x05, 0xB4, 4, 2, 1, 3, 3, 7, 1, 1];

/// Builds one IPv4 + TCP packet. IP total length and checksum are filled by the kernel
/// (IPPROTO_RAW implies IP_HDRINCL); the TCP checksum is ours.
pub(super) fn build_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let options: &[u8] = if flags & FLAG_SYN != 0 {
        &SYN_OPTIONS
    } else {
        &[]
    };
    build_with(src, dst, seq, ack, flags, options, payload)
}

pub(super) fn build_with(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + options.len() + payload.len());
    tcp.extend_from_slice(&src.port().to_be_bytes());
    tcp.extend_from_slice(&dst.port().to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push((((20 + options.len()) / 4) as u8) << 4); // data offset, in 32-bit words
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
    tcp.extend_from_slice(&[0, 0]); // checksum (filled below)
    tcp.extend_from_slice(&[0, 0]); // urgent
    tcp.extend_from_slice(options);
    tcp.extend_from_slice(payload);
    let sum = tcp_checksum(*src.ip(), *dst.ip(), &tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut ip = Vec::with_capacity(20 + tcp.len());
    ip.push(0x45); // v4, 5 x 32 bit header
    ip.push(0); // dscp/ecn
    ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&rand::random::<u16>().to_be_bytes()); // id
    ip.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    ip.push(64); // ttl
    ip.push(libc::IPPROTO_TCP as u8);
    ip.extend_from_slice(&[0, 0]); // ip checksum: the kernel fills it
    ip.extend_from_slice(&src.ip().octets());
    ip.extend_from_slice(&dst.ip().octets());
    ip.extend_from_slice(&tcp);
    ip
}

/// Whether this TCP packet (one `parse_packet` took) has no options
pub(super) fn no_options(b: &[u8]) -> bool {
    let ihl = (b[0] & 0x0f) as usize * 4;
    b.get(ihl + 12).is_some_and(|x| x >> 4 == 5)
}

/// (src, dst, seq, ack, flags, payload)
type Packet<'a> = (SocketAddrV4, SocketAddrV4, u32, u32, u8, &'a [u8]);

/// Parses an IPv4 + TCP packet: (src, dst, seq, ack, flags, payload) or None.
pub(super) fn parse_packet(b: &[u8]) -> Option<Packet<'_>> {
    if b.len() < 40 || b[0] >> 4 != 4 {
        return None;
    }
    let ihl = (b[0] & 0x0f) as usize * 4;
    if ihl < 20 || b.len() < ihl + 20 || b[9] != libc::IPPROTO_TCP as u8 {
        return None;
    }
    let total = u16::from_be_bytes([b[2], b[3]]) as usize;
    if total < ihl + 20 || b.len() < total {
        return None;
    }
    let src = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    let dst = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
    let t = &b[ihl..total];
    let sport = u16::from_be_bytes([t[0], t[1]]);
    let dport = u16::from_be_bytes([t[2], t[3]]);
    let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
    let ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
    let off = ((t[12] >> 4) as usize) * 4;
    if off < 20 || t.len() < off {
        return None;
    }
    let flags = t[13];
    Some((
        SocketAddrV4::new(src, sport),
        SocketAddrV4::new(dst, dport),
        seq,
        ack,
        flags,
        &t[off..],
    ))
}

// ------------------------------------------------------------------ raw sockets

pub(super) struct Raw {
    send_fd: OwnedFd,
    recv: tokio::io::unix::AsyncFd<OwnedFd>,
}

/// A classic BPF program for a raw IPv4 TCP socket: only segments to TCP port `port` are let in (the
/// header length is read from the IP header). Without it the socket got a copy of every TCP packet of the
/// machine, and each was parsed in user space.
fn port_filter(port: u16) -> [libc::sock_filter; 5] {
    const BPF_LD: u16 = 0x00;
    const BPF_LDX: u16 = 0x01;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_H: u16 = 0x08;
    const BPF_B: u16 = 0x10;
    const BPF_IND: u16 = 0x40;
    const BPF_MSH: u16 = 0xa0;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    let op = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    [
        // X = 4 * (IP header length)
        op(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),
        // A = the TCP destination port
        op(BPF_LD | BPF_H | BPF_IND, 0, 0, 2),
        op(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, port as u32),
        // ours: the whole packet
        op(BPF_RET | BPF_K, 0, 0, 0xFFFF),
        // not ours: nothing of it
        op(BPF_RET | BPF_K, 0, 0, 0),
    ]
}

/// Attaches `port_filter(port)` to `fd`
fn attach_port_filter(fd: RawFd, port: u16) -> std::io::Result<()> {
    let mut prog = port_filter(port);
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    // SAFETY: fd is an open socket; fprog points at `prog`, which lives until the call returns (the kernel
    // copies the program)
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The raw sockets of one end, receiving only the TCP segments to `port` (our fake port)
pub(super) fn raw_pair(port: u16) -> std::io::Result<Raw> {
    // SAFETY: plain libc calls; each returned descriptor is checked and, once valid, immediately moved
    // into an OwnedFd so that it has exactly one owner and is closed on every path (including errors).
    let send_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if send_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let send_fd = unsafe { OwnedFd::from_raw_fd(send_fd) };
    let recv_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP) };
    if recv_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let recv_fd = unsafe { OwnedFd::from_raw_fd(recv_fd) };
    attach_port_filter(recv_fd.as_raw_fd(), port)?;
    crate::sys::deep_buffers(&send_fd);
    crate::sys::deep_buffers(&recv_fd);
    let one: libc::c_int = 1;
    // SAFETY: send_fd is an open socket and `one` outlives the call
    if unsafe {
        libc::setsockopt(
            send_fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &one as *const _ as *const libc::c_void,
            4,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let nonblock = |fd: RawFd| -> std::io::Result<()> {
        // SAFETY: fcntl on a descriptor we own
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    nonblock(send_fd.as_raw_fd())?;
    nonblock(recv_fd.as_raw_fd())?;
    // SAFETY: recv_fd is a valid, open socket owned solely by the OwnedFd handed over here, and
    // OwnedFd::as_raw_fd always returns that same descriptor until the AsyncFd (and so the OwnedFd) drops.
    match unsafe { tokio::io::unix::AsyncFd::register(recv_fd) } {
        Ok(recv) => Ok(Raw { send_fd, recv }),
        Err(e) => Err(e.into_parts().1),
    }
}

impl Raw {
    /// Sends one segment. A full socket buffer (EAGAIN / ENOBUFS) is a lost packet, as on any UDP-like
    /// path (KCP resends): it is not an error that ends the link (the sender task used to stop on it)
    pub(super) async fn send(&self, dst: SocketAddrV4, pkt: &[u8]) -> std::io::Result<()> {
        // SAFETY: an all-zero sockaddr_in is valid; the fields are set below
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = dst.port().to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes(dst.ip().octets()).to_be(),
        };
        // SAFETY: send_fd is open, `pkt` and `sa` live through the call and their lengths are given
        let r = unsafe {
            libc::sendto(
                self.send_fd.as_raw_fd(),
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if dropped(&e) {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }

    /// The next TCP packet to our port.
    pub(super) async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let mut g = self.recv.readable().await?;
            match g.try_io(|fd| {
                let n = unsafe {
                    libc::recv(
                        fd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(r) => return r,
                Err(_) => continue,
            }
        }
    }
}

/// a send error that only means "this packet is lost": a full buffer, or a transient ICMP report
/// A send or receive error that lost one packet, not the socket. EPERM on a raw socket that is already open is
/// netfilter's verdict on that one packet: conntrack drops the loser when two packets of a new flow are sent at
/// once from two threads (`insert_failed`), and a firewall rule may drop one. The next packet goes through, and
/// KCP sends the lost one again; ending the sender there left the link up but deaf until it timed out.
pub(super) fn dropped(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::WouldBlock
        || matches!(e.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::EPERM))
        || super::dgram::transient(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn packet_roundtrip_and_checksum() {
        let (a, b) = (addr("10.0.0.1:20001"), addr("10.0.0.2:443"));
        let pkt = build_packet(a, b, 7, 9, FLAG_PSH | FLAG_ACK, b"hello");
        let (src, dst, seq, ack, flags, pl) = parse_packet(&pkt).unwrap();
        assert_eq!(
            (src, dst, seq, ack, flags, pl),
            (a, b, 7, 9, FLAG_PSH | FLAG_ACK, &b"hello"[..])
        );
        // a correct TCP checksum sums to zero over the pseudo header
        assert_eq!(tcp_checksum(*a.ip(), *b.ip(), &pkt[20..]), 0);
    }

    /// A packet netfilter drops (EPERM: conntrack's insert race, a firewall rule) is one lost packet: the sender
    /// goes on. A real socket failure still ends it.
    #[test]
    fn a_packet_the_firewall_drops_does_not_end_the_link() {
        let e = |n| std::io::Error::from_raw_os_error(n);
        assert!(dropped(&e(libc::EPERM)));
        assert!(dropped(&e(libc::ENOBUFS)));
        assert!(dropped(&e(libc::EAGAIN)));
        assert!(!dropped(&e(libc::EBADF)));
        assert!(!dropped(&e(libc::EINVAL)));
    }

    #[test]
    fn a_full_buffer_is_a_lost_packet() {
        assert!(dropped(&std::io::Error::from_raw_os_error(libc::ENOBUFS)));
        assert!(dropped(&std::io::Error::from(
            std::io::ErrorKind::WouldBlock
        )));
        assert!(!dropped(&std::io::Error::from_raw_os_error(libc::EBADF)));
    }

    /// 3.85: the raw socket of a link gets only the segments to its own port (it got every TCP packet of the
    /// machine). Needs raw sockets (root): the agent runs as root; CI runs it as root on its own
    #[tokio::test]
    #[ignore = "needs raw sockets (root): CI runs it with sudo"]
    async fn the_raw_socket_sees_only_its_port() {
        let ours = 40000 + (rand::random::<u16>() % 1000);
        let other = ours + 1000;
        let raw = raw_pair(ours).expect("raw sockets (this test needs root)");
        let from = addr("127.0.0.1:1111");
        for (port, body) in [(other, &b"not-ours"[..]), (ours, &b"ours"[..])] {
            let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            raw.send(to, &build_packet(from, to, 1, 1, FLAG_PSH | FLAG_ACK, body))
                .await
                .expect("send");
        }
        let mut b = vec![0u8; 65535];
        let n = tokio::time::timeout(Duration::from_secs(2), raw.recv(&mut b))
            .await
            .expect("a packet")
            .expect("recv");
        let (_, dst, _, _, _, pl) = parse_packet(&b[..n]).expect("tcp");
        assert_eq!(
            (dst.port(), pl),
            (ours, &b"ours"[..]),
            "the first packet seen is the one to our port"
        );
        // nothing else comes (the kernel's RST for the other port goes to port 1111)
        assert!(
            tokio::time::timeout(Duration::from_millis(300), raw.recv(&mut b))
                .await
                .is_err()
        );
    }
}
