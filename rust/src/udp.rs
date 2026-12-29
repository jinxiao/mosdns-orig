//! Linux wildcard listeners must reply from the exact address the client
//! queried. Batch receives on Linux and retain per-datagram routing data.
use crate::{config::Listener, engine, wire::Query};
use nix::{
    libc,
    sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, sockopt},
};
use socket2::{Domain, Socket, Type};
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    ops::ControlFlow,
    os::fd::AsRawFd,
    sync::Arc,
};
use tokio::{io::Interest, net::UdpSocket};

pub fn bind(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    sock.set_reuse_port(true)?;
    sock.set_recv_buffer_size(1 << 20)?;
    sock.set_nonblocking(true)?;
    if addr.ip().is_unspecified() {
        if addr.is_ipv4() {
            socket::setsockopt(&sock, sockopt::Ipv4PacketInfo, &true)?;
        } else {
            sock.set_only_v6(false)?;
            socket::setsockopt(&sock, sockopt::Ipv6RecvPacketInfo, &true)?;
        }
    }
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

enum Peer {
    Simple(SocketAddr),
    V4(SockaddrStorage, libc::in_pktinfo),
    V6(SockaddrStorage, libc::in6_pktinfo),
}

fn receive(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Peer)> {
    let mut ancillary = nix::cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo);
    let mut iov = [IoSliceMut::new(buf)];
    let m = socket::recvmsg::<SockaddrStorage>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut ancillary),
        MsgFlags::empty(),
    )?;
    let addr = m.address.ok_or(io::ErrorKind::InvalidData)?;
    Ok((m.bytes, routed_peer(addr, m.cmsgs()?)?))
}

fn routed_peer(
    addr: SockaddrStorage,
    messages: impl Iterator<Item = ControlMessageOwned>,
) -> io::Result<Peer> {
    for item in messages {
        match item {
            ControlMessageOwned::Ipv4PacketInfo(mut p) => {
                p.ipi_ifindex = 0;
                p.ipi_spec_dst = p.ipi_addr;
                return Ok(Peer::V4(addr, p));
            }
            ControlMessageOwned::Ipv6PacketInfo(p) => return Ok(Peer::V6(addr, p)),
            _ => (),
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

impl Peer {
    fn ip(&self) -> Option<std::net::IpAddr> {
        Some(
            match self {
                Self::Simple(addr) => addr.ip(),
                Self::V4(addr, _) => addr.as_sockaddr_in()?.ip().into(),
                Self::V6(addr, _) => addr.as_sockaddr_in6()?.ip().into(),
            }
            .to_canonical(),
        )
    }

    fn send(self, sock: &UdpSocket, wire: &[u8]) -> io::Result<usize> {
        let (addr, control) = match &self {
            Self::Simple(addr) => {
                return socket2::SockRef::from(sock).send_to(wire, &(*addr).into());
            }
            Self::V4(a, p) => (a, ControlMessage::Ipv4PacketInfo(p)),
            Self::V6(a, p) => (a, ControlMessage::Ipv6PacketInfo(p)),
        };
        Ok(socket::sendmsg(
            sock.as_raw_fd(),
            &[IoSlice::new(wire)],
            &[control],
            MsgFlags::empty(),
            Some(addr),
        )?)
    }
}

pub async fn serve(sock: std::net::UdpSocket, listener: Arc<Listener>) -> io::Result<()> {
    let sock = Arc::new(UdpSocket::from_std(sock)?);
    let address = sock.local_addr()?;
    let wildcard = address.ip().is_unspecified();
    #[cfg(target_os = "linux")]
    // If recvmmsg is unavailable, stay on the portable receive path
    // for the rest of this listener's lifetime.
    batch::serve(&sock, &listener, address.is_ipv6(), wildcard).await?;
    let mut buf = vec![0; 65535];
    loop {
        let packet = if wildcard {
            tokio::task::consume_budget().await;
            sock.async_io(Interest::READABLE, || receive(&sock, &mut buf))
                .await
        } else {
            sock.recv_from(&mut buf)
                .await
                .map(|(n, a)| (n, Peer::Simple(a)))
        };
        let (n, peer) = match packet {
            Ok(v) => v,
            Err(e) if recoverable(&e) => continue,
            Err(e) => return Err(e),
        };
        process(&sock, &listener, &buf[..n], peer, |peer, reply| {
            respond(peer, &sock, &reply, &listener.logger);
        });
    }
}

fn recoverable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::InvalidData
            | io::ErrorKind::Interrupted
    )
}

fn respond(peer: Peer, socket: &UdpSocket, reply: &[u8], log: &crate::logging::Logger) {
    if !reply.is_empty()
        && let Err(e) = peer.send(socket, reply)
    {
        log.event(
            crate::logging::Level::Warn,
            "",
            "UDP send failed",
            || serde_json::json!({"error":e.to_string()}),
        );
    }
}

fn process(
    sock: &Arc<UdpSocket>,
    listener: &Arc<Listener>,
    packet: &[u8],
    peer: Peer,
    immediate: impl FnOnce(Peer, Vec<u8>),
) {
    let Some(mut q) = Query::parse_client(packet) else {
        return;
    };
    q.client = peer.ip();
    match engine::resolve(listener, q) {
        ControlFlow::Break(reply) => {
            if !reply.is_empty() {
                immediate(peer, reply);
            }
        }
        ControlFlow::Continue(pending) => {
            let socket = sock.clone();
            let log = listener.logger.clone();
            tokio::spawn(async move { respond(peer, &socket, &pending.await, &log) });
        }
    }
}

#[cfg(target_os = "linux")]
mod batch {
    use super::*;
    use nix::sys::socket::{MultiHeaders, SockaddrIn, SockaddrIn6, SockaddrLike};
    use rustix::io::Errno;
    use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny, sendmmsg};
    use smallvec::SmallVec;
    use std::cell::RefCell;

    const COUNT: usize = 8;
    // One set of buffers per runtime thread, shared across bound addresses.
    // Keep separate header arrays: recvmmsg writes the peer sockaddr length
    // back into each header, and v4 and v6 require different storage sizes.
    struct Scratch {
        buffers: [Vec<u8>; COUNT],
        v4: MultiHeaders<SockaddrIn>,
        v6: MultiHeaders<SockaddrIn6>,
        any4: Option<MultiHeaders<SockaddrIn>>,
        any6: Option<MultiHeaders<SockaddrIn6>>,
    }
    thread_local! {
        static SCRATCH: RefCell<Scratch> = RefCell::new(Scratch {
            buffers: std::array::from_fn(|_| vec![0; 65535]),
            v4: MultiHeaders::preallocate(COUNT, None),
            v6: MultiHeaders::preallocate(COUNT, None),
            any4: None,
            any6: None,
        });
    }

    // Use separate transmit descriptors. Keep every address, datagram and
    // iovec alive until the kernel has consumed the message list.
    fn transmit(
        socket: &UdpSocket,
        replies: &[(SocketAddr, Vec<u8>)],
        enabled: &mut bool,
    ) -> usize {
        if !*enabled || replies.len() < 2 {
            return 0;
        }
        let mut frames =
            SmallVec::<[(SocketAddrAny, [IoSlice; 1], SendAncillaryBuffer); COUNT]>::new();
        for (addr, wire) in replies {
            frames.push((
                (*addr).into(),
                [IoSlice::new(wire)],
                SendAncillaryBuffer::default(),
            ));
        }
        let mut headers = SmallVec::<[MMsgHdr; COUNT]>::new();
        for (addr, data, control) in &mut frames {
            headers.push(MMsgHdr::new_with_addr(addr, data, control));
        }
        match sendmmsg(socket, &mut headers, SendFlags::DONTWAIT) {
            Ok(sent) => sent,
            Err(Errno::NOSYS | Errno::PERM | Errno::OPNOTSUPP) => {
                *enabled = false;
                0
            }
            Err(_) => 0,
        }
    }

    fn flush(
        socket: &UdpSocket,
        replies: &[(SocketAddr, Vec<u8>)],
        log: &crate::logging::Logger,
        enabled: &mut bool,
    ) -> usize {
        // Partial success is a prefix. Send only the remaining datagrams
        // individually, including on kernels that don't support sendmmsg.
        let sent = transmit(socket, replies, enabled);
        for (addr, wire) in &replies[sent..] {
            respond(Peer::Simple(*addr), socket, wire, log);
        }
        sent
    }

    #[tokio::test]
    async fn short_send_resumes_after_the_sent_prefix() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let to = receiver.local_addr().unwrap();
        // An IPv4 socket can't send to an IPv6 destination. Linux sends
        // the first packet, then stops and reports one completed message.
        let replies = [
            (to, vec![1]),
            ("[::1]:53".parse().unwrap(), vec![2]),
            (to, vec![3]),
        ];
        let log = crate::logging::Config::default().prepare().unwrap();
        let mut enabled = true;
        let sent = flush(&socket, &replies, &log, &mut enabled);
        assert_eq!(sent, usize::from(enabled));
        let mut buf = [0; 1];
        for expected in [1, 3] {
            assert_eq!(receiver.recv(&mut buf).unwrap(), 1);
            assert_eq!(buf[0], expected);
        }
        assert_eq!(
            receiver.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    fn read<A: SockaddrLike + Copy + Into<SocketAddr>>(
        socket: &Arc<UdpSocket>,
        listener: &Arc<Listener>,
        buffers: &mut [Vec<u8>; COUNT],
        headers: &mut MultiHeaders<A>,
        enabled: &mut bool,
    ) -> io::Result<usize> {
        let mut peers = [None; COUNT];
        let mut slices = buffers.each_mut().map(|buf| [IoSliceMut::new(buf)]);
        let packets = socket::recvmmsg(
            socket.as_raw_fd(),
            headers,
            &mut slices,
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        let mut count = 0;
        for (slot, packet) in peers.iter_mut().zip(packets) {
            count += 1;
            if !packet.flags.contains(MsgFlags::MSG_TRUNC) {
                *slot = packet.address.map(|addr| (packet.bytes, addr.into()));
            }
        }
        let mut replies = SmallVec::<[(SocketAddr, Vec<u8>); COUNT]>::new();
        for (buf, peer) in buffers.iter().zip(peers).take(count) {
            if let Some((n, addr)) = peer {
                process(
                    socket,
                    listener,
                    &buf[..n],
                    Peer::Simple(addr),
                    |_, wire| {
                        replies.push((addr, wire));
                    },
                );
            }
        }
        if !replies.is_empty() {
            flush(socket, &replies, &listener.logger, enabled);
        }
        Ok(count)
    }

    fn read_wildcard<A: SockaddrLike + Copy + Into<SocketAddr>>(
        socket: &Arc<UdpSocket>,
        listener: &Arc<Listener>,
        buffers: &mut [Vec<u8>; COUNT],
        headers: &mut Option<MultiHeaders<A>>,
    ) -> io::Result<usize> {
        let mut slices = buffers.each_mut().map(|buf| [IoSliceMut::new(buf)]);
        let packets = socket::recvmmsg(
            socket.as_raw_fd(),
            headers.get_or_insert_with(|| {
                MultiHeaders::preallocate(
                    COUNT,
                    Some(nix::cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo)),
                )
            }),
            &mut slices,
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        let mut count = 0;
        let mut reset = false;
        for packet in packets {
            count += 1;
            // Linux writes msg_controllen back into the header. Rebuild
            // the set after missing/truncated ancillary data, so a short
            // slot cannot lose destination addresses on later receives.
            let Some(peer) = packet.address.and_then(|address| {
                let addr: SocketAddr = address.into();
                routed_peer(addr.into(), packet.cmsgs().ok()?).ok()
            }) else {
                reset = true;
                continue;
            };
            if !packet.flags.contains(MsgFlags::MSG_TRUNC)
                && let Some(wire) = packet.iovs().next()
            {
                // Mixed destinations cannot share send-side packet info.
                process(socket, listener, wire, peer, |peer, reply| {
                    respond(peer, socket, &reply, &listener.logger);
                });
            }
        }
        if reset {
            *headers = None;
        }
        Ok(count)
    }

    #[tokio::test]
    async fn missing_packet_info_does_not_poison_future_batches() {
        let listener = crate::config::compile(include_str!("../examples/core.yaml"))
            .unwrap()
            .servers
            .remove(0);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        let dest = socket.local_addr().unwrap();
        let mut headers = None;
        let mut buffers = std::array::from_fn(|_| vec![0; 512]);
        let mut reply = [0; 512];
        for id in [1, 2, 3] {
            if id == 2 {
                socket::setsockopt(socket.as_ref(), sockopt::Ipv4PacketInfo, &true).unwrap();
            }
            let mut query = *b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05local\x04test\x00\x00\x01\x00\x01";
            query[1] = id;
            client.send_to(&query, dest).unwrap();
            let read = read_wildcard::<SockaddrIn>(&socket, &listener, &mut buffers, &mut headers);
            if let Err(e) = &read
                && matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
                )
            {
                return;
            }
            assert_eq!(read.unwrap(), 1);
            assert_eq!(headers.is_some(), id != 1);
            if id == 1 {
                assert_eq!(
                    client.recv(&mut reply).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            } else {
                let (size, from) = client.recv_from(&mut reply).unwrap();
                assert_eq!(from, dest);
                assert!(size > query.len());
                assert_eq!(reply[1], id);
            }
        }
    }

    pub(super) async fn serve(
        socket: &Arc<UdpSocket>,
        listener: &Arc<Listener>,
        v6: bool,
        wildcard: bool,
    ) -> io::Result<()> {
        let mut send_batch = true;
        loop {
            // Never wait for a batch to fill. Hold the thread-local borrow
            // only during this synchronous call, including immediate replies.
            let result = socket
                .async_io(Interest::READABLE, || {
                    SCRATCH.with_borrow_mut(|scratch| {
                        if wildcard && v6 {
                            read_wildcard(socket, listener, &mut scratch.buffers, &mut scratch.any6)
                        } else if wildcard {
                            read_wildcard(socket, listener, &mut scratch.buffers, &mut scratch.any4)
                        } else if v6 {
                            read(
                                socket,
                                listener,
                                &mut scratch.buffers,
                                &mut scratch.v6,
                                &mut send_batch,
                            )
                        } else {
                            read(
                                socket,
                                listener,
                                &mut scratch.buffers,
                                &mut scratch.v4,
                                &mut send_batch,
                            )
                        }
                    })
                })
                .await;
            let count = match result {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
                    ) =>
                {
                    return Ok(());
                }
                Err(e) if recoverable(&e) => 1,
                Err(e) => return Err(e),
            };
            // Charge each packet so bursts cannot starve outstanding replies.
            for _ in 0..count {
                tokio::task::consume_budget().await;
            }
        }
    }
}
