//! Linux wildcard listeners must reply from the exact address the client
//! queried. Bound single-address sockets use Tokio's regular recv_from.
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
    for item in m.cmsgs()? {
        match item {
            ControlMessageOwned::Ipv4PacketInfo(mut p) => {
                p.ipi_ifindex = 0;
                p.ipi_spec_dst = p.ipi_addr;
                return Ok((m.bytes, Peer::V4(addr, p)));
            }
            ControlMessageOwned::Ipv6PacketInfo(p) => return Ok((m.bytes, Peer::V6(addr, p))),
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
    let mut buf = vec![0; 65535];
    let wildcard =
        matches!(listener.addr,crate::config::Address::Inet(a) if a.ip().is_unspecified());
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
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(mut q) = Query::parse(&buf[..n]) else {
            continue;
        };
        q.client = peer.ip();

        let send = move |socket: &UdpSocket, reply: &[u8], log: &crate::logging::Logger| {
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
        };
        match engine::resolve(&listener, q) {
            ControlFlow::Break(reply) => send(&sock, &reply, &listener.logger),
            ControlFlow::Continue(pending) => {
                let socket = sock.clone();
                let log = listener.logger.clone();
                tokio::spawn(async move { send(&socket, &pending.await, &log) });
            }
        }
    }
}
