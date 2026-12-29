//! Linux nfnetlink (linux/netfilter/{nfnetlink,nf_tables,ipset/ip_set}.h).
//! Only GETSET and element insertion are supported. Do not create, flush or
//! delete sets. Attribute headers are native-endian, payloads are network order.
use super::{Destination, Sets};
use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{
    self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
};
use std::{
    net::IpAddr,
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};
use tokio::sync::oneshot::Sender;

const REQUEST: u16 = 1;
const ACK: u16 = 4;
const CAPPED: u16 = 0x100; // NLM_F_CAPPED on NLMSG_ERROR replies
const CREATE: u16 = 0x400;
const NESTED: u16 = 0x8000;
const NETWORK: u16 = 0x4000;
const IPSET_ADD: u16 = (6 << 8) | 9;
const NFT_NEWSET: u16 = (10 << 8) | 9;
const NFT_GETSET: u16 = (10 << 8) | 10;
const NFT_NEWSETELEM: u16 = (10 << 8) | 12;
const BEGIN: u16 = 16;
const END: u16 = 17;
const ERROR: u16 = 2;

fn attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    // All payloads are bounded by the name and element batch limits.
    out.extend_from_slice(
        &u16::try_from(4 + data.len())
            .expect("bounded netlink attribute")
            .to_ne_bytes(),
    );
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}
fn name(out: &mut Vec<u8>, kind: u16, s: &str) {
    let mut value = s.as_bytes().to_vec();
    value.push(0);
    attr(out, kind, &value);
}
fn message(out: &mut Vec<u8>, kind: u16, flags: u16, seq: u32, family: u8, data: &[u8]) {
    out.extend_from_slice(&(20 + data.len() as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(REQUEST | flags).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&[0; 4]);
    let resource = if matches!(kind, BEGIN | END) { 10 } else { 0 };
    out.extend_from_slice(&[family, 0, 0, resource]);
    out.extend_from_slice(data);
}
fn ip_attr(out: &mut Vec<u8>, kind: u16, ip: IpAddr) {
    match ip {
        IpAddr::V4(v) => attr(out, kind, &v.octets()),
        IpAddr::V6(v) => attr(out, kind, &v.octets()),
    }
}
fn ipset(dst: &Destination, ip: IpAddr, seq: u32) -> Vec<u8> {
    let mut body = vec![];
    attr(&mut body, 1, &[6]); // IPSET_PROTOCOL
    name(&mut body, 2, &dst.set);
    let mut data = vec![];
    let mut addr = vec![];
    ip_attr(&mut addr, NETWORK | if ip.is_ipv4() { 1 } else { 2 }, ip);
    attr(&mut data, NESTED | 1, &addr);
    if dst.mask != 0 {
        attr(&mut data, 3, &[dst.mask]);
    }
    attr(&mut data, NETWORK | 9, &[0; 4]);
    attr(&mut body, NESTED | 7, &data);
    let mut out = vec![];
    message(&mut out, IPSET_ADD, ACK, seq, 2, &body);
    out
}
fn identifiers(dst: &Destination) -> Vec<u8> {
    let mut data = vec![];
    name(&mut data, 1, &dst.table);
    name(&mut data, 2, &dst.set);
    data
}
fn element(list: &mut Vec<u8>, index: u16, key: IpAddr, end: bool) {
    let mut elem = vec![];
    if end {
        attr(&mut elem, 3, &1u32.to_be_bytes());
    } // NFT_SET_ELEM_INTERVAL_END
    let mut data = vec![];
    ip_attr(&mut data, 1, key);
    attr(&mut elem, NESTED | 1, &data);
    attr(list, NESTED | index, &elem);
}
fn nft_batch(dst: &Destination, ips: &[IpAddr], interval: bool, seq: u32) -> Result<Vec<u8>> {
    // Keep each address family atomic. A set element list must fit one
    // 16-bit attribute, including its four-byte header.
    ensure!(ips.len() <= 65535 / 16, "oversized netfilter batch");
    let mut elems = vec![];
    let mut index = 1;
    for &ip in ips {
        if !interval {
            element(&mut elems, index, ip, false);
            index += 1;
            continue;
        }
        let net = ipnet::IpNet::new(ip, dst.mask)?;
        element(&mut elems, index, net.network(), false);
        index += 1;
        let end = match net.broadcast() {
            IpAddr::V4(a) => u32::from(a).checked_add(1).map(|x| IpAddr::V4(x.into())),
            IpAddr::V6(a) => u128::from(a).checked_add(1).map(|x| IpAddr::V6(x.into())),
        };
        if let Some(end) = end {
            element(&mut elems, index, end, true);
            index += 1;
        }
    }
    ensure!(
        elems.len() <= 65535 - 4,
        "oversized NFTA_SET_ELEM_LIST_ELEMENTS"
    );
    let mut body = identifiers(dst);
    attr(&mut body, NESTED | 3, &elems);
    let mut out = vec![];
    message(&mut out, BEGIN, 0, seq, 0, &[]);
    message(
        &mut out,
        NFT_NEWSETELEM,
        CREATE | ACK,
        seq.wrapping_add(1),
        dst.family,
        &body,
    );
    message(&mut out, END, 0, seq.wrapping_add(2), 0, &[]);
    Ok(out)
}

fn interval_flag(mut attributes: &[u8], width: usize) -> Result<bool> {
    // nf_tables omits NFTA_SET_FLAGS on ordinary sets when flags == 0.
    let mut flags = 0;
    let mut keylen = None;
    let mut key_type = None;
    while !attributes.is_empty() {
        ensure!(attributes.len() >= 4, "short nft attribute");
        let len = u16::from_ne_bytes(attributes[..2].try_into()?) as usize;
        let ty = u16::from_ne_bytes(attributes[2..4].try_into()?) & 0x3fff;
        ensure!(
            len >= 4 && len.next_multiple_of(4) <= attributes.len(),
            "bad nft attribute"
        );
        if (3..=5).contains(&ty) {
            let n = u32::from_be_bytes(attributes[4..len].try_into()?);
            if ty == 3 {
                flags = n;
            } else if ty == 4 {
                key_type = Some(n);
            } else {
                keylen = Some(n);
            }
        }
        attributes = &attributes[len.next_multiple_of(4)..];
    }
    ensure!(
        keylen == Some(width as u32) && matches!((width, key_type), (4, Some(7)) | (16, Some(8))),
        "address family does not match set"
    );
    ensure!(flags & 1 == 0, "anonymous set");
    Ok(flags & 4 != 0)
}
#[derive(Clone, Copy)]
enum Expected {
    Set(usize),
    Ack(u16),
}
fn response(packet: &[u8], seq: u32, expected: Expected, request: &[u8]) -> Result<bool> {
    ensure!(packet.len() >= 20, "short netfilter response");
    let len = u32::from_ne_bytes(packet[..4].try_into()?) as usize;
    ensure!((20..=packet.len()).contains(&len), "invalid netlink length");
    let ty = u16::from_ne_bytes(packet[4..6].try_into()?);
    let id = u32::from_ne_bytes(packet[8..12].try_into()?);
    ensure!(id == seq, "unexpected netlink sequence");
    if ty == ERROR {
        let errno = i32::from_ne_bytes(packet[16..20].try_into()?);
        if errno != 0 && !(errno < 0 && matches!(expected, Expected::Ack(IPSET_ADD))) {
            bail!("netfilter rejected request ({errno})");
        }
        let Expected::Ack(op) = expected else {
            bail!("missing nft set data")
        };
        ensure!(len >= 36, "short netlink acknowledgement");
        let echo = &packet[20..36];
        ensure!(
            u32::from_ne_bytes(echo[..4].try_into()?) >= 20
                && u16::from_ne_bytes(echo[4..6].try_into()?) == op
                && u32::from_ne_bytes(echo[8..12].try_into()?) == seq,
            "unexpected netlink acknowledgement"
        );
        if errno < 0 {
            // NLMSG_ERROR echoes the rejected request unless the kernel
            // explicitly capped the reply to the original header.
            let flags = u16::from_ne_bytes(packet[6..8].try_into()?);
            let original = if flags & CAPPED != 0 {
                request.get(..16).context("short netlink request")?
            } else {
                request
            };
            ensure!(
                packet[20..len] == *original,
                "incomplete or mismatched netlink error"
            );
            // Go's ipset plugin reports only send errors. Drain and validate
            // our acknowledgements, but don't discard a DNS answer because
            // the kernel rejected an already submitted ipset operation.
            static WARN: std::sync::Once = std::sync::Once::new();
            WARN.call_once(|| {
                diagnostic!(
                    "warning: kernel rejected ipset update ({errno}), continuing DNS processing"
                )
            });
        }
        return Ok(false);
    }
    ensure!(ty == NFT_NEWSET, "unexpected netfilter response");
    let Expected::Set(width) = expected else {
        bail!("missing netlink acknowledgement")
    };
    interval_flag(&packet[20..len], width)
}

pub(super) struct Gate {
    pub sender: Sender<()>,
    pub deadline: Instant,
}
impl Gate {
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.sender.is_closed() && Instant::now() < self.deadline,
            "netfilter update canceled or timed out"
        );
        Ok(())
    }
}

pub(super) struct Session {
    socket: OwnedFd,
    buf: Vec<u8>,
    seq: u32,
    cached: [Option<(Instant, bool)>; 2],
}
impl Session {
    pub(super) fn open() -> Result<Self> {
        let socket = socket::socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkNetFilter,
        )?;
        socket::bind(socket.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
        let timeout = nix::sys::time::TimeVal::new(0, 500_000);
        socket::setsockopt(&socket, socket::sockopt::ReceiveTimeout, &timeout)?;
        socket::setsockopt(&socket, socket::sockopt::SendTimeout, &timeout)?;
        Ok(Self {
            socket,
            buf: vec![0; 8192],
            seq: 1,
            cached: [None; 2],
        })
    }
    fn exchange(
        &mut self,
        request: &[u8],
        seq: u32,
        expected: Expected,
        alive: &Gate,
    ) -> Result<bool> {
        self.seq = self.seq.wrapping_add(3);
        let fd = self.socket.as_raw_fd();
        alive.check()?;
        let sent = socket::sendto(fd, request, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
        ensure!(sent == request.len(), "short netfilter send");
        let (n, from) = socket::recvfrom::<NetlinkAddr>(fd, &mut self.buf)?;
        ensure!(
            from.is_some_and(|src| src.pid() == 0 && src.groups() == 0),
            "non-kernel netlink response"
        );
        response(&self.buf[..n], seq, expected, request).context(match expected {
            Expected::Ack(IPSET_ADD) => "add ipset element",
            Expected::Ack(_) => "add nftables elements",
            Expected::Set(_) => "query nftables set",
        })
    }
    fn interval(&mut self, dst: &Destination, v6: bool, alive: &Gate) -> Result<bool> {
        let i = usize::from(v6);
        if let Some((at, flag)) = self.cached[i]
            && at.elapsed() < Duration::from_secs(1)
        {
            return Ok(flag);
        }
        let mut packet = vec![];
        message(
            &mut packet,
            NFT_GETSET,
            0,
            self.seq,
            dst.family,
            &identifiers(dst),
        );
        let flag = self.exchange(
            &packet,
            self.seq,
            Expected::Set(if v6 { 16 } else { 4 }),
            alive,
        )?;
        self.cached[i] = Some((Instant::now(), flag));
        Ok(flag)
    }
    pub(super) fn update(&mut self, sets: &Sets, ips: &[IpAddr], alive: &Gate) -> Result<()> {
        if sets.target(ips[0]).unwrap().family == 0 {
            for &ip in ips {
                let dst = sets.target(ip).unwrap();
                // The Go client checks length on use, before constructing
                // a request, and never truncates to a different set name.
                ensure!(dst.set.len() <= 32, "ipset name too long");
                let packet = ipset(dst, ip, self.seq);
                self.exchange(&packet, self.seq, Expected::Ack(IPSET_ADD), alive)?;
            }
        } else {
            for (v6, dst) in [(false, &sets.v4), (true, &sets.v6)] {
                let Some(dst) = dst else { continue };
                let family: Vec<_> = ips
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv6() == v6)
                    .collect();
                if family.is_empty() {
                    continue;
                }
                let interval = self.interval(dst, v6, alive)?;
                let packet = nft_batch(dst, &family, interval, self.seq)?;
                self.exchange(
                    &packet,
                    self.seq.wrapping_add(1),
                    Expected::Ack(NFT_NEWSETELEM),
                    alive,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u16_at(b: &[u8], pos: usize) -> u16 {
        u16::from_ne_bytes(b[pos..pos + 2].try_into().unwrap())
    }
    fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
        let mut result = vec![];
        while !b.is_empty() {
            let n = usize::from(u16_at(b, 0));
            result.push((u16_at(b, 2), &b[4..n]));
            b = &b[n.next_multiple_of(4)..];
        }
        result
    }
    #[test]
    fn ipset_protocol_and_address_families() {
        let sets = Sets::parse("ipset", &["dns,inet,24", "dns6,inet6,64"]).unwrap();
        for (ip, kind, mask) in [("192.0.2.129", 1, 24), ("2001:db8::99", 2, 64)] {
            let ip: IpAddr = ip.parse().unwrap();
            let dst = sets.target(ip).unwrap();
            let packet = ipset(dst, ip, 27);
            assert_eq!(u16_at(&packet, 4), 0x609);
            assert_eq!(u16_at(&packet, 6), 5);
            let fields = attrs(&packet[20..]);
            assert_eq!(fields[0], (1, &[6u8][..]));
            assert_eq!(fields[1].1, format!("{}\0", dst.set).as_bytes());
            assert_eq!(fields[2].0, 0x8007);
            let data = attrs(fields[2].1);
            let addr = attrs(data[0].1);
            assert_eq!(addr[0].0, 0x4000 | kind);
            match ip {
                IpAddr::V4(ip) => assert_eq!(addr[0].1, ip.octets()),
                IpAddr::V6(ip) => assert_eq!(addr[0].1, ip.octets()),
            }
            assert_eq!(data[1], (3, &[mask][..]));
        }
    }
    #[test]
    fn out_of_range_ipset_mask_omits_cidr() {
        let sets = Sets::parse("ipset", &["a,inet,33", "b,inet6,-1"]).unwrap();
        for ip in ["192.0.2.47", "2001:db8::47"] {
            let ip: IpAddr = ip.parse().unwrap();
            let packet = ipset(sets.target(ip).unwrap(), ip, 27);
            let fields = attrs(&packet[20..]);
            let payload = attrs(fields[2].1);
            assert_eq!(payload.len(), 2);
            assert!(payload.iter().all(|(kind, _)| *kind != 3));
        }
    }
    #[test]
    fn nft_host_interval_and_overflow() {
        let sets = Sets::parse(
            "nftset",
            &[
                "inet,table,dns,ipv4_addr,24",
                "inet,table,dns6,ipv6_addr,64",
            ],
        )
        .unwrap();
        let v4: IpAddr = "192.0.2.77".parse().unwrap();
        let end: IpAddr = "ffff:ffff:ffff:ffff::3".parse().unwrap();
        for (ip, interval, count) in [(v4, false, 1), (v4, true, 2), (end, true, 1)] {
            let packet = nft_batch(sets.target(ip).unwrap(), &[ip], interval, 1).unwrap();
            assert_eq!(u16_at(&packet, 4), 16);
            assert_eq!(u16_at(&packet, 24), 0xa0c);
            assert_eq!(u16_at(&packet, 26), 0x405);
            assert_eq!(u16_at(&packet, packet.len() - 16), 17);
            let body = attrs(&packet[40..packet.len() - 20]);
            let elems = attrs(body[2].1);
            assert_eq!(elems.len(), count);
            let key = attrs(attrs(elems[0].1)[0].1)[0].1;
            if ip == end {
                assert_eq!(
                    key,
                    [
                        255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0
                    ]
                );
            } else if interval {
                assert_eq!(key, [192, 0, 2, 0]);
                let last = attrs(elems[1].1);
                assert_eq!(last[0].1, [0, 0, 0, 1]);
                assert_eq!(attrs(last[1].1)[0].1, [192, 0, 3, 0]);
            } else {
                assert_eq!(key, [192, 0, 2, 77]);
            }
        }
    }
    #[test]
    fn validate_kernel_metadata_and_acks() {
        let mut data = vec![];
        attr(&mut data, 3, &4u32.to_be_bytes());
        attr(&mut data, 4, &8u32.to_be_bytes());
        attr(&mut data, 5, &16u32.to_be_bytes());
        assert!(!interval_flag(&data[8..], 16).unwrap());
        assert!(interval_flag(&data[8..], 4).is_err());
        let mut packet = vec![];
        message(&mut packet, NFT_NEWSET, 0, 4, 1, &data);
        assert!(response(&packet, 4, Expected::Set(16), &[]).unwrap());
        assert!(response(&packet, 4, Expected::Set(4), &[]).is_err());
        assert!(response(&packet, 5, Expected::Set(16), &[]).is_err());
        for end in 0..packet.len() {
            assert!(response(&packet[..end], 4, Expected::Set(16), &[]).is_err());
        }
        let mut mark = Vec::new();
        for (kind, value) in [(3, 0u32), (4, 19), (5, 4)] {
            attr(&mut mark, kind, &value.to_be_bytes());
        }
        assert!(interval_flag(&mark, 4).is_err());
        packet.clear();
        let mut sent = vec![];
        message(&mut sent, IPSET_ADD, ACK, 5, 2, &[]);
        message(&mut packet, ERROR, 0, 5, 0, &sent[..16]);
        let expected = Expected::Ack(IPSET_ADD);
        assert!(response(&packet, 5, expected, &sent).is_ok());
        assert!(response(&packet, 5, Expected::Ack(NFT_NEWSETELEM), &sent).is_err());
        for end in 20..36 {
            let mut partial = packet[..end].to_vec();
            partial[..4].copy_from_slice(&(end as u32).to_ne_bytes());
            assert!(response(&partial, 5, expected, &sent).is_err());
        }
        packet[28..32].copy_from_slice(&42u32.to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
        packet[28..32].copy_from_slice(&5u32.to_ne_bytes());
        packet[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
        packet[6..8].copy_from_slice(&CAPPED.to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_ok());
        packet.clear();
        message(&mut packet, ERROR, 0, 5, 0, &sent);
        packet[16..20].copy_from_slice(&(-2i32).to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_ok());
        packet[36] ^= 1;
        assert!(response(&packet, 5, expected, &sent).is_err());
        packet[36] ^= 1;
        assert!(response(&packet, 6, expected, &sent).is_err());
        packet[28..32].copy_from_slice(&42u32.to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
        packet[28..32].copy_from_slice(&5u32.to_ne_bytes());
        packet[24..26].copy_from_slice(&NFT_NEWSETELEM.to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
        assert!(response(&packet, 5, Expected::Ack(NFT_NEWSETELEM), &sent).is_err());
        packet[24..26].copy_from_slice(&IPSET_ADD.to_ne_bytes());
        packet[16..20].copy_from_slice(&1i32.to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
    }
    #[test]
    fn single_transaction_or_no_request() {
        let sets = Sets::parse("nftset", &["inet,table,dns,ipv4_addr,24"]).unwrap();
        let dst = sets.v4.as_ref().unwrap();
        let ips = vec!["192.0.2.1".parse().unwrap(); 2000];
        let packet = nft_batch(dst, &ips[..513], true, 3).unwrap();
        let body = attrs(&packet[40..packet.len() - 20]);
        assert_eq!(attrs(body[2].1).len(), 1026);
        assert!(nft_batch(dst, &ips, true, 3).is_err());
        let (sender, guard) = tokio::sync::oneshot::channel();
        let mut gate = Gate {
            sender,
            deadline: Instant::now(),
        };
        assert!(gate.check().is_err());
        gate.deadline += Duration::from_secs(10);
        assert!(gate.check().is_ok());
        drop(guard);
        assert!(gate.check().is_err());
    }
}
